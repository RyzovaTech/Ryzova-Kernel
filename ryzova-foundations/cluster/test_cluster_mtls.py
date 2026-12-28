# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import json
import os
import queue
import ssl
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cluster_mtls import (
    ClusterCoordinator,
    ClusterMtlsServer,
    cert_der_sha256,
    dispatch_with_local_fallback,
)


def _gen_ca_and_cert(tmp: Path, name: str, ca_cert: Path, ca_key: Path, cn: str) -> tuple[Path, Path, str]:
    key = tmp / f"{name}.key"
    csr = tmp / f"{name}.csr"
    crt = tmp / f"{name}.crt"
    ext = tmp / f"{name}.ext"
    ext.write_text(f"subjectAltName=DNS:{cn},IP:127.0.0.1\n")

    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={cn}", "-out", str(csr)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr),
            "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(crt), "-days", "2", "-extfile", str(ext),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    der = ssl.PEM_cert_to_DER_cert(crt.read_text())
    return crt, key, cert_der_sha256(der)


def _gen_ca(tmp: Path, prefix: str) -> tuple[Path, Path]:
    key = tmp / f"{prefix}-ca.key"
    crt = tmp / f"{prefix}-ca.crt"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "req", "-x509", "-new", "-key", str(key), "-subj", f"/CN={prefix}-ca", "-days", "2", "-out", str(crt)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return crt, key


class TestClusterMtls(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        ca_crt, ca_key = _gen_ca(tmp, "trusted")
        rogue_ca_crt, rogue_ca_key = _gen_ca(tmp, "rogue")

        srv_crt, srv_key, _ = _gen_ca_and_cert(tmp, "server", ca_crt, ca_key, "ryzova-cluster")
        cli_crt, cli_key, self.cli_fp = _gen_ca_and_cert(tmp, "client", ca_crt, ca_key, "node-a")
        rogue_crt, rogue_key, _ = _gen_ca_and_cert(tmp, "rogue", rogue_ca_crt, rogue_ca_key, "rogue-node")

        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.load_cert_chain(srv_crt, srv_key)
        srv_ctx.load_verify_locations(ca_crt)
        srv_ctx.verify_mode = ssl.CERT_REQUIRED

        self.cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.cli_ctx.load_cert_chain(cli_crt, cli_key)
        self.cli_ctx.load_verify_locations(ca_crt)

        self.rogue_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.rogue_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.rogue_ctx.load_cert_chain(rogue_crt, rogue_key)
        self.rogue_ctx.load_verify_locations(ca_crt)

        self.coord = ClusterCoordinator()
        self.server = ClusterMtlsServer(self.coord, srv_ctx)
        self.server.start()

    def tearDown(self):
        self.server.stop()
        self._tmp.cleanup()

    def test_verified_mtls_dispatch(self):
        lease = self.coord.issue_lease("node-a", self.cli_fp, ttl_s=30.0)
        payload = b"ryzova-universal-os"
        out = dispatch_with_local_fallback(self.server.address, self.cli_ctx, lease.generation, "sha256", payload)
        self.assertEqual(out["executor"], "remote-mtls")
        self.assertIn(out["tls_version"], ("TLSv1.3", "TLSv1.2"))
        self.assertEqual(out["result"]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_revoked_lease_falls_back_locally(self):
        lease = self.coord.issue_lease("node-a", self.cli_fp, ttl_s=30.0)
        self.coord.revoke_cert(self.cli_fp)
        out = dispatch_with_local_fallback(self.server.address, self.cli_ctx, lease.generation, "byte_count", b"12345")
        self.assertEqual(out["executor"], "local-fallback")
        self.assertEqual(out["fallback_reason"], "cert-revoked")
        self.assertEqual(out["result"]["bytes"], 5)

    def test_stale_generation_and_expired_lease(self):
        l1 = self.coord.issue_lease("node-a", self.cli_fp, ttl_s=0.05)
        l2 = self.coord.issue_lease("node-a", self.cli_fp, ttl_s=0.05)
        stale = dispatch_with_local_fallback(self.server.address, self.cli_ctx, l1.generation, "byte_count", b"abc")
        self.assertEqual(stale["fallback_reason"], "stale-generation")
        time.sleep(0.08)
        expired = dispatch_with_local_fallback(self.server.address, self.cli_ctx, l2.generation, "byte_count", b"abc")
        self.assertEqual(expired["fallback_reason"], "lease-expired")

    def test_untrusted_client_cert_rejected_at_tls(self):
        # Observe the real server handshake. The client's first write can
        # race the TLS 1.3 alert and see a reset instead of an SSL error.
        failures = queue.Queue()
        wrap = self.server.ssl_ctx.wrap_socket

        def observe(*args, **kwargs):
            try:
                return wrap(*args, **kwargs)
            except ssl.SSLCertVerificationError as exc:
                failures.put(exc.verify_code)
                raise

        with patch.object(self.server.ssl_ctx, "wrap_socket", observe):
            out = dispatch_with_local_fallback(self.server.address, self.rogue_ctx, 1, "sha256", b"test")
            self.assertEqual(failures.get(timeout=3), 20)  # unable to get local issuer
        self.assertEqual(out["executor"], "local-fallback")
        self.assertIn(out["fallback_reason"], ("SSLError", "ConnectionResetError"))
        self.assertEqual(out["result"]["sha256"], hashlib.sha256(b"test").hexdigest())


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestClusterMtls)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"status": "PASS" if res.wasSuccessful() else "FAIL", "tests_run": res.testsRun}))
    raise SystemExit(0 if res.wasSuccessful() else 1)
