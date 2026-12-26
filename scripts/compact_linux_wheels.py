# SPDX-License-Identifier: GPL-3.0-only
"""Install an offline, SHA-256 locked set of stored pure Python wheels."""
import base64
import csv
import hashlib
import io
from pathlib import Path
import re
import shutil
import sys
import zipfile


def check(condition, message):
    if not condition:
        raise ValueError(message)


def key(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_limited(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    check(len(data) <= limit, "input too large")
    return data


def unpack(raw, prefix):
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        for info in wheel.infolist():
            name = info.filename
            parts = name.split("/")
            check(name == info.orig_filename and len(name) <= 160 and len(parts) <= 10
                  and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", p) for p in parts),
                  "unsafe path")
            check(not parts[0].endswith(".data") and not name.lower().endswith(
                (".so", ".pyd", ".dll", ".pth", ".pyc")), "unsupported payload")
            if parts[0].endswith(".dist-info"):
                check(parts[0] == prefix, "unexpected distribution")
            check(info.compress_type == zipfile.ZIP_STORED and info.file_size <= 65536
                  and info.compress_size == info.file_size and not (info.flag_bits & 1)
                  and (info.external_attr >> 16) & 0o170000 in (0, 0o100000), "unsupported member")
            check(name not in files and len(files) < 96, "duplicate or too many files")
            files[name] = wheel.read(info)
    record = prefix + "/RECORD"
    seen = set()
    for path, digest, size in csv.reader(io.StringIO(files[record].decode())):
        check(path in files and path not in seen, "bad RECORD path")
        seen.add(path)
        if path == record:
            check(not digest and not size, "RECORD must not hash itself")
        else:
            data = files[path]
            expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            check(digest == "sha256=" + expected and size == str(len(data)), "bad RECORD hash")
    check(seen == files.keys(), "incomplete RECORD")
    return files


def headers(raw):
    fields = {}
    for line in raw.decode().splitlines():
        if not line:
            break
        field, sep, value = line.partition(":")
        check(sep and not line[0].isspace(), "unsupported metadata")
        fields.setdefault(field.lower(), []).append(value.strip())
    return fields


def install(lock, target):
    # The lock and wheels must reside in a trusted, read-only directory.
    # Publish into a new directory on an exclusively held writable mount.
    files, versions, required = {}, {}, []
    for line in read_limited(lock, 4096).decode("ascii").splitlines():
        digest, filename = line.split()
        match = re.fullmatch(r"([A-Za-z0-9_]+)-([0-9]+(?:\.[0-9]+)*)-py3-none-any\.whl", filename)
        check(match and len(versions) < 8, "expected a pinned py3-none-any wheel")
        name, version = match.groups()
        raw = read_limited(lock.parent / filename, 262144)
        check(hashlib.sha256(raw).hexdigest() == digest, "lock digest mismatch")
        prefix = name + "-" + version + ".dist-info"
        batch = unpack(raw, prefix)
        meta = headers(batch[prefix + "/METADATA"])
        wheel = headers(batch[prefix + "/WHEEL"])
        check(wheel.get("tag") == ["py3-none-any"] and wheel.get("wheel-version") == ["1.0"]
              and wheel.get("root-is-purelib") == ["true"], "unsupported wheel")
        check(len(meta["name"]) == 1 and key(meta["name"][0]) == key(name)
              and meta["version"] == [version] and key(name) not in versions, "identity mismatch")
        if "requires-python" in meta:
            check(len(meta["requires-python"]) == 1, "unsupported Python constraint")
            current = sys.version_info[:3]
            for clause in meta["requires-python"][0].split(","):
                bound = re.fullmatch(r"(>=|<=|==|!=|<|>)([0-9]+(?:\.[0-9]+)*)", clause.strip())
                check(bound, "unsupported Python constraint")
                op, number = bound.groups()
                parts = tuple(map(int, number.split(".")))
                check(len(parts) <= 3, "unsupported Python constraint")
                v = parts + (0,) * (3 - len(parts))
                check({">=": current >= v, "<=": current <= v, ">": current > v,
                       "<": current < v, "==": current == v, "!=": current != v}[op],
                      "Python version mismatch")
        versions[key(name)] = version
        required.extend(meta.get("requires-dist", []))
        check(not files.keys() & batch.keys() and len(files) + len(batch) <= 128, "file conflict")
        files.update(batch)
    check(files, "empty lock")
    for req in required:
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)\s*==\s*([0-9]+(?:\.[0-9]+)*)", req)
        check(match and versions.get(key(match[1])) == match[2], "expected exact locked dependency")
    stage = target.with_name(target.name + ".installing")
    check(not target.exists() and not target.is_symlink(), "destination exists")
    stage.mkdir()
    try:
        for name, data in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as out:
                check(out.write(data) == len(data), "short write")
        stage.rename(target)
    except BaseException:
        shutil.rmtree(stage)
        raise
    return sorted(name + "==" + version for name, version in versions.items())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: compact_linux_wheels.py LOCK NEW_DIRECTORY")
    print("installed", *install(Path(sys.argv[1]), Path(sys.argv[2])))
