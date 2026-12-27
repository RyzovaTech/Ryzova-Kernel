<!-- SPDX-License-Identifier: GPL-3.0-only -->
# K10 — Large application inspection and foundations audit

The first step toward VS Code and Final Cut Pro is measuring the binary
that the loader actually sees. Run these commands in a Ryzova workspace
containing a copy you are entitled to inspect.

```sh
ryz inspect --large ./Code.exe
ryz inspect --large 'Final Cut Pro.app'
```

The second command illustrates bundle selection. Actual Final Cut Pro
compatibility and even its precise image layout remain untested. A valid
bundle needs a readable plist and a supported executable slice. For a
universal binary the existing selector prefers AMD64, then ARM64.

A successful line ends with `check=metadata execution=off signature=unverified`.
The command uses a read-only descriptor and never loads named dependencies,
runs code or initializers, validates trust, or grants execution. Counts can
include imports whose APIs the runtime does not implement. Unknown Mach-O
commands are skipped after framing checks. This is a bounded inventory,
not a full binary validator. Ordinary inspect, plan, open and GUI entry points
retain their own admission policy, including [K9](TOS1-K9.md) private DLLs.

## Bounds and evidence

* The native reader caches eight 4 KiB pages. It limits both requested
  metadata and page fills to 4 MiB per selected image. The printed
  `metadata_bytes` counts bytes fetched into this cache, excluding plist and
  universal selection. The virtual span does not determine host allocation.
* AMD64 PE32+ uses W14's shared lookup walker, up to 96 sections and
  256 descriptors and 16,384 slots per import table, including a separate
  delay table. The 32-bit SizeOfImage field cannot describe a 128 GiB EXE.
  W15's 100 GiB sparse address-space experiment measures a different limit.
* Intel and ARM64 Mach-O use M15's shared command walker, up to 64 segments,
  4,096 load commands, 4,096 sections, 256 dylibs and 128 GiB virtual span
  excluding the page-zero reservation. The slice selector limits each
  universal candidate to 0xffffffff bytes. The host fixture is a synthetic
  320 MiB ARM64 image with 50 library references. It contains no Apple code.
* The native QEMU suite requires `K10_INSPECT_OK` after the K9 PE fixture,
  a 16 KiB Mach-O fixture with a 320 MiB virtual span and an execution
  refusal. W13 separately checks the pinned Microsoft Code.exe 1.151.1
  between SHA-256 receipts, requiring 240087040 image bytes, 15 sections,
  537 ordinary and 735 delay slots, and `K10_VSCODE_METADATA_OK`. All
  previous refusal and recovery checks remain mandatory.

## Reproduce on an AMD64 Linux host

Use GCC with ASan and UBSan, OpenSSL and Python 3.12. Pick a new output
directory for each run.

```sh
python3 -B scripts/core_foundations.py --output /tmp/ryz-k10-evidence
```

The job builds 14 C programs and runs 10 Python programs. W19 and the
release evaluator require explicit evidence paths. The driver creates
results in a new directory and cross-checks W14 and M15 against the
sanitized launcher, including malformed images and bundle recovery.
Tracked results are examples for the dashboard. The CI artifact is the
record for that run. Host timings under instrumentation are diagnostic.

Two negative controls matter. The historical Q9 evaluator must reject
both archived data sets at the original 5 s p95 limit. A fresh native QEMU
run supplies the current performance evidence independently. The RC evaluator
must keep publication disabled, including when physical hardware receipts
are absent. Passing this audit does not authorize a release.

## Remaining engineering

[K13](TOS1-K13.md) adds eager private delay binding and demand-paged
Mach-O bundle selection. The other foundations remain isolated host experiments. The JIT benchmark
matches exactly one loop. General translation, production paging and swap,
general Windows dynamic loading, Electron and V8, full macOS frameworks, Objective-C
runtime integration, graphics, codecs and hardware qualification remain open.
A future application claim needs the real binary, a reproducible workload
and verified output, resource limits and recovery.
