<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K15 · Private DLL export forwarding

An AMD64 console program can import `value` from `relay.dll` even when
the implementation lives in `calc.dll`. Supply both files explicitly.
The guest demand linker resolves the forwarder when preparing the launch.
The interpreter then calls the final guest code through the ordinary or
delay import slot. It opens only the files supplied on the command line.

## Try it

Generate the example files on AMD64 Linux with GNU binutils supporting
i386pep. Run these commands from the repository root.

```sh
python3 -B -m unittest discover -s tests -p 'test_core_demand.py' -k k15 -v
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from core_link import linked_forwarder, forward_images
out = Path('artifacts/k15')
out.mkdir(parents=True, exist_ok=True)
linked_forwarder(out)
forward_images(out)
PY
```

Copy the files into one directory in a source-built AMD64 guest. The
first command must fail even though `calc.dll` exists in that directory.
The next preview reports `forwarders=on`. Both launches should return zero.

```rc
ryz plan --demand 1 --dll relay.dll fwd.exe
ryz plan --demand 1 --dll calc.dll --dll relay.dll fwd.exe
ryz open --demand 1 --dll relay.dll --dll calc.dll fwd.exe
ryz open --memory 1 --demand 1 --dll worker.dll --dll via.dll --dll front.dll --dll mid.dll chain.exe
```

The first program uses unmodified GNU linker output. The relay has a
trapping stub. The program calls through `CaLc.answer`, subtracts 42 from
the result and returns. An additional host test uses LLVM's `calc.#1`.
Set `LLD_LINK` to an absolute path if `lld-link` is outside PATH.

The second program exercises 537 ordinary and 735 delay imports. All
traverse three forwarders from front through via and mid to worker.
The client checks that the delay handle still identifies front. Worker
moves to a different guest base and checks its relocated data pointers.
The client repeats calls after evicting pages from its 1 MiB guest pool.
The host test covers all 24 DLL argument orders. U1 requires both
`K15_GNU_OK` and `K15_CHAIN_OK` in the guest transcript.

## Admission and accounting

* An export address inside the export directory identifies a forwarder.
  Its entire NUL-terminated string must fit after the 40-byte directory
  header and inside that directory. Linker metadata must be file-backed
  and separate from patched words. Other exports must name backed RX code.
* Use exactly one period between the DLL stem and the target. Stems allow
  1–91 ASCII letters, digits, underscores or hyphens. The loader adds
  `.dll` and matches grants without regard to ASCII case. Names are
  case-sensitive, 1–95 printable non-space ASCII bytes, excluding periods,
  slashes, backslashes and colons. A leading `#` selects a decimal ordinal
  from 1 through 65535, with no leading zero.
* Every declared forwarder must resolve. Self references, dependency cycles
  and unused grants fail before execution. A dormant export alone cannot
  justify an extra grant. The existing limits of four private DLLs, 2,048
  exports, 2,048 combined imports and 4,096 metadata page reads apply.
* Each export contributes at most one link to a temporary index. The two
  arrays add 16 KiB on AMD64 and are released before execution. Each import
  follows at most three links. Clean page fills reuse the resolved guest
  addresses. `K15_FORWARD` reports declared forwarder slots (`exports`),
  import slots using them (`forwarded`) and longest bound chain (`max_hops`).

[K9](TOS1-K9.md), [K13](TOS1-K13.md) and [K14](TOS1-K14.md) still govern
private loading, delay handles and rebasing. This profile adds no system
DLL search, host API access, dynamic loading, initializers or GUI support.
It does not qualify VS Code or another desktop application.
