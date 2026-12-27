# TOS1-M15 · Terminal Objective-C runtime

M15 continues `team/compact-macos/tos1-m1-bundles` from the M14 implementation
`a8b503bb6b6d72451a8edd3ccf6abbf7aaa58df8`. It adds an explicit, single-process
profile to the Compact macOS runtime. Shared shell routing and the graphical
application runtime are unchanged.

## Launch

    compact-macos-m8 --objc ./objc-probe -- probe
    ./bundle-runner --objc ./Counter.app -- probe

The first command runs in Ryzova. The second uses the hosted test runner.
Specify a thin Intel or ARM64 Mach-O, a universal file or an application
bundle that resolves to such a file. The caller supplies argv. The original M15 API runs one image.
[M19](TOS1-M19.md) extends the terminal launcher with optional private
dylibs and bounded stdin. GUI, file grants, live streams and parallel
batches remain separate. Output uses the existing bounded services
such as puts. Unsupported calls can stop execution. Descriptor reads and writes
require explicit M19 stdin mode.

## Execution model

* Use the M14 loader for one MH_EXECUTE with the exact libSystem.B.dylib
  and libobjc.A.dylib install names in /usr/lib. Preserve library ordinals
  for both classic and chained fixups. No host libobjc, code loading from
  guest paths or host function pointers are involved.
* Before entering guest code, read the image class list, validate the
  superclass and metaclass graph, index direct or selector-relative method
  entries and canonicalize selector references. Check each implementation
  against the image's __text range and ARM64 instruction alignment.
* objc_msgSend and objc_msgSendSuper2 transfer to the interpreted method
  with the original return point, self, selector and argument registers.
  The interpreter's instruction budget still applies. Nil sends return zero.
  Unknown selectors on live receivers stop execution. M19 caches lookup by starting class and selector. A new
  method invalidates inherited hits. Replacement and same-encoding method
  exchange update stable records so the next send sees the change.
* Dynamic registration supports objc_allocateClassPair with zero extra
  bytes and objc_registerClassPair. Instances use class_createInstance
  and object_dispose. Disposal clears the bytes and invalidates the handle
  for the rest of the launch. The runtime checks the stored isa on use.
  The class, selector and method tables are private to one invocation.
* The import handlers in `m15_dispatch.h` define the supported introspection
  and mutation calls. Examples include class_getInstanceMethod,
  class_getClassMethod, class_addMethod, class_replaceMethod and
  method_setImplementation. Dynamic handles are opaque. Method type strings
  support integer, object, class, selector and C string registers, up to
  four explicit arguments, with optional numeric offsets. Void returns
  are allowed. The runtime cannot infer a native function's actual ABI
  from its address. The caller must provide matching implementations.

The 4 MiB mapped-image budget is unchanged. Per launch the limits are
16 classes including static classes, 128 static selector references,
128 methods, 320 interned strings of 1 to 127 printable non-space ASCII
bytes and 128 cumulative instances of at most 4096 bytes each. A pinned
128 KiB guest heap block holds 40 KiB of string copies and 88 KiB of
16-byte-aligned object storage. Either limit can be reached first.
Guest memory remains guest-writable. These checks do not enforce C
object bounds or validate every ivar or instruction.

## Compatibility boundary

This profile targets standalone root classes with fixed ivar layouts.
It does not implement Foundation, AppKit, ARC, autorelease pools, weak
references, categories, protocol dispatch, automatic load or initialize,
forwarding, exceptions, blocks, floating-point or aggregate method ABIs,
variadic dispatch, runtime threading or the shared cache. Unsupported
programs can be rejected during loading or at a call. Signature envelopes
do not establish authenticity. There is no general macOS application,
video editor, GPU or physical hardware qualification.

## Reproduction

    python3 -B -m unittest discover -s tests -p 'test_tos1_m15_objc.py' -v
    MAC_M8_REFERENCES=references python3 -B -m unittest discover -s tests -p 'test_tos1_m15_objc.py' -v

The first command builds the hosted runner with UBSan and exercises generated
Mach-O programs without the Darwin SDK. The two Mac-image tests require
the second invocation with current reference artifacts unpacked into
`references/macos-m8-jq-x86_64` and `references/macos-m8-jq-arm64`.
They exercise direct, bundle, FAT32 and FAT64 launches and malformed
class lists, graph edges, selector slots and method entries.

The Compact macOS M8 workflow builds the original
`scripts/compact_macos_m15_probe.m` on each reference Mac. It checks a real
ivar update through an overridden method and super send, builds a subclass
at runtime, calls and replaces an implementation, tests nil, and disposes
both objects. Success requires exit 0, the single line `Ryzova15` on stdout
and empty stderr. The hosted audit verifies the source and executable
SHA-256 values and repeats each launch around a failed load in the same
arena. The native job verifies the programs and both output streams by
SHA-256 and checks the success markers after booting the source-built
AMD64 guest. Inspect `objc_probe`, `objc` and `tos1_m15` in the respective
receipts. Older references without M15 do not qualify this path.
