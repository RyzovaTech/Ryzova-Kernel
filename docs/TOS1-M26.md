<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M26 • CoreFoundation and Foundation for paged Mach-O programs

Append `--foundation` to the [M25 profile](TOS1-M25.md). The flag also
enables M21 Objective-C metadata. Use a thin ARM64 or x86-64 executable.

    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation ./foundation26 -- probe bridge
    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation ./foundation26 -- probe plist

The [reference program](../scripts/compact_macos_m26_probe.m) prints
`CF+Foundation` or `BinaryPlist` and exits with status zero on success.
The second command writes and removes m26-test.plist in the private M23
filesystem. On a Mac the reference job uses an isolated temporary directory.

## What the linker accepts

Only the main image can import the canonical system install names for
CoreFoundation (version A) and Foundation (version C), including their
unversioned paths. The guest gets a bounded implementation inside Ryzova.
The linker never loads a host framework. AppKit and arbitrary framework
paths still fail. CF-only programs can omit libobjc. Unknown imports fail
resolution. Earlier profiles retain their existing boundaries.

The [symbol table](../ryzova/compat/macos/m26_types.h) lists 56 additional
function names, 14 class names including the compiler's constant integer
class, and the supported data symbols. Framework calls use the import
ordinal and bound symbol mask. M21 keeps dispatching guest-defined classes.
Foundation uses the same interned selectors, the same guest memory checks,
and a separate table of built-in methods. The M23 child profile has its own
object table and pools.

## Shared values

| Value | Implemented operations |
| --- | --- |
| NSString and CFString | UTF-8 input and output, UTF-16 length and indexed code units, literals, equality, append and copy |
| NSArray and CFArray | Create, count, index, first and last, append, remove, immutable and mutable copies |
| NSDictionary and CFDictionary | String keys, lookup by content, replace, remove, shallow snapshots and keyed subscripts |
| NSNumber and CFNumber | Signed integer creation and width conversion, compiler integer literals and Boolean singletons |
| NSData and CFData | Raw byte spans including zero bytes, append, pointers, equality and private file reads and writes |
| NSDate and CFDate | Create and retrieve a binary64 interval relative to the reference date via XMM0 or D0 |
| NSPropertyListSerialization and CFPropertyList | Encode and decode bplist00 trees of supported immutable values |

CF and NS views use a single object identity. The profile implements a
[subset of toll-free bridging](https://developer.apple.com/library/archive/documentation/CoreFoundation/Conceptual/CFDesignConcepts/Articles/tollFreeBridgedTypes.html).
Callers own Create, Copy, alloc and new results. Getters borrow. Containers
retain their values and copy mutable string keys. A pending autorelease
reserves a reference until the matching pool drains. Both @autoreleasepool
and NSAutoreleasePool support nesting. Use manual reference counting.
The tests compile with `-fno-objc-arc` and `-fno-objc-exceptions`.

The [binary plist codec](../ryzova/compat/macos/m26_plist.h) shares the
M3 structural reader, offset checks and Unicode conversion. A temporary
reference per object preserves aliases. The decoder rejects duplicate keys,
unreachable entries, invalid references and cycles. Output uses one-byte
object IDs and two-byte offsets. Files use M23 permissions and quota checks.
Atomic writes prepare the replacement before detaching the previous node.

## Limits and verification

Each task has 128 live slots including two Boolean singletons and any
materialized constants, 24 entries per container, 16 levels of nesting,
16 pools and 512 deferred releases. A string, data value or encoded plist
can hold up to 4,095 bytes. Guest byte pointers use demand-paged storage.
Strings exclude embedded NUL and compare exact UTF-8 bytes. Use NSData
for arbitrary binary input. Mutable operations can invalidate byte views.

The profile excludes XML plists, real-valued NSNumber objects, custom
allocators and callbacks, NSError construction, arbitrary Cocoa subclasses,
ARC guarantees, locale services, GUI frameworks and host file access.
CF collection constructors require their kCFType callback tables.
Graph limits, unsupported messages and ownership violations stop the guest.
Invalid binary plist input returns a null result. M26_FOUNDATION reports
live nonconstant objects and pending releases before teardown.

    python3 -B -m unittest discover -s tests -p 'test_tos1_m26*.py' -v

Set MAC_M8_REFERENCES to the parent of both extracted Mac M8 reference
folders to include Clang-built images. The independent plistlib test
decodes a Python-generated binary and verifies the guest's re-encoding.
The native M8 test compares both Mac image digests, four output digests,
exit status, dispatch, pool, file and codec counters after a fresh boot.
Its evidence is stored in tos1_m26 in qualification.json.

Continue with [M27 bitmap rendering](TOS1-M27.md) for the optional CoreGraphics profile.
