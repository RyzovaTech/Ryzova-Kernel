<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M23 • Private Darwin filesystem and process runtime

M23 adds 41 import spellings to [M22](TOS1-M22.md) for thin x86-64 and
ARM64 Mach-O clients. Enable the extension with `--posix --vfs`. M22 alone
keeps its original read-only profile. The examples use the C fixtures
built in the M8 reference workflow.

    compact-macos-m8 --demand 1 --posix --vfs ./vfs23 -- probe files
    compact-macos-m8 --demand 1 --posix --vfs --child helper ./helper23 ./vfs23 -- probe process
    compact-macos-m8 --demand 1 --posix --vfs --read-only input ./data ./client -- client /input
    compact-macos-m8 --demand 1 --inspect --posix --vfs ./client

Keep the M22 option order. Place the optional child name and image directly
after `--vfs`, before stdin or a read-only grant. Inspection checks the main
image and its imports without starting a filesystem or opening the helper.

## Namespace and storage

Each launch starts in a fresh writable root with an empty /tmp. The optional
read-only grant appears as an immutable root entry. The name tmp is reserved.
Paths resolve against virtual nodes only. They accept repeated slashes and
dot components, clamp .. at root, and use bytewise case-sensitive matching.
Limits are 1,023 bytes per path, 255 per component, 64 live nodes including
the root, tmp and any grant, 16 descriptors per process and four directory
streams. Directories in use return EBUSY on removal.

The [import list](../ryzova/compat/macos/m23_types.h) includes directory
iteration, relative *at operations, Darwin LP64 stat variants and identity
queries. The guest has uid 501, gid 20 and initial umask 022. Permission
checks use the owner bits. Timestamps are zero. Names have no symlinks,
hard links, mounts, Unicode normalization or host lookup. getcwd requires
a caller buffer. fsync on a private file succeeds in memory only.

Regular files use sorted sparse 4 KiB blocks. Each file can reach 1 TiB
logical length. The namespace shares 512 blocks (2 MiB of payload) outside
the resident guest page budget. A write reserves missing blocks before
changing data or offsets. Quota exhaustion yields ENOSPC. Reads from holes
return zeros. Shrinking clears the retained tail. Descriptions preserve
unlinked or replaced files until the last close. dup and inherited descriptors
share offsets and append state. Positioned I/O preserves the offset.
All private contents disappear when the top-level guest exits.

## Child execution

posix_spawn accepts a single configured name, also spelled ./name. This is
an explicit image grant independent of the virtual directory tree. The child
runs synchronously in a separate same-CPU interpreter with its own 1 MiB
resident page budget, no swap, no auxiliary dylibs and no nested spawn.
The parent stays resident. Runtime structures and filesystem storage cost
extra host memory. A launch permits eight successful children total.

The helper receives a copy of cwd and umask, the shared namespace and open
descriptions except FD_CLOEXEC slots. It has separate memory, errno and
descriptor slots. Supply 1–32 arguments within 12 KiB, empty or null envp,
and null file actions and attributes. Unsupported options return an error
number directly. An unavailable or mismatched name returns ENOENT. A failed
helper execution returns ENOEXEC and can leave prior writes visible.

The root PID is 1000. Children receive 1001 through 1008. wait and waitpid
consume completed statuses once. waitpid accepts a specific child or -1
and flags 0 or WNOHANG. Status encodes the low eight exit bits. No host
process is started. Concurrent scheduling, fork, signals and job control
remain outside this profile.

## Verification

    python3 -B -m unittest discover -s tests -p 'test_tos1_m23*.py' -v

Set MAC_M8_REFERENCES to the directory containing both extracted
macos-m8-jq-* references for Mac-built cases. Each Mac compiles the
[parent and helper](../scripts/compact_macos_m23_probe.c) and runs both
workloads in fresh temporary directories. The file case prints Ryzova23.
The process case verifies shared offsets, close-on-exec and child exit 37,
then prints parentchild. The M8 fresh boot downloads and checks the four
images and runs both workloads on each CPU profile. The tos1_m23 section of
qualification.json records digests and counters. M22 and M20 counters
describe the parent. M23_VFS covers the namespace, waits and child peak.
The fresh session allows 15 additional seconds per CPU for this work.

Add [M24](TOS1-M24.md) for task-local Mach rights, named mailboxes,
XPC objects and synchronous Ryzova service requests.
