<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 M34 · Files and documents

M34 extends the [M33 foreground shell](TOS1-M33.md) with one optional
writable volume. The volume is a dedicated file on the launcher's
filesystem. Its two logical directories, file contents, moves and Trash
survive a new shell process, independently of the desktop preferences file.

## Start a session

Add one volume line to a trusted catalog. Separate fields with tabs.

```text
app	lk.tide	Tide	txt	tide	/usr/glenda/Tide.app
file	Intro.txt	/usr/glenda/Intro.txt
volume	Notes	Shelf	/usr/glenda/papers.rfs
```

Use a matching shell and a fresh, dedicated volume path. In Ryzova rc run

```sh
m=/amd64/bin/compact-macos-m8
ryzgui auto $m -G --demand 8 --shell 960 540 /usr/glenda/apps.tsv /usr/glenda/desk.state
```

The last argument may be a dash for volatile desktop preferences. The
volume still persists. A catalog without a volume retains the M33 behavior.
The labels Notes and Shelf are examples. They must be distinct from each
other, granted folders and the reserved Trash view. Do not grant the
volume or state file as another catalog item. All registered clients in
this session share access to the volume. Use trusted applications.

## Finder

Choose **File** in the title bar. **New document** asks for a name including
its extension, creates an empty file and opens the editor. **Edit text**
loads the selected UTF-8 document. **Copy to folder** can also import a
read-only M33 snapshot. Choose the destination in the name panel. **Move**
switches directories. **Move to Trash** reserves the original path and
hides the file from normal views. Choose the Trash view and **Restore** to
return it. There is no permanent delete operation. Open continues to use
the LaunchServices association.

| Context | Keys | Action |
| --- | --- | --- |
| Finder | Ctrl-T, Ctrl-E, Ctrl-R | New, Edit, Rename |
| Finder | Ctrl-C, Ctrl-B, Ctrl-X | Copy, Move, Trash or Restore |
| Name | Ctrl-A, Tab, Enter, Escape | Clear, switch destination where permitted, accept, cancel |
| Editor | Arrow keys, click, Ctrl-A, Ctrl-E | Move by scalar or visual row, place caret, logical line start or end |
| Editor | Backspace, Delete, Enter, Tab | Delete previous or next scalar, insert newline or tab |
| Editor | Ctrl-Z, Ctrl-Y | Undo, redo |
| Editor | Ctrl-S, Ctrl-O, Ctrl-R | Save, Save as, reload the stored version |
| Editor | Escape or Done | Close, or prompt to keep editing, discard or save |

Terminal capture reserves some control keys and translates escape
sequences. Use the visible buttons or direct WS31 events for such actions.
The editor preserves UTF-8 and handles cursor boundaries per Unicode scalar.
Shell chrome uses the M33 printable ASCII atlas with a question mark for
unsupported glyphs. Full shaping, IME and rich text layout are outside this
profile. NUL-containing and malformed text are refused by the editor.
Binary files remain accessible through NSData.

## Guest Objective-C profile

Use the existing shell client profile and process events at frame boundaries.
NSFileManager (Foundation or AppKit re-export) responds to defaultManager.
NSDocument (AppKit) accepts new or alloc and init. The two classes are also
available through objc_getClass. Directory names are the exact volume
labels. Path arguments are NSString values such as Notes/Coast.txt. They
are never interpreted as host paths. NSFileManager cannot read raw M33
grants. The existing ryz_ls_next and ryz_ls_read remain available for
documents explicitly opened via LaunchServices.

| Object | Supported selectors |
| --- | --- |
| NSFileManager | fileExistsAtPath:, contentsAtPath:, contentsOfDirectoryAtPath:error:, createFileAtPath:contents:attributes: |
| NSFileManager | copyItemAtPath:toPath:error:, moveItemAtPath:toPath:error:, ryz_trashItemAtPath:, ryz_restoreItemAtPath: |
| NSDocument | fileName, displayName, isDocumentEdited, readFromFile:ofType:, revertToSavedFromFile:ofType:, writeToFile:ofType:, saveDocument: |
| NSDocument | dataOfType:error:, readFromData:ofType:error:, ryz_text, ryz_replaceText:, ryz_undo, ryz_redo, ryz_revision, ryz_save, ryz_reload |

Use nil attributes, error slots and type hints. No NSError objects or type
conversion are provided. Use ryz_save for a Boolean success result. A new
path uses create-only semantics. A write to the bound document must still
match its ID and revision. A conflict leaves the edited buffer intact.
Save as can preserve that buffer under a different name. Reload or revert
explicitly discards local changes. A manager move invalidates an existing
binding. Read the new path to rebind. A move or trash is refused while an
open event for that file is pending.

## Limits and disk format

- Up to 32 total files including grants and Trash, at most 24 per writable
  directory including its trashed items, 4095 bytes per file, and 127 UTF-8
  bytes per logical path. Names use ASCII case folding for duplicate
  detection. Single-level names cannot start with a dot or contain a path
  separator, colon or ASCII control character.
- Each document keeps a saved baseline plus 12 in-memory history states.
  Only explicit saves commit edited content. Selection, app routing and
  directory views continue to use the separate M33 state file.
- The broker serializes mutations. The file contains two alternating
  little-endian banks of 135700 bytes. The first empty bank is generation
  one. After a second commit the file occupies 271400 bytes. Each bank
  holds RFS1, generation, count and a reserved word, then 32 records and a
  trailing FNV-1a checksum. Each 4240-byte record contains revision, Trash
  flag, byte count, a reserved word, 128 bytes of name and 4096 bytes of data.
  Unused bytes are zero. File slots are stable across renames.
- A new generation is written to the older bank before becoming visible.
  The latest complete valid generation wins at startup. Unknown or
  doubly damaged nonempty files fail closed. An uncertain I/O result blocks
  further writes until reopen. The checksum detects accidental damage.
  The volume has no encryption or authentication. Trashed and previous
  versions remain on disk.
- Use a single writer. Hosted POSIX additionally checks regular files,
  rejects final symlinks and multiple links, locks and calls fsync. Native
  durability depends on the backing file server. The main M8 probe covers
  two launches in one boot. No general power-loss guarantee is
  made. This is a bounded document store, without POSIX directory
  passthrough, APFS support or a system-wide Finder service.

## Verification

```sh
python3 -B -m unittest discover -s tests -p test_tos1_m34_documents.py -v
```

The M8 pc64 probe uses a Mach-O writer which creates a draft, edits it,
undoes and redoes the edit, then saves a Sinhala and English note. A fresh
process reopens the saved file without typing. The probe checks the two
512 × 352 captures and compares the complete volume with an independent
Python encoding of generations two and three.

The independent document workflow builds the same native runner and pc64
kernel without upstream Mac artifacts. It puts the volume and preferences on
the guest disk, requests an HJFS sync and starts a third QEMU process from
that disk. It checks the persisted inputs before starting the shell without
input, then verifies the frame and unchanged volume and state. The reboot
stage has no HTTP fixture server. This is a synchronized disk test.
