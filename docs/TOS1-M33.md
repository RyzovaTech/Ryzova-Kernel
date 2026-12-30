<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 M33 · LaunchServices and the desktop shell

The M33 shell owns the WS31 connection throughout a foreground session.
Finder and Dock are broker views. No application process is required to keep
the screen up. Starting a registered application starts a real interpreter
process with a private pager and the M32 IPC and pasteboard profile. Opening
another document reuses the running process. The existing fixed
[workspace](TOS1-M32.md) launch still works independently.

## Launch

Use a trusted local catalog, a dedicated state file and matching shell-aware
builds of compact-macos-m8, ryzgui and libdraw. For example, in Ryzova rc

```sh
m=/amd64/bin/compact-macos-m8
ryzgui auto $m -G --demand 8 --shell 960 540 /usr/glenda/apps.tsv /usr/glenda/desk.state
```

The numbers give the page budget per interpreter in MiB (1–64) and the
logical screen size (480 × 320 to 1024 × 800). Use capture in place of auto
for redirected terminal input and a final PPM. The state path may be a dash
for a volatile session. All paths in the catalog are relative to the
launcher's working directory or absolute. Use actual tabs between fields.

```text
app	lk.ryzova.notes	Notes	txt,md	notes	/usr/glenda/Notes.app
app	lk.ryzova.viewer	Viewer	md,card	view	/usr/glenda/Viewer
file	Welcome.txt	/usr/glenda/Welcome.txt
folder	Trips	/usr/glenda/Trips
font	/usr/glenda/UI.ttf
```

Register one to four thin M20-compatible images or M1–M4 bundles containing
such an image. App fields give the unique bundle identifier, display name,
extension list without dots, scheme list and image path. A dash disables
a list. App order assigns logical IDs 1–4 and breaks handler ties. The
catalog explicitly grants associations. For bundles, the existing checked
Info.plist resolver selects CFBundleExecutable. Do not put untrusted paths
or system directories in the catalog. A document entry only grants a name
and a read-only byte snapshot. Folder entries add a single level of visible
regular files with names like Trips/Island.txt. Hosted folder scans skip
symlinks and multiply linked files. Hidden files, subdirectories and files
larger than 4095 bytes are skipped. An explicitly named oversized file is
an error. Limits are four folders, 32 documents, 32 KiB of catalog text and
one optional M28 TrueType face. Shell chrome uses a printable ASCII atlas
with a Grid fallback. Unicode names and data retain their original bytes.
Case matching folds ASCII only.

## Finder and Dock

- Click a Finder entry to select it. Click a selected row again or use
  Open. Type to filter. Backspace edits the filter. Escape clears it or
  hides Finder. Choose a sidebar item or press Tab to cycle views.
- Use the arrows or Ctrl-N and Ctrl-K to move, Enter to open, Ctrl-P to
  favorite a document or pin an app. Choose Open with or Ctrl-O to cycle
  the default for that extension. Recent documents retain the last eight
  distinct names. Drag the title bar to reposition Finder.
- Toggle Finder with its Dock icon or Ctrl-F. Click an app to launch,
  activate or hide it. A secondary click pins or unpins it. Unpinned
  running apps stay on the Dock until they exit.
- Use Hide or Ctrl-G, Quit or Ctrl-W, and Night or Ctrl-L. Events outside
  Finder are handed to active applications when Finder is closed. Pointer
  capture lasts until release. Terminal capture also accepts raw control
  bytes. End the display session with Ctrl-D in capture mode.

## Application services

See [m33_launch.h](../ryzova/compat/macos/m33_launch.h). The six libSystem
extensions bind only in shell clients. ryz_ls_resolve returns the handler
ID or zero. ryz_ls_open and ryz_ls_launch return an accepted ID or zero.
Success means queued for the next frame boundary. A missing or invalid
image can still fail at load time. ryz_ls_pin sets the caller's pin.
NSWorkspace supports launchApplication: and openFile: for NSString values.
NSRunningApplication supports localizedName and bundleIdentifier.

Each application has eight pending open events independent of its M32
inbox. ryz_ls_next copies a logical name or URL (up to 255 bytes plus
the trailing NUL) and sets the current document. ryz_ls_read copies its
snapshot, including embedded zeros. Both report required size without
consuming on short buffers. Empty documents have zero length. URLs carry
only text and never cause network access. Applications should drain open
events before presenting each frame and return when ryz_ws_step returns
zero. The shell accepts at most 128 worker starts. M32 presentation and
traffic budgets still apply. Workers cooperate at frame boundaries.

## Persistence and limits

Two alternating 192-byte records store generation, catalog fingerprint,
window group order, live and hidden masks, Finder position and view, theme,
pins, stars, recents, defaults and the most recent document per application.
The broker checkpoints changed state before waiting for the next input.
Checksums detect accidental damage. The previous valid generation can
recover a partially written slot. Unknown nonempty files are refused.
Use a dedicated single-writer state file. POSIX also locks it and calls
fsync. Native durability depends on the backing file server. A changed
catalog or list of document names starts a fresh session. A restart launches
fresh applications and reissues the remembered file. Pasteboard data, URL
parameters, application memory, window contents and unsaved edits are not
stored. A crash in one interpreter is reported in the shell.

This is a scoped desktop for registered Ryzova clients. It does not install
system-wide handlers, run a login daemon, implement general Finder file
mutation or admit arbitrary macOS apps.

## Verification

```sh
python3 -B -m unittest discover -s tests -p test_tos1_m33_shell.py -v
```

The native M8 check launches Finder twice on one source-built pc64 boot.
The first session stars Island.txt and opens a bundle. Its client validates
the document contents, metadata and handler selection before painting.
The second starts from the saved desktop. The checker verifies both final
rasters, capture counts, input digests and an independently encoded pair of
checkpoint records. This verifies process restart within a boot.
