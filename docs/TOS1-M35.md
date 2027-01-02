<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 M35 · NSTextView and TextEdit

M35 adds a multiline AppKit view, a small RTF codec and a document app for
the [M34 volume](TOS1-M34.md). The sample runs as a generated x86-64 Mach-O
bundle. Its buttons send actions to an NSTextView and its save path uses
NSDocument. It does not require a host text widget.

## Try the app

From a checkout with Python 3 and the tests directory, build a fresh session.
The builder refuses to replace an existing directory.

```sh
python3 -B scripts/compact_macos_m35_textedit.py session
```

Copy the contents of session to a dedicated writable directory in the
Ryzova guest. Change to that directory and run the matching native runner.

```sh
ryzgui auto /amd64/bin/compact-macos-m8 -G --demand 8 --shell 960 540 apps.tsv desktop.state
```

Choose Applications in Finder and open TextEdit. Three Tabs and Return
do this from a fresh desktop. A direct launch opens or creates
`Notes/Notebook.rtf`. Opening a saved .rtf through Finder sends its logical
path to the running app. Select a writable file from Notes or Archive.
An empty file is accepted. A malformed stream or unsaved changes leave the
current document intact. Save and retry the open request in Finder.

- Type text, drag across it and choose Heading, B, I, U or S. Without a
  selection, the style applies to new text. S toggles strikethrough.
- Arrows move by scalar or visual row. Shift extends selection on HID.
  Return and Tab insert a paragraph and a tab. Backspace and forward Delete
  remove a selection or one scalar. The view scrolls to keep the caret visible.
- Use the buttons for Cut, Copy, Paste, Undo, Redo and Save. Edit the bottom
  field to a fresh path such as `Archive/Letter.rtf` and choose Save As.
  **Save** still targets the bound file until Save As succeeds.
- A failed save leaves the edits in memory. Check the destination, use a
  shorter document or choose a fresh name after an external change.
  A first shell Quit warns about edited windows. A second consecutive Quit
  discards edits. Save explicitly before closing the host or ending the stream.
- For a smaller 512 × 352 guest, pass `--small` to the builder and use
  the corresponding shell dimensions. This toolbar omits Cut and S.
  The default built-in face has limited glyph coverage. Optionally pass
  `--font /path/to/face.ttf` for a trusted TrueType face that you may embed.
  The generated font catalog line must resolve in the target environment.

Command or Control with A, B, I, U, X, C, V, Z, Y and S work with HID.
Shift-V pastes plain text with the current typing style and Shift-Z redoes.
Raw WS31 text events also accept control codes 1, 2, 21, 24, 3, 22, 26,
25 and 19 respectively for select all, bold, underline, cut, copy, paste,
undo, redo and save. Code 20 toggles heading. Code 9 inserts a tab.
Terminal capture reserves Ctrl-C, Ctrl-D and Ctrl-Q for exit and maps
terminal arrow sequences to letters. Use the toolbar or direct WS31 input.

## Guest interface

The AppKit class is available through binding and Objective-C lookup.
It participates in the M30 view hierarchy, hit testing, window focus,
button actions, CALayer compositing and M28 font rasterization.
Use the following subset with the existing M30 guest calling convention.

| Operation | Selectors |
| --- | --- |
| Construction | `new`, `alloc`, `initWithFrame:`, `setFont:`, `setTextColor:`, `setEditable:`, `setSelectable:` |
| Text | `string`, `setString:`, `insertText:`, `replaceCharactersInRange:withString:`, `ryz_selectedString` |
| Ranges | `selectedRange`, `setSelectedRange:`, `selectAll:`, `delete:` |
| Formatting | `toggleBoldface:`, `toggleItalics:`, `underline:`, `strikethrough:`, `ryz_heading:` |
| Inspection | `isRichText`, `ryz_styleAtIndex:`, `ryz_typingStyle`, `ryz_toggleStyle:` |
| History and clipboard | `undo:`, `redo:`, `copy:`, `cut:`, `paste:`, `pasteAsPlainText:` |
| NSData | `RTFFromRange:`, `replaceCharactersInRange:withRTF:`, `ryz_RTF`, `ryz_setRTF:` |
| Volume sessions | `ryz_openRTFAtPath:`, `ryz_openOrCreateRTF:`, `saveDocument:`, `ryz_saveRTFAs:`, `isDocumentEdited`, `ryz_fileError` |

Ranges use two UTF-16 unit counts. The result goes to RAX/RDX on x86-64
and X0/X1 on arm64. Splitting a surrogate pair fails without changing
the selection. Style bits are 1 bold, 2 italic, 4 underline, 8 strike and
16 heading. Body and heading use 16 and 24 logical points. Bold is an
offset second pass and italic uses shear. A supplied font selects the face.
There is no IME, bidirectional shaping or grapheme cluster navigation.

Workspace NSPasteboard supports `NSPasteboardTypeRTF` (`public.rtf`)
with dataForType: and setData:forType:. Publishing valid RTF atomically
replaces the clipboard with rich and UTF-8 versions. A plain string
replacement invalidates stale rich content. A malformed RTF write leaves
both prior representations and the change count intact. Standalone
views use a process-local clipboard. No host clipboard is accessed.

## Format and limits

The reader accepts a bounded RTF 1 subset. It supports ASCII text, escaped
braces and backslashes, nested formatting groups, signed Unicode units
including surrogate pairs, uc0 or uc1 with one literal fallback, ansi,
plain, pard, par, line, tab, b, i, ul, ulnone, strike, fs32 and fs48.
Unsupported controls, font tables, objects, images, malformed groups and
binary payloads are rejected. Export groups adjacent characters with the
same style. External RTF files often require features outside this subset.

Each view holds at most 1,024 Unicode scalars and 4,095 UTF-8 bytes, 12
history states and an independent save baseline. Up to 16 nested groups
are accepted. The M34 limit of 4,095 bytes also applies to encoded RTF.
A large expansion can therefore fit in the editor and fail to export.
Capacity failures never truncate a document or remove a failed cut.
The existing finite M28–M32 rendering, interpreter and event budgets apply.
The sample edits one document per window. It does not implement autosave,
printing, a system-wide document controller or arbitrary host paths.

## Verification

```sh
python3 -B -m unittest discover -s tests -p test_tos1_m35_textview.py -v
```

The M34/M35 workflow builds pc64 and the native runner. With a 544 × 368
display it opens the TextEdit bundle, types Galle, selects, formats, cuts,
pastes, undoes, redoes and saves. It compares both banks with a separate
Python encoder. After HJFS sync, a fresh QEMU process reopens the same
disk with the fixture server stopped. The job compares the program,
catalog, state, volume and restored framebuffer. This tests a synchronized
restart. Abrupt loss of power is outside the test.
