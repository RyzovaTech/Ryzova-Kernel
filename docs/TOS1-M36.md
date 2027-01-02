<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 M36 · ImageIO, NSImage and Preview

Preview is a generated x86-64 Mach-O bundle. Finder routes png, jpg and jpeg
files through LaunchServices. The app reads a CGDataProvider, asks ImageIO
for a CGImage and displays an NSImageView in the normal AppKit layer tree.
The codec is shared C on hosted and pc64 builds. Python builds the demo and
its original Galle test card. There is no image service on the host.

## Run the demo

Build a new session from a checkout with the tests directory present.

```sh
python3 -B scripts/compact_macos_m36_preview.py session
```

Copy the contents of session into a dedicated writable guest directory and
run the matching native runner from that directory.

```sh
ryzgui auto /amd64/bin/compact-macos-m8 -G --demand 8 --shell 960 540 apps.tsv desktop.state
```

Use `--small` at build time and `528 352` at run time for a small display.
The optional `--font` accepts a trusted TrueType file. The shell must be
able to read it at the catalog path. Omit that option for the built-in face.

Press Enter on Galle Light.png. Drag the image while zoomed. Use the buttons
or the following keys with the image focused.

| Key | Action |
|---|---|
| + / - | Double or halve zoom, bounded to 1/8 through 16 |
| 0 / 1 | Fit / actual pixels |
| l / r | Rotate left / right by a quarter turn |
| p / j | Export PNG / JPEG at quality 55 |

Edit the destination **without** the suffix, for example `Pictures/Lamp`.
Exports preserve rotation and ignore viewport zoom and pan. A matching
name is never overwritten. Change the name after “Check name”. An output
over 4095 bytes shows “Too large” and leaves the volume unchanged.
Use Ctrl+F, type jpg, then Enter to reopen the exported JPEG. The shell
stores the current file identity. View transforms are session-local.

## Scope

* The existing graphics profile admits the ImageIO framework at its
  unversioned or Versions/A install name and checks the import ordinal.
  Sources accept CFData and the M28 CGDataProvider when text is enabled.
  The single complete frame exposes count, UTI, status, image and a
  thumbnail with a longest side up to 128. Options must be null.
* A destination accepts one image and an NSMutableData or CFDataCreateMutable
  target with public.png or public.jpeg. Finalize replaces the data only
  after successful encoding. The default destination JPEG quality is 85.
  The mutable data capacity argument is an allocation hint within M26 limits.
* NSImage supports initWithData:, initWithCGImage:size:, size, isValid
  and CGImageForProposedRect:context:hints: with three null arguments.
  The latter returns a borrowed image. Source Create calls return owned
  references. The view retains its image. The local ryz_copyPNGData and
  ryz_copyJPEGDataWithQuality: selectors return owned NSData. Quality
  uses integer values 1 through 100. NSImageView supports scaling modes
  0 through 3, nearest sampling, alpha checkerboard, pan and rotation.
* PNG reads non-interlaced grayscale and indexed 1/2/4/8 bit, RGB, GA
  and RGBA 8 bit, PLTE, tRNS, all row filters and stored, fixed and dynamic
  DEFLATE. The writer emits RGBA8 with adaptive filters and fixed Huffman
  LZ77. The CG bridge premultiplies alpha, so hidden RGB at alpha zero
  is discarded and partial-alpha round trips can incur rounding.
* JPEG reads baseline 8-bit one-scan gray and YCbCr with 1x1, 2x1, 1x2
  or 2x2 luma sampling, nearest chroma expansion and restart intervals.
  The writer composites alpha over white and selects 4:2:0 up to quality
  80 and 4:4:4 above it. Progressive JPEG, CMYK, metadata preservation,
  EXIF orientation, color profiles and animation are outside this subset.
* Maximum dimensions are 1024 by 1024. Each tab-separated catalog line
  `picture<TAB>alias.png<TAB>path` grants one read-only snapshot up to
  2 MiB. Up to four such entries are allowed. Only the current delivered
  item is available through ryz_ls_copy_image_provider, which returns an
  owned provider. There is no guest-supplied host pathname. Ordinary
  CFData, file grants and RFS1 writes remain capped at 4095 bytes.
  Existing M27 and M28 memory and cumulative work budgets still apply.

## Verification

```sh
python3 -B -m unittest discover -s tests -p test_tos1_m36_images.py -v
```

The codec probe accepts a PNG or JPEG on stdin and emits raw RGBA with
an ASCII dimensions line, PNG or JPEG. The integration tests exercise
real guest imports and ownership, invalid grants, both exports and a
second process restoring the JPEG. The native document workflow also
checks the file volume and displayed pixels across a pc64 reboot. Its
reference hashes are in compact_macos_m36_check.py.
