<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M28 · CoreText and TrueType rendering

Append `--text` to the [M27 graphics profile](TOS1-M27.md). The paged
ARM64 and x86-64 interpreters share a CPU renderer. A program can bring
its own TrueType bytes through a data provider, measure and draw an array
of glyphs, extract a CGPath, or build a line from a CF attributed string.

    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text ./text28 -- probe glyphs >glyphs.bin
    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text ./text28 -- probe line >line.bin

## Guest contract

The main executable can request CoreText.framework/CoreText or its
Versions/A install name under /System/Library/Frameworks. The
[55 function imports](../ryzova/compat/macos/m28_runtime.h) are split
between CoreText, CoreGraphics and CoreFoundation, including the latter's
Foundation re-export. Four attribute keys are borrowed CF strings in the
task. Only imported functions can be called. Each child starts fresh.

- A data provider snapshots guest memory or CFData. Custom release
  callbacks are unsupported. CGFontCreateWithDataProvider returns NULL for
  rejected sfnt directories. The font holds the provider alive. A CTFont
  and its resized copies retain the underlying face. Name-only requests
  substitute Ryzova Grid, a built-in printable ASCII face with a missing
  glyph. No lookup on the host occurs.
- The [reader](../ryzova/compat/macos/m28_truetype.h) uses big-endian views
  for head, hhea, maxp, hmtx, cmap, loca and glyf. It supports format 4
  and 12 Unicode maps, short and long offsets, repeated final advances,
  ASCII names from Unicode records, selected OS/2 and post metrics and
  classic horizontal format 0 kerning. Mapping writes a 16-bit glyph per
  UTF-16 unit. A valid surrogate pair has one ID and a zero continuation.
  A missing character maps to glyph zero and returns false.
- [Outlines](../ryzova/compat/macos/m28_outlines.h) decode short, long and
  repeated deltas, on-curve points, implied quadratic midpoints and XY
  composites with translation, scale or a 2 × 2 matrix. Glyph rendering
  uses the current clip, colors, transform, blend mode and antialiasing.
  Text modes 0–3 support fill, stroke, both and invisible text. Each glyph
  uses a temporary path. The caller's path survives drawing. Standalone
  glyph paths are flattened and have independent ownership.
- [Layout](../ryzova/compat/macos/m28_layout.h) snapshots the string and
  attributes. It produces one left-to-right horizontal run for a nonempty
  line. A font attribute chooses the face. An integral kern attribute
  replaces pair kerning with explicit tracking. The other keys can be
  stored and retrieved. Drawing uses the context paint. A line can report
  ascent, descent, leading, width, offsets and hit indices. A typesetter
  suggests breaks at spaces, tabs, hyphens or newlines with a scalar
  fallback. It accepts UTF-16 ranges. Run slices address glyphs. Zero
  length selects the rest. Borrowed runs and arrays can be retained
  independently. Release owned Create, Copy and Retain results.

## Limits

Each task allows 2 MiB per font file, 8 MiB of live text payloads and
16,777,216 units of text work. The fixed scratch space is separate. The
M26 object pool, M27 path and raster budgets and M22 transfer limits also
apply. A run or array has at most 512 glyphs. A simple glyph can have
128 contours and 1,024 encoded points. Composite expansion allows 32
visits and depth 8. Filled TrueType glyphs
combine up to 2,048 flattened vertices in one winding scan, with at
most 512 per contour and 512 crossings per subscan. Strokes and exported
paths retain the M27 limit of 512 flattened vertices per path.
Failures during drawing can leave previously painted glyphs in place.
The M28_TEXT line reports peak and outstanding payload bytes before
teardown, mapping, missing glyphs, draws, contours and work.

The reader skips hint instructions. It omits point-attached composites,
CFF, collections, variable and color fonts. There is no full Unicode
grapheme segmentation, bidirectional reordering, script shaping, OpenType
GSUB/GPOS, font cascade, paragraph frames or native font discovery.
Marks U+0300–036F after a base have zero advance with no anchor placement.
For complex scripts supply pre-shaped glyphs and positions to CTFontDrawGlyphs.
A named substitute does not reproduce the metrics of a macOS system font.

## Verification

Run `python3 -m unittest discover -s tests -p 'test_tos1_m28_text.py' -v`.
The [fixtures](../tests/test_tos1_m28_text.py) enter through Mach-O imports
and read guest memory. Set MAC_M8_REFERENCES to the directory containing
the two current macos-m8-jq-* captures for the additional cross-platform
test. The M8 native workflow requires both captures.

The [probe](../scripts/compact_macos_m28_probe.c) uses a
[generated six-glyph font](../scripts/compact_macos_m28_font.py) without
third-party fonts. At size 32 the H, I and O glyphs have IDs 2, 3 and 4
and horizontal advances 24, 12 and 24. The direct mode writes six bytes
of IDs, three pairs of binary64 advances and twelve RGBA pixels, 102 bytes
total. The line mode checks the borrowed run after releasing its inputs
and writes the same twelve samples, 48 bytes total. These samples cover
the background, interiors and counters. They do not establish identical
edge coverage across rasterizers. The [receipt checker](../scripts/compact_macos_m28_check.py)
checks the executable, probe source, font and output digests, execution
status, page accounting, mapping and drawing counts and released resources.
