<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M27 • CoreGraphics and Quartz 2D bitmap rendering

Append `--graphics` to the [M26 profile](TOS1-M26.md) for a thin ARM64 or
x86-64 Mach-O executable. Drawing happens in software. The caller owns its
bitmap in guest memory and can use CFData, the private filesystem or stdout
to export it. The runtime does not need a display, host framework or GPU.

    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics ./graphics27 -- probe bitmap >bitmap.rgba
    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics ./graphics27 -- probe image >image.rgba

The [probe](../scripts/compact_macos_m27_probe.c) writes 32 × 24 premultiplied
RGBA8 pixels in top-to-bottom memory order. The third mode, `paths`, writes
sixteen selected RGBA pixels in the order defined in the probe.

## Calling convention and ownership

Only the main program can request the unversioned CoreGraphics system
install name or its Versions/A form. Two-level ordinals and a per-task
import bitmap gate the [117 supported function names](../ryzova/compat/macos/m27_types.h).
The interpreter supplies six floating-point argument lanes. CGRect uses
D0–D3 on ARM64 and stack storage on x86-64. CGAffineTransform uses an
indirect pointer on ARM64 and the stack on x86-64. The seventh bitmap
constructor argument comes from X6 or the x86-64 stack.

Create, Copy and Retain return owned references. Getters borrow. Contexts
and image snapshots own their color spaces. CF retain, release, retain
count, type identity and pointer equality work on graphics handles. Reused
slots get a new token. Each M23 child has independent handles and storage.
Invalid ownership, mismatched kinds and unsupported drawing operations
stop execution. Unsupported bitmap sizes, storage and formats return NULL.

## Drawing

- **Surfaces** use 8 bits per component. Device RGB supports premultiplied
  first and last or skipped first and last, with default, 32-bit big-endian
  and 32-bit little-endian order. Device gray uses one byte without alpha.
  Caller row padding survives writes. A NULL pointer requests zeroed guest
  storage. Set bytes-per-row to zero there for an aligned stride.
- **Geometry** uses lower-left user coordinates. The current transformation
  matrix maps path vertices as they are added. State saves include clip,
  transform, colors and stroke attributes. The current path stays separate.
  Paths support lines, rectangles, rounded rectangles, ellipses, arcs,
  quadratic and cubic Bézier segments, close, append and transformed copies.
  CGContextCopyPath converts vertices back into the current user space.
  Copying a nonempty path requires an invertible transform.
- **Rasterization** flattens curves, intersects scanline spans using winding
  or even-odd rules, and clips 4 × 4 coverage masks. Disable antialiasing
  for center sampling. Stroke outlines support butt, round and square caps,
  miter, bevel and round joins, a miter limit and up to 16 positive dash
  lengths of at least 0.001 user units. CGContextStrokeLineSegments draws
  independent point pairs. CGContextReplacePathWithStrokedPath turns the
  stroke outline into a path that can be copied, filled or used as a clip.
- **Compositing** includes global alpha, normal, multiply, screen, overlay,
  darken, lighten, color dodge, color burn, soft light, hard light, difference,
  exclusion, clear, copy, source and destination in/out/atop, destination
  over, XOR and plus lighter. The renderer blends in component space.
- **Linear and radial gradients** accept 2–16 stops and optional endpoint
  extensions. Radial gradients interpolate between two circles in user
  space. Centers and radii can both vary. When two circles in the gradient
  pass through a sample, the later valid position wins. Extensions stop
  at zero radius. Identical circles draw nothing.
- **Images** are immutable copies. Drawing uses inverse transforms, nearest
  sampling for kCGInterpolationNone and bilinear sampling otherwise.
  The renderer reads guest memory again on subsequent draws, so updates
  made through CGBitmapContextGetData are visible.

## Limits

Each task has 64 graphics handles, 16 state levels including the initial
state, and 512 vertices per path including each generated outline or dashed
path. Curves subdivide at most ten times. Components of numeric arguments
and generated coordinates are bounded to ±1,048,576. Each bitmap is at most
1024 × 1024 and 4 MiB including padding. Internally allocated bitmap data
shares 4 MiB of guest virtual storage subject to the caller's pager budget.
Dynamic graphics allocations share a 16 MiB limit. The interpreter also
charges graphics work, service calls and transferred bytes separately.
Ordinary draws scan only the device bounds of the flattened fill or stroke
and transfer just those row spans. Clip intersections visit the entire mask
to clear samples outside the new path. A regression test draws a single
corner pixel 80 times in a 1024 × 1024 gray surface under the same limits.
M27_GRAPHICS reports live handles before teardown and dynamic bytes left
after cleanup.

This is a bounded rendering subset. Curve edge coverage, transformed strokes,
color conversion and interpolation may differ from Quartz. There is no ICC
color management, text shaping, PDF, GPU acceleration, AppKit or window
server. The probe checks exact bytes for the two complete bitmap cases
and interior samples for the path case. It does not assert pixel parity
for arbitrary artwork.

## Verification

    python3 -B -m unittest discover -s tests -p 'test_tos1_m27*.py' -v

Set MAC_M8_REFERENCES to the parent of both extracted Mac M8 directories
to include the real Apple Clang images. The Mac job verifies the raw bytes
against independent expected pixels. The native job checks image and output
digests, resource counters and the six completion records on a fresh boot.
See tos1_m27 in qualification.json and the [checker](../scripts/compact_macos_m27_check.py).

The [hosted tests](../tests/test_tos1_m27_graphics.py) also construct tiny
Mach-O programs to check the six floating-point arguments of a radial
gradient on both CPUs. The extra gradient, blend and stroke tests use
calculated expectations. The Mac reference programs cover only the three
probe modes above.
