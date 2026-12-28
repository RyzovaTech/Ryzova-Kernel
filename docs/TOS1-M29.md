<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M29 · Core Animation and window compositing

Add `--animation` after the [M28 text profile](TOS1-M28.md). An ARM64 or
x86-64 Mach-O guest can render a CALayer tree into a bitmap, inspect its
interpolated state, or present several overlapping windows on the same
surface. All rendering runs in the CPU interpreter's process. The display
is a caller-owned M27 bitmap.

    compact-macos-m8 --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text --animation ./layer29 -- probe >model.rgba

## Guest interface

Only the main image can request QuartzCore.framework/QuartzCore under
/System/Library/Frameworks, with or without Versions/A. Import class
references, CACurrentMediaTime and the [15 named constants](../ryzova/compat/macos/m29_types.h)
from QuartzCore. Objective-C messages and the Intel CGRect return stub
use libobjc. Class lookups use the existing M21 selectors. Foundation
supplies object lifetimes, strings, arrays and boxed numbers. Use a pool
for convenience constructors and presentation snapshots. A child task
has a separate clock, layer graph, transaction stack and window list.

- CALayer has position, bounds, frame, anchor, affine transform, zPosition,
  hidden state, group opacity, background, corner radius, border, masksToBounds,
  shadow color, opacity, offset and radius. Image contents pin an M27 CGImage
  snapshot, including after the source context is released. Gravity supports
  resize, resizeAspect, resizeAspectFill and center. Center uses contentsScale.
- Add or insert sublayers, move them across parents, remove them, enumerate
  sublayers and read the superlayer. A parent owns its children. Children
  never retain the parent. Equal z positions preserve insertion order.
  Hit testing traverses inverse transforms and rounded clipping areas.
- `renderInContext:` draws the model in the root's local coordinate system.
  It applies the destination CTM, clip, blend mode and alpha.
  `presentationLayer` returns a frozen, independent snapshot of the sampled
  subtree. To inspect an intermediate value, advance time, then request a
  new snapshot. A snapshot can outlive the original tree.
- On x86-64, CGRect inputs use the stack and CGRect results use
  objc_msgSend_stret. On ARM64 the four doubles use D0 through D3.
  Point results return two registers. Opacity, speed and repeat count use
  binary32, unlike the binary64 geometry and duration arguments.

## Motion and time

Outside explicit transactions setters update the model immediately. Inside
a CATransaction, changes to the scalar properties below also create tracks.
Nested begin/commit pairs inherit the parent duration, timing function and
disableActions flag. The default duration is 0.25 seconds with linear timing.
Retargeting starts at the currently sampled value. Close all transactions
before requesting a presentation, changing the frame clock or picking a
window. Transactions group updates without rollback.

CABasicAnimation accepts fromValue, toValue and byValue combinations.
CAKeyframeAnimation accepts 2–16 numeric stops, optional strictly increasing
keyTimes from 0 to 1 and linear or discrete interpolation. Installed
animations are value copies. A matching key replaces the prior track.
A nil key selects the property name. Animation keys, lookup, removal by key
and removeAllAnimations operate on that layer. Scalar key paths are
`position.x`, `position.y`, `zPosition`, `opacity`, `bounds.size.width`,
`bounds.size.height`, `cornerRadius`, `borderWidth`, `transform.scale`,
`transform.rotation` (also `transform.rotation.z`) and `shadowOpacity`.
Rotation uses radians. The last installed active track for a property wins.

The [time sampler](../ryzova/compat/macos/m29_motion.h) composes beginTime,
speed and timeOffset down the tree. Zero layer speed holds the local
timeOffset. Tracks support delay, fractional repeats, autoreverse, removal
on completion and forward/backward fill. For a held final value also set
removedOnCompletion to false. Five named timing curves and custom cubic
Bézier control points use bisection to invert the x coordinate. Timing
applies to the whole animation. Segment-specific curves and additive and
path-based animations are outside this profile.

## Window extensions

The [guest C declarations](../ryzova/compat/macos/m29_window.h) use the
Ryzova libSystem provider. They are specific to this interpreter.
No host window, event port, display or wall clock is opened.

| Function | Operation |
| --- | --- |
| ryz_ca_window_open | Pin a detached model root at a signed level and return a task-local token. |
| ryz_ca_window_close | Retire the token, then release the root. |
| ryz_ca_window_order | Change level and raise within the new level. |
| ryz_ca_window_show | Hide or show without dropping contents. |
| ryz_ca_window_ignores_mouse | Exclude the window from picking while retaining its visual contribution. |
| ryz_ca_window_at | Return the topmost hit token at a compositor point, or zero. |
| ryz_ca_set_time | Advance the virtual clock in seconds without drawing. |
| ryz_ca_present | Sample visible windows into the destination and return the changed pixel count. |

Time is the maximum of the explicit frame clock and elapsed virtual M25
dispatch time. Explicit timestamps must be finite, monotonic and at most
1,048,576 seconds. Present uses the destination CTM and clip with copy
semantics, so uncovered pixels clear. Window coordinates precede the CTM.
The [compositor](../ryzova/compat/macos/m29_composite.h) sorts windows
by level then raise order. It samples each layer once, bounds each
visible subtree, blends premultiplied scanlines and applies group opacity
after drawing the children. Edge antialiasing uses 4 × 4 coverage.
Shadows use a smooth falloff from the rounded rectangle, independent of
the image alpha. Each row is compared with the guest bitmap. At most one
span from the first to the last changed pixel is written per row.
Unchanged rows still incur rendering and read costs.

## Limits and verification

The task allows 16 windows, 96 live layers including snapshots, 12 tree
levels, 12 transaction levels, 12 tracks per layer, 63-byte animation keys
and 134,217,728 units of animation work. Track storage grows on demand.
The M26 pool (128 objects and 24 children per collection), M27 surface
limit (1,024 × 1,024) and M22 memory and I/O budgets also apply. Use
short-lived pools and smaller frame batches on larger surfaces. Invalid
operations stop the launch. A failed draw can leave previously written
rows in the bitmap. M29_ANIMATION reports live layers, windows, open
transactions, installed tracks, samples, draws, changed pixels, written
and skipped rows and cumulative work before teardown.

Run `python3 -m unittest discover -s tests -p 'test_tos1_m29_animation.py' -v`.
The [Mach-O fixtures](../tests/test_tos1_m29_animation.py) check both
calling conventions, timing, ownership, negative cases and guest pixels.
The [Mac probe](../scripts/compact_macos_m29_probe.m) installs a position
animation and renders the model. The expected 8 × 4 RGBA bitmap has four
opaque black center columns and transparent sides. M8 captures Apple
Clang images and outputs on both architectures and
[checks](../scripts/compact_macos_m29_check.py) image and output digests
and guest counters on native replay. MAC_M8_REFERENCES selects a capture
pair for the extra hosted test. Older captures lack layer29 and skip it.

The comparison covers one model tree. This profile omits AppKit windows,
WindowServer IPC, hardware display refresh, GPU rendering, perspective
3D, filter chains, arbitrary masks, delegate callbacks and a general
Core Animation run loop.
