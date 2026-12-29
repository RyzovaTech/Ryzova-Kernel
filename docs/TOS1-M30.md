<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-M30 · AppKit windows, views and event delivery

The paged Mach-O runner can host a small GUI application entirely in guest
memory. A program creates a view hierarchy, posts input, runs a finite turn
of the event loop and presents the windows into an RGBA bitmap. A test can
read that bitmap and check it along with the application state.

## Admission and ABI

Append `--appkit` after `--animation` in the M29 profile. For example

```sh
m20 --demand 1 --posix --vfs --ipc --dispatch --foundation --graphics --text --animation --appkit ./guest -- probe
```

The main executable must link AppKit.framework/AppKit or its Versions/C
install name under /System/Library/Frameworks. M30 binds NSApp,
NSApplicationMain and class references for NSApplication, NSWindow, NSView,
NSButton, NSTextField, NSSlider, NSEvent, NSColor and NSFont. Objective-C
dispatch uses libobjc, the existing Foundation object table and selector
registry. x86_64 uses stack rectangles and objc_msgSend_stret. Arm64 uses
floating point registers. Class lookup and references require the matching
framework. Unsupported methods and malformed arguments can stop the guest.

## Application contract

* Obtain sharedApplication and create windows with
  `initWithContentRect:styleMask:backing:defer:`. The content rectangle uses
  bottom-left screen coordinates. A titled window adds 28 points above it.
  Inspect contentView, contentLayoutRect, frame, title and windowNumber.
  Use setContentSize:, center, makeKeyAndOrderFront:, orderFront:, orderOut:,
  miniaturize:, deminiaturize: and close. The key window also serves as the
  main window. A shown window stays pinned until close, including while
  ordered out. Close consumes one available owner by default. Set
  releasedWhenClosed to NO to keep that owner and release it explicitly.
  Closed windows are terminal in this profile.
* The window owns its content view. Each view owns its subviews and an M29
  backing layer. Parent and responder links are weak. Use addSubview:,
  removeFromSuperview, subviews, superview, viewWithTag:, setFrame:,
  setBounds:, setAutoresizingMask: and convertPoint:fromView: or toView:.
  The mask divides a resize delta among the flexible spans on each axis.
  hitTest: starts in superview coordinates, traverses front to back and
  skips hidden and nearly transparent branches. The hierarchy uses the
  model geometry. The backing layer remains attached when wantsLayer is NO.
* Text fields support UTF-8 input, cursor movement by Unicode scalar, delete,
  backspace and Return. Tab and Shift-Tab move focus in hierarchy order.
  Escape clears it. A press followed by release inside a button invokes its
  action. Dragging a slider clamps to the range and sends on release.
  A title-bar drag captures the pointer. Reparenting, disabling, hiding and
  closing clear affected capture and focus. Target/action accepts a registered
  guest method with zero or one argument. Checked M25 continuations preserve
  the sender across a guest call. Nil targets route a small set of window
  and application commands to the key window or the application.
* NSApplicationMain, run and ryz_ui_pump drain queued events until empty or
  stopped. These calls return without waiting on a host event source. Use
  postEvent:atStart: and nextEventMatchingMask:untilDate:inMode:dequeue: for
  nonblocking reordering and filtering. Events posted by the bridge have no
  window and carry screen coordinates. sendEvent: routes them by window
  order, capture and first responder. updateWindows refreshes dirty controls.
  Use an autorelease pool for convenience factories, arrays and dequeues.

## Host-independent guest bridge

[Guest declarations](../ryzova/compat/macos/m30_appkit.h) reside in the
libSystem shim. They do not require access to a host desktop.

| Call | Behaviour |
| --- | --- |
| ryz_ui_set_display | Set the dimensions for centering, initially 1024 by 768. |
| ryz_ui_post | Enqueue a pointer or key event with screen location, scalar and flags. |
| ryz_ui_pump | Drain the current queue, allowing interpreted Objective-C actions. |
| ryz_ui_set_font | Retain an M28 CTFont for a control or window title. Pass null to reset. |
| ryz_ui_present | Refresh dirty controls, sample M29 at the given virtual time, composite to a bitmap and return the changed pixel count. |

M27 draws controls and M28 rasterizes labels. Each dirty control produces a
new snapshot. M29 reuses snapshots and skips unchanged rows at presentation.
A view can also supply custom image contents through its CALayer. Use
setNeedsDisplay: to invalidate a control. A dirty rectangle currently
invalidates the entire control.

## Bounds and verification

The limits include 16 windows shared with M29, 24 children per object,
128 shared Foundation handles, 32 pending and 4096 delivered events,
512 UTF-16 units per string and a 32 Mi-unit UI work budget. Earlier limits
on pixels, glyphs, callback nesting, instructions and memory also apply.
M30_APPKIT reports live views and windows, peak views, layout and paint
counts, queue traffic, actions, guest callbacks and work. A successful
fixture should have no live windows, views, layers or queued events.

Run `python3 -m unittest discover -s tests -p 'test_tos1_m30_appkit.py' -v`.
The [native probe](../scripts/compact_macos_m30_probe.m) resizes a detached
view, checks the hit target and writes the child frame and converted point.
The [capture and replay checks](../scripts/compact_macos_m30_check.py)
compare all 48 bytes on both architectures and validate the resource
counters. Set MAC_M8_REFERENCES to the parent of the two capture directories
to include this test locally. Other fixtures exercise the virtual windows,
event loop and control pixels independently of the native geometry sample.

This is a CPU-rendered, offscreen subset. It has no WindowServer, host
keyboard or mouse driver, nib loading, general NSView subclass drawRect:
dispatch, Auto Layout solver, IME, menus, accessibility bridge or GPU backend.
Backing and defer parameters do not select alternative renderers. Do not
infer compatibility with arbitrary Mac applications from the probe.
