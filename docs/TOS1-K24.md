<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K24 · Open and restore a desktop from rc

Use `ryz gui --mac-shell` to open the [M33 Finder and Dock](TOS1-M33.md).
The desktop can stay open with no applications running. A dedicated state
file lets the next session reopen the last visible applications and their
selected documents. Use [K23](TOS1-K23.md) for a fixed group of clients.

## Try the Reader example

From the repository root on Linux, build the shared examples.

~~~sh
python3 -B tests/fixtures/tos1_k16.py /tmp/k24.tgz
~~~

Unpack the archive in a fresh directory on the rebuilt pc64 guest.
In that directory, run these commands in rc.

~~~sh
. /rc/lib/ryz-env
desk=(--demand 2 --memory 2 --mac-shell 480 320 apps24 desk24)
ryz plan --gui $desk
ryz open --capture $desk <keys24 >first.ppm
cmp expected24.state desk24
ryz open --capture $desk </dev/null >again.ppm
cmp first.ppm again.ppm
~~~

The first capture uses Ctrl-P and Enter to favorite Island.txt and open
Reader33.app. The second uses no keyboard input. It launches a new Reader
process, delivers the same document and draws the same final frame. The
example client expects the session to close on its first frame.

For an interactive session with your own shell-aware clients, run

~~~sh
ryz gui --demand 8 --memory 32 --mac-shell 960 540 myapps.tsv mydesk.state
~~~

Use a final `-` for volatile preferences. Choose one of `--gui`, `--tty`
or `--capture` with `ryz plan` and `ryz open`. The `ryz gui` shorthand
selects `--gui`. Put all options before the catalog. Use `--` before an
option-shaped catalog name. Only the state argument follows the catalog.

## Make a trusted catalog

Separate fields with literal tabs. Paths are relative to the launcher's
working directory or absolute. For example, the Reader fixture uses

~~~text
app	lk.ryz.reader	Reader	txt,md	read	./Reader33.app
file	Island.txt	./island33
~~~

- An app row gives a unique identifier, title, comma-separated extension
  and URL scheme lists, and an executable or bundle path. A dash disables
  a list. Register one to four applications. The planner checks the entry
  of every thin AMD64 or ARM64 Mach-O, including the selected executable
  inside a bundle. The broker starts clients on demand.
- A file row grants a read-only snapshot by logical name. The catalog
  holds up to 32 KiB and 32 files of up to 4095 bytes each. Use only
  trusted clients and documents. K24 rejects folder, font and writable
  volume rows, additional grants, swap, guest stdin and background jobs.
- Choose 480 × 320 through 1024 × 800 pixels. Each registered client gets
  1–64 MiB of guest pages. The optional `--memory` cap must cover all
  registrations, including inactive apps. Four registrations at 8 MiB
  require a cap of at least 32 MiB. The cap excludes graphics buffers,
  interpreter metadata and host process memory.

## State and verification

The preview reports counts, CPU family, dimensions, page limits and the
state mode. It omits paths and names. It checks file types and sizes
without creating or updating the checkpoint. Keep the catalog and sources
stable throughout launch. Core cannot pin paths across the exec boundary.
M33 reopens the inputs, validates checkpoint contents and handles recovery
from an older usable slot. Use a private, single-writer state file separate
from all inputs. Unsaved edits, client memory and clipboard contents do
not persist. The restart test covers two sessions in the same boot.

Run the hosted tests from the repository root.

~~~sh
python3 -B -m unittest discover -s tests -p test_core_launch.py -v
python3 -B -m unittest discover -s tests -p test_core_process.py -v
python3 -B tests/test_phase9_tos1_k24.py -v
~~~

The [Phase 3 guest checks](../tests/tos1_k24_guest.rc) require refusal
of a bad second app before display, a private preview, the expected Reader
frame and checkpoint, a one-frame restore and a volatile session.
