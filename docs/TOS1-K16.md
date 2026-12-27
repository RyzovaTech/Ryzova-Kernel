<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1 K16 · Four teams in one pc64 guest

K16 combines the following branches on K15 (`9d7deb7a9`). The integration
merge keeps the original commits as ancestors. The L20 tip includes the
earlier Linux stages. The macOS branch includes M26 despite its M25 title.

| Team | PR | Source tip | Evidence required in the U1 transcript |
| --- | --- | --- | --- |
| Linux L13–L20 | #273 | `2cbc00548` | `K16_L20_OK` |
| Windows W14–W24 | #259 | `b28f264c0` | `K16_W24_OK` |
| macOS M15–M26 | #254 | `19f65d324` | `K16_M26_OK` |
| Terminal and USB H11–H20 | #258 | `348cfe199` | `K16_H20_OK` |

## Build and run

The native build reads the bundle headers from the ryzwork mkfile. Before
starting QEMU it checks quoted includes in the copied macOS sources and
headers. This covers both the Unicode and graph helpers.

From an AMD64 Linux checkout with the repository build prerequisites, run

```sh
python3 -B -m unittest discover -s tests -p test_core_launch.py -v
python3 -B tests/fixtures/tos1_k16.py /tmp/k16.tgz
```

The second command only prepares the inputs. For the guest run, use the
Phase 3 AMD64 native build and its U1 jq step. U1 builds the fixtures
afresh, transfers them to a disposable directory, runs
`tests/tos1_k16_guest.rc` and checks for all four markers in the same boot.

- Linux forks with a byte-range lock held, verifies a conflicting request
  fails, shares an update through the volatile WAL index and checks cleanup.
- Windows writes a binary result through an explicit output grant. Both
  stdout and the exported file must match. A second launch must refuse to
  overwrite a sentinel at the same path.
- macOS requires explicit Foundation support. The Mach-O fixture checks
  both CoreFoundation and Objective-C lengths for `මල🚀` (four UTF-16 code
  units), round-trips the UTF-8 bytes and releases the object.
- The guest builds H20 in the temporary lab tree. Both scan and guard must
  reject the ordinary boot profile before device discovery. No USB broker
  is installed or started on the regular boot path.

These probes cover specific runtime contracts. Full desktop applications,
durable database recovery and physical USB hardware require separate tests.
The dedicated USB guest and native macOS comparisons remain separate gates.
