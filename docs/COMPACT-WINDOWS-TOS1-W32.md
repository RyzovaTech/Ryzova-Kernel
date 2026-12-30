<!-- SPDX-License-Identifier: GPL-3.0-only -->
# TOS1-W32 · Create and extract archives with Windows 7za

This workload runs the unmodified x64 7za.exe from
[7-Zip Extra 25.01](https://www.7-zip.org/a/7z2501-extra.7z).
The Windows executable encodes and decodes both archive formats inside
the paged interpreter. A separate host decoder extracts the pinned tool
and verifies the results. The guest receives no host compression service.

## Try it in the Ryzova terminal

Obtain the executable and create the two test files on a development host
with Python 3.11 or later and 7zz or 7z on PATH. The helper checks both
the package and executable SHA-256 digests. Use an empty directory.

~~~sh
mkdir demo32
curl -fsSL --retry 3 https://www.7-zip.org/a/7z2501-extra.7z -o demo32/release.7z
PYTHONPATH=scripts python3 -B - <<'PY'
from pathlib import Path
from compact_windows_w32_7za import unpack, FILES, foreign_zip
root = Path('demo32')
unpack(root/'release.7z', root)
(root/'other').write_bytes(foreign_zip())
for alias, content in FILES.values():
    (root/alias).write_bytes(content)
PY
~~~

Transfer 7za.exe, text, binary and other into a fresh directory on the rebuilt
pc64 guest. In rc, assign the two inputs their Windows names. Each output
grant contains the virtual name followed by the destination name. Use new
destinations for each run.

~~~sh
. /rc/lib/ryz-env
ryz env windows
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file 'work/සිංහල notes.txt' text -input-file work/data.bin binary -output-file work/book.7z book.7z -stdio -argv 7za.exe a -t7z -mx=1 -md=64k -mtm=off -mmt=off -bd -y -sccUTF-8 book.7z 'සිංහල notes.txt' data.bin
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file 'work/සිංහල notes.txt' text -input-file work/data.bin binary -output-file work/book.zip book.zip -stdio -argv 7za.exe a -tzip -mx=1 -mtc=off -mtm=off -mmt=off -bd -y -sccUTF-8 book.zip 'සිංහල notes.txt' data.bin
~~~

Test the saved archives, extract both files into a new result directory
and send just the binary member to standard output.

~~~sh
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/book.7z book.7z -stdio -argv 7za.exe t -mmt=off -bd -y -sccUTF-8 book.7z
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/book.zip book.zip -stdio -argv 7za.exe t -mmt=off -bd -y -sccUTF-8 book.zip
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/book.7z book.7z -output-dir out7z -output-file 'work/සිංහල notes.txt' text -output-file work/data.bin binary -stdio -argv 7za.exe x -mmt=off -bd -y -sccUTF-8 book.7z
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/book.zip book.zip -output-dir outzip -output-file 'work/සිංහල notes.txt' text -output-file work/data.bin binary -stdio -argv 7za.exe x -mmt=off -bd -y -sccUTF-8 book.zip
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/book.7z book.7z -stdio -argv 7za.exe x -so -mmt=off -bd -y -sccUTF-8 book.7z data.bin >stream.bin
cmp text out7z/text && cmp text outzip/text
cmp binary out7z/binary && cmp binary outzip/binary && cmp binary stream.bin
~~~

The file named other is a ZIP written by Python. Its stored entries carry
Unix permissions. To check extraction from this separate producer, grant
the same two virtual names in a fresh directory.

~~~sh
ryz run -scale -cli -b 16777216 -swap private -workdir work -input-file work/book.zip other -output-dir otherout -output-file 'work/සිංහල notes.txt' text -output-file work/data.bin binary -stdio -argv 7za.exe x -mmt=off -bd -y -sccUTF-8 book.zip
cmp text otherout/text && cmp binary otherout/binary
~~~

## Expected results

The two deliberately repetitive files contain 7,936 bytes of UTF-8 text
and 4,096 bytes covering all 256 byte values. These sizes apply only to
the test corpus and the pinned tool and options.

| Format | Method | Archive bytes | SHA-256 |
| --- | --- | ---: | --- |
| 7z | Solid LZMA2 | 490 | 168efb086f01a3891ebc45c25f8cba88f9f15a2fd9c04d7485f22256bf2853e2 |
| ZIP | Deflate | 631 | a531c58a3abcea17840d82d0cae17b2de80f6512af3e6a5c0334473b50818088 |

The guest fixture syncs hjfs and restarts QEMU between creation and
verification. It hashes both archives before and after the restart, checks
the two application integrity tests and compares six extracted files
including the Python ZIP pair and the binary stdout stream against the
inputs. A separate case changes
one bit in the second compressed ZIP member. The application reports the
affected Sinhala filename and exits with code 2. The interpreter discards
the entire output group, including the first file.

## Reproduce the checks

~~~sh
python3 -B -m unittest discover -s tests -p test_compact_windows_w32_7za.py -v
python3 -B scripts/compact_windows_w32_7za.py --archive demo32/release.7z > hosted.json
~~~

Run the same helper with --windows on Windows x64 to create reference.json.
Use --reference reference.json for the hosted comparison. Keep GITHUB_SHA
the same on both hosts or unset on both. The W32 workflow checks the W6
bootstrap digest, rebuilds the runtime, router and kernel, and runs

~~~sh
CW_W32_ARCHIVE=demo32/release.7z CW_W32_REFERENCE=reference.json python3 -B tests/fixtures/windows_w32_tos1_guest.py 9front.qcow2.gz 9front.qcow2 proof32
~~~

## Scope

- The runtime supports a subset of the legacy MSVCRT startup, data, memory
  and stream interfaces. Constructors and exit callbacks execute guest code
  within the process instruction budget. Automation support covers selected
  BSTR and scalar variant operations and six explicit OleAut32 ordinals.
- VirtualAlloc accepts private read/write allocation at an automatic address.
  At most 16 regions and 16 MiB can be live, with 64 MiB total allocation
  work. The existing 4 MiB heap limit remains separate. VirtualFree supports
  whole-region release. Executable allocations are denied.
- Each file name must be granted in advance. All path resolution stays in the
  private namespace. Guest file times and supported attributes stay local to
  that invocation. The runtime discards ordinary Unix permissions carried
  in the marked attribute word. It rejects special file modes and privileged
  bits in that word. The launcher publishes only file bytes. The checked
  profile uses 64 KiB input snapshots, a 1 MiB maximum per output file,
  4 MiB total write work and 16,777,216 guest instructions.
- The workload uses single-threaded compression, small dictionaries and
  explicit output names. Arbitrary archive trees, encryption, full Unicode
  case conversion, multithreaded codecs, the desktop file manager and
  physical hardware are outside this qualification.
