# Terminal OS V1 qualification architecture

Founder-approved roadmap, 4 December 2026. Q0 audits the inherited evidence. Q1–Q12 are proposed tests. The release unit is an exact source tree, its private source-built AMD64 guest, its named application profiles and its recorded dependencies.

## Baseline and chain of custody

Accepted main commit `0da7b7e3c60f66a1b486c349d613d9ac85f230e1`, tree `0c0e5de7d9ce8d90119839b4305bdefcee8b3a29`. [PR 189](https://github.com/Ryzova/Ryzova-Kernel/pull/189) had 34 successful PR workflows on head `6d71028ed1d631e8661f92645e59aef06653654f`. The baseline has 66 workflow definitions with different triggers. A green PR is evidence only for the jobs and steps that actually ran.

The [native build and reference run](https://github.com/Ryzova/Ryzova-Kernel/actions/runs/47121144121) built test merge `44198fb44b80ffbdd838d514158ef14a2bdc19d8`. Q0 retrieved evidence ZIP 15731193717 and matched its SHA-256 to the Actions metadata, `3e466a12dea6c98947a6143a60749ae419473fbd5de3a5d745f7cee580652c30`. The source archive digest in source-provenance.txt is `cf9d686a1a585a9d42df50e21e155cc787eabb640d80204cd024acceffcffa1b`. The S12 receipt records kernel `7eb8d95e44de44896d5740d3eb6b21422d4300317244049b3db68bf8cd81f2d9` and snapshot manifest `683a79d1fbca9f36ca130d426808216e868e2567c22ebbd90048e091aa87409f`.

To inspect the observation independently, download the named artifact from the linked run, check the ZIP digest before extraction, then compare source-provenance.txt, kernel-provenance.json, s12-qualification.json and both s12 serial logs. The authoritative build procedure and pinned input checks are in [.github/workflows/phase3-native-build.yml](../.github/workflows/phase3-native-build.yml). A new run should use fresh writable overlays. Fresh signer keys and user canaries will change per-run hashes.

## System inventory and claim boundaries

| Area | Implementation and historical evidence | Qualification boundary |
|---|---|---|
| H and platform | sys/src/9, sys/src/cmd/nusb, h2_storage_reboot.py, h3_network.py and h3_keyboards.py exercise virtual storage persistence, NICs and input. M5 has separate build and operational receipts. | Qualified on named virtual configurations. ARM64 cross-build, PCI identification and driver source each provide different evidence from booting and operating a physical machine. |
| U and T | rc/lib/ryz-env, rc/lib/rcmain and the translation rules implement workflow/target selection and session restoration. t0_terminal.py, terminal_devloop.py, u1_jq.py and u3_guest.py cover interactive and guest-requested operations. | Qualified commands have explicit semantics and fixtures. Arbitrary shell dialect equivalence remains unsupported. |
| Compact Linux | ryzova/compat/linux and phase9-linux-* workflows cover ELF execution, BusyBox, processes, files, jobs and bounded sockets. | Match the actual binary, syscall subset, grants and resource profile. General Linux userspace is outside the claim. |
| Compact Windows | W1–W7 and main-integration workflows exercise PE imports, handles, resources, persistence and jq. C10 distinguishes the broader jq run profile from the portable CLI. | Qualify supported binaries per launch profile. A supported directory API does not establish arbitrary Win32 or GUI support. |
| Compact macOS | M1–M9 workflows and docs/COMPACT-MACOS-M93.md cover Mach-O admission, selected imports and unchanged SQLite binaries executing in-memory SQL. | Experimental bounded runtime including a fixed guest clock in the documented SQL profile. Persistent SQLite and extensions are outside that result. |
| S1–S3 and S8 | Native Git, ryzpkg, ryzctl and rc/lib/ryz-run-package implement a controlled development path, manifest-pinned local installs and grant-aware launches. S2, S3, S8 and S12 receipts cover different portions. | Distinguish native guest tools from host compiler adapters. Project-local dependencies and local Git origins are qualified within their recorded scope. |
| S4–S7 and S9 | Mounted resources, service ownership, authenticated 9P, bounded local control requests and correlated diagnostics. See phase6/7/8 receipts, s5_service.py and s8_lifecycle.py. | Gate specific peer, endpoint, principal, grant and revocation behavior. Cloud providers and production security remain unqualified. |
| S10–S12 | ryzpkg vault, rc/bin/ryzrestore, separate supervisor and s11_s12.py. Independent recovery media restored two signed components on a paired disk and checked a user file across reboot. | Assumes intact target bootloader and filesystems. Current cut is at a staged boundary. Whole-disk repair, arbitrary crash points and physical power loss need distinct evidence. |
| Release and licensing | LICENSE.md, lib/legal/NOTICE, docs/LICENSE-REVIEW.md, license-audit and pinned-source-integrity workflows. | Inventory and test-use provenance are implemented. Payload-specific redistribution clearance and founder publication approval remain outstanding. |

Use **implemented** for a reachable code path, **qualified** for a passed reproducible test within its explicit envelope, **experimental** for partial behavior with material unverified conditions, and **unsupported** for excluded profiles. An unrun required test stays open. Label claims by capability, architecture, runtime profile, workload and revision.

## Disposition of all six Terminal V1 conditions

| Condition from [Terminal V1](TERMINAL-V1-QUALIFICATION.md) | Baseline receipt and remaining decision | Owner |
|---|---|---|
| Select and run | U1 already exercises three pinned jq binaries. S12 exercises one translated workflow. Collect the three-target common-input result from one fresh terminal on the candidate, with exit and both streams against each reference. | Q1 plus Q2–Q4 |
| Build and test | S12 COMPILER, EDIT and FIX qualify the controlled adapter flow. Repeat independent workflow and target selection from the candidate project and record tool location. | Q5 |
| Windows source | U3 and import diagnostics provide separate evidence. Compile the supported directory operation and observe the unsupported API diagnosis through the same guest build interface. | Q3 with Q5 |
| Service control | S5 proves separate service ownership. S12 covers application cancellation and controller recovery. Start the separate HTTP process, query it from a second client, stop it and verify endpoint closure. | Q6 |
| Developer tools | S2 and S12 cover controlled clone, local dependency, failing and repaired tests, package and install. Repeat from a clean project and record the dependency pin, recovery and fixed commit. | Q5 |
| Distribution | Existing native ZIP checks cover manifests and machine IDs. Exercise missing SDK and wrong architecture separately after clean installation, preserve the prior usable state and record actionable diagnostics. | Q5 with Q11 |

## Proposed dependency and acceptance roadmap

Keep the founder's numbering as stable identifiers. Execution follows dependencies. Start Q5's build and SDK fixtures alongside the runtime profiles. Finish its cross-target comparisons after Q2–Q4. Q11 prepares clean-install inputs early and completes reproducibility on the frozen candidate.

| Gate | Requires | Candidate evidence needed to close |
|---|---|---|
| Q1 Terminal | Approved Q0 | Fresh login, shared file across workflows, independent target, quoting and empty arguments, stable errors and native rc restoration. Record commands, output, cwd and state before and after. |
| Q2 Linux | Q1 | Run pinned jq filters and a BusyBox shell/file workload on a private guest and Linux reference. Compare normal and error exits, streams and file digests. Record denied resources and unsupported syscalls. |
| Q3 Windows | Q1, Q5 build fixture | Run PE jq against Windows and guest-built directory CLI against its Windows reference. Record import, grant, argument, machine and error behavior per launcher. |
| Q4 macOS | Q1 | Compare Mach-O jq and the in-memory SQLite SQL profile to macOS on identical inputs. Record host CPU and translation if used, library assumptions, streams and exit. |
| Q5 Dev and packages | Q1 initially, Q2–Q4 for closeout | Perform the build, source, dependency and distribution scenarios above. Interrupt install and verify retry, original package integrity and offline use of declared inputs. |
| Q6 Services | Q1, installed Q5 fixtures | Exercise separate HTTP service, local mount and authorized remote export. Observe a real request, revocation, disconnect, bounded restart and local file integrity. |
| Q7 Security | Q2–Q6 | Test documented principal and grant boundaries with benign requests. Check default denial, stale/revoked access, owner-only control, malformed input rejection, bounded diagnostics and absence of seeded secrets. Record scope and residual risk per interface. |
| Q8 Recovery | Q5–Q7 | Boot independent media with target stopped. Test unauthorized principal, unapproved generation, damaged signed input and interruptions before and during replacement. Verify boot, both component hashes and a manifest of user files after retry. Record last durable state for each cut. |
| Q9 Measurements | Correct Q2–Q6 workloads | Measure the same inputs on the guest and named references using the protocol below. Repeat correctness checks for every timed case. |
| Q10 Hardware and soak | Q6–Q9 | Repeated storage/network/service workloads with periodic checksums and resource samples. Proposed minimum 24-hour QEMU soak, one cold reboot and an integrity check. Record actual elapsed duration, restarts, leaks, panics, I/O errors and data loss. Founder supplies physical receipts for each claimed configuration. |
| Q11 Reproducibility and rights | Q5, Q8, frozen inputs | Two independent clean source builds and installs from the manifest. Compare binaries and contents, explain any nondeterminism, repeat missing-SDK and wrong-machine cases, follow documentation from scratch and inventory every proposed payload and notice. |
| Q12 Integrated RC | All earlier gates and founder scope decision | Run all inherited regressions and six terminal conditions on a single frozen revision, then repeat the S12 scenario after recovery and reboot. Archive raw evidence and a signed-off limitations matrix. A physical claim requires its own passing receipt. |

## Measurement and failure protocol

The baseline phase4-1-stability.json records 2 vCPUs, 2048 MiB configured, 4096-byte pages and 3781 then 4061 used user pages. Phase 4.5 exercised 256 KiB of extra ramfs I/O and three waited children. These observations establish bounded activity. Q9 still needs attributable costs.

Record QEMU version, accelerator, CPU model, vCPU count, memory, storage backend/cache, OS/toolchain versions, host architecture/load, input and executable digests. Proposed sample policy is five cold boots and at least 30 warm iterations per workload with fixed input sizes. Measure wall latency with a host monotonic clock, host process user/system CPU seconds and sampled RSS, guest CPU counters and memory pages at stated intervals, peak usage, logical and allocated disk bytes before/after install, and read/write deltas. Report sampling interval, elapsed time, median, p95, spread and every raw observation. Separate host emulator cost from guest accounting. Report unavailable counters as missing. Quantify timer/probe overhead and compare equivalent workloads only. Set any performance budget before examining the candidate results.

Each run records exact checkout/tree, build and boot hashes, fixture versions and licenses, compiler location, command, environment, expectation, actual streams/status, side effects, raw logs, artifact IDs/digests and replay instructions. Extract the kernel from the boot device and match it to the built kernel before crediting guest results. Preserve the H/U/T/C/S suites and workflow triggers. Inventory eligible jobs, skips and cancellations on the frozen checkout. For failures keep the original logs, reproduce and isolate the cause, link the fix and rerun the affected suite plus regressions. A retry success alone leaves the original cause open. Keep evidence available beyond CI artifact expiration using a reviewed private evidence archive.

## Founder review and release boundary

For Q10, use [the physical PC procedure](HARDWARE-LAB-FIRST-PC.md). The founder supplies a sanitized hardware inventory, confirms backups and a spare test medium, records firmware/boot configuration, then witnesses boot, input, networking, storage readback and recovery. Protect the normal system disk. Record untested devices explicitly. QEMU SIGKILL demonstrates an emulator interruption only.

For Q11 retain Plan 9 and 9front attribution, file-level notices, third-party exceptions including fonts and Ghostscript, build-input provenance and an include/exclude decision for each distributable component. The private candidate may be evaluated independently of publication. Public kernel distribution requires scoped rights clearance and explicit founder approval.

The founder approved AMD64-first, evidence-scoped CLI profiles with jq, BusyBox and in-memory SQLite as the initial workloads. Add real CLI applications when their requirements fit a supported Compact profile. The founder’s PC is the first physical target. A private QEMU RC can close independently. Physical support requires the founder kit, hardware requirements, verified checksums, safe boot and recovery instructions, and protection of existing Windows partitions and user data.

Five cold boots, 30 warm iterations per workload and a continuous 24-hour QEMU soak are minimums. Cold reboot and post-soak data verification are required. Register budgets before candidate measurements, record resource leaks and retain negative results. Inventory all 66 inherited workflow definitions at Q12. Q5 fixtures may begin early for Q3. Close Q5 after Q2–Q4 references.

## Mandatory interactive DX gate for Q1 and Q12

Before a founder-testable image, repeat on the frozen source-built AMD64 guest using the supported Windows launcher. Record host frontend, QEMU options, input bytes, guest console mode and transcript. Verify BS, forward Delete, middle insertion, arrows, Home/End, word motion, history recall and reverse search, UTF-8 editing, command and path completion, clear screen and cancellation with retained state. Verify Windows clipboard paste and explicit confirmation or cancellation of multiline input before any command executes. Switch among all three workflows, recover native rc, and repeat script and pipe regressions. Record the private image hash and tested key mappings. This gate is pending.
