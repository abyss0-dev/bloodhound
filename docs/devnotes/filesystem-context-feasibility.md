# Filesystem-context capture: implementation evidence and limits

This records staged implementation progress, not a deployed support claim.
The initial prerequisite commit predates the canonical contract; subsequent
internal capture work follows abyss0
`bbe462eef1e3caa87e8fcac7992101dd088b810d`. The production evidence below is
separate from the earlier narrow probe. In particular, `context.fs_anchor` is
not advertised merely because some BTF members resolve.

## Explicit selection and pending activation checks

Filesystem context is now opt-in with `--enable-fs-context`. The default, and
explicit `--disable-fs-context`, retain legacy facts, framing and collector
selection. Both flags together are rejected. Enabled readiness still requires
verified prerequisites; selection alone does not claim support. This separates
merging the producer from paying its acquisition cost in story images.

The historical T13 captures and measurements below retain their exact original
binaries and invocation provenance. They predate the fchownat fifth-argument
fix and opt-in selection; they do not verify those changes on a guest. The
separate M2 ladder below measures the fixed `6e30258` producer with explicit
selection, but is not a rerun of the producer's functional acceptance suite. Focused
unit tests pin every covered native syscall's arity, fchownat resolution flags,
and default/disabled/enabled selection. The guest suite now explicitly enables
context and checks both legacy selection modes, but must be rerun on the fixed
binary before claiming fresh guest evidence.

To repeat the historical T13 experiment, copy
`e2e/fixtures/fs-context/measure.py` into a disposable QEMU guest with the binary
installed at `/opt/bloodhound/bloodhound`, then run as root in that directory:

```sh
python3 measure.py cold /root/bh-fs-measure --disposable-guest
```

The output directory must not exist. The script now passes
`--enable-fs-context` for enabled trials and `--disable-fs-context` for baselines;
it still measures the historical two-vCPU guest-cold full-root overload, not M2.

The **M2** warm ladder now reports no new loss at the sampled baseline-zero-loss
rungs; its grid, counter and build-provenance limits remain explicit below.
Activation still requires qualified producer evidence and **M3**, the enabled
Process/Filesystem/P1/F1 story E2E runs with Sanjaya as sink and final
`drop_count_total` diagnostics. The old `find /` experiment drops in both arms
and cannot establish that non-regression condition. No latency budget or
ring-size mitigation is introduced by this selection change.

## Production integration and real guest evidence

Production integration is pinned at `f8c1fc2771d137597611df7fd36c5fade29a0088`.
It records entry cwd/root/operand bases and chdir/fchdir exit snapshots at syscall
hooks, adds the seven native stat/access/readlink collectors, and preserves
result-buffer provenance and request/returned-mask validity. It neither renders
kernel paths nor enriches records from later PID lookups. A marked private
binary trailer preserves legacy unmarked framing. Independent syscall collector
readiness still matters: the context key alone does not promise coverage.

The canonical contract's explicit partial/unsupported result components resolve
the initial design questions below without adding resolved-object kernel hooks.
Complete userspace result-buffer acquisition is still not an atomic or pinned
operation target. Snapshot consistency does not validate a dirfd's lifetime.

Two isolated guest kernels were exercised: cached **6.8.0-49-generic** and a fresh
Ubuntu 24.04 cloud-image guest reporting **6.8.0-155-generic**. The latter image
was downloaded from Story's supported public release URL and verified against
its SHA256SUMS before boot. Its digest is
`ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`;
BTF digest is
`34946fb571d40ed0ac0d793074ed8b2045cbab35c72667f1ebf2958ad4d2e709`.
The moving URL does not pin another deployment's kernel and this does not prove
historical 6.8.0-139 support. No host BPF/configuration/network changes were made.
Only one guest ran heavy work at a time.

### Replayable producer artifacts

[e2e/fixtures/fs-context/](../../e2e/fixtures/fs-context/) contains:

- `native-unique.capture.ndjson`: an unmodified 51-record production capture
  from `3e1b0c8ad1b2236ac4776f2e8ba3c2ecd699f49b`, independently checked against
  the native C stat-family oracle. Its 70 anchors validate against the pinned
  canonical schemas; legacy mount ID 28 is not substituted for unique ID
  4294967325. Successful access/readlink targets are unsupported/source none.
- `cwd-unique.capture.ndjson`: an unmodified 65-record capture from the production
  `f8c1fc2` binary without test features. It includes successful chdir/fchdir,
  failed signed `fchdir(-1)` (kernel return -9), and failed chdir (-2). Native
  held-fd/statx oracles verify the exit cwd/root, including unchanged snapshots
  after failure. Readiness, entry/exit times and run provenance remain intact.
- Adjacent manifests pin binary/image/BTF/oracle/capture hashes. Check scripts
  replay these small synthetic-guest fixtures without a VM. Their final drop
  counts are zero for these captures only, not a universal promise.

A verifier stack failure at initial production integration was fixed by
borrowing sealed global offsets instead of copying 104 bytes and by separating
fchdir from the generic fd exit path. All 115 selected probes then attached in
both tested kernels. `production-bytecode.json` records live 6.8.0-155 program
tags and translated/JIT sizes: statx entry/exit are 24,312/11,312 translated bytes;
execve entry/exit are 25,552/12,000. These are byte counts, not verifier processed
instruction counts, exact stack depths, or per-event cost measurements.

### Isolated guest acceptance

On 6.8.0-155, the five tests in `e2e/tests/test_fs_context.py` passed in 220.85 s
using an explicitly feature-built test binary. The feature only permits removing
BTF support for failure injection; normal release builds ignore that input.
Coverage includes:

- Literal `/etc` cwd plus relative hostname open, distinct dirfd/cwd, invalid
  relative fd and absolute path ignoring an invalid fd.
- Covered/deleted cwd, chroot entry root, logical symlink cd and a relative
  symlink/`..` operand, cloned/bind mount identities and foreign mount-view fd.
- Direct stat/access/readlink variants, actual libc/utility syscall choices,
  access modes separate from flags, missing/truncated arguments, both statx
  masks and a prefilled failed result buffer.
- 1,000 short-lived execs; 1,000 shared-fs raced cwd opens; 250 concurrent output
  buffer mutations and 250 descriptor close/reuse observations. Complete fd
  samples matched one of two independently held objects on different mounts;
  result-buffer samples retained their source and mask limitations.
- A subsequent normal-production short/race retest (27.01 s) also verifies two
  threads under one TGID after one unshares CLONE_FS: 100 complete samples per
  TID identify their distinct cwd, never a process-wide cached cwd.
- Disabled context and missing-BTF startup injection. False readiness carries no
  mount-domain declaration and no complete anchors; normal release has no
  environment-controlled fault facility.

The burst tests use a **64 MiB** ring and observed every required record with a
final zero drop count. A preceding 4 MiB burst run genuinely dropped 51,035
records and retained only 650 of the 1,000 fixture execs. Enlarging the buffer is
explicit test configuration, not a hidden default change or loss-free claim.

Existing guest regressions passed: 33 path/exec/syscall/namespace/dedup tests,
then all six readiness tests after adding the new capability to their exact
expected key set. Four additional collection, openat-error, map-pressure and
CPU-migration regression tests passed (43 existing regressions in total).
Native and static musl workspace tests each passed 254 tests with one explicit
kernel-prerequisite test ignored by default. Both offline capture replays,
common-crate strict Clippy, Actions pin checks and diff checks passed. Whole
Bloodhound strict Clippy still reports the four unchanged baseline findings
listed in the initial verification boundary below; none was suppressed.
A prior readiness failure also encountered a cleanup SSH
timeout; it did not recur in the complete six-test rerun. No failing assertion
was suppressed. Chroot deliberately retains entry facts only, as the canonical
contract requires, rather than adding cwd-change history.

### Three guest-cold find trials per configuration

`measure.py` runs the literal `find /` three times each with context disabled and
enabled, alternating order. Both configurations retain existing tracing and the
**default 4 MiB ring**; disabled context also disables the seven new collectors.
Each trial syncs and drops only the disposable guest's page/dentry/inode caches
after attachment. Host/backing caches are not flushed. The guest has two vCPUs
and 1,536 MiB; measurements are not a dedicated-machine or deployment guarantee.
All six find processes and daemons returned zero.

| Trial | Find wall s | Tracer user+system CPU s | Admitted records | NDJSON bytes | Ring drops |
| --- | ---: | ---: | ---: | ---: | ---: |
| disabled 1 | 3.774 | 7.568 | 227,174 | 149,828,598 | 109,992 |
| enabled 1 | 5.138 | 8.830 | 235,530 | 168,614,740 | 101,640 |
| enabled 2 | 4.877 | 9.336 | 186,648 | 132,250,411 | 150,522 |
| disabled 2 | 4.444 | 8.555 | 200,315 | 132,211,935 | 136,853 |
| disabled 3 | 4.839 | 9.275 | 189,771 | 125,242,820 | 147,398 |
| enabled 3 | 5.242 | 10.822 | 180,848 | 127,979,647 | 156,323 |

Median find wall time was 4.444 s disabled versus 5.138 s enabled (about +15.6%).
Different loss rates mean surviving byte/record totals cannot establish a
loss-free byte cost ratio. Every trial had ring loss, including the baseline;
final heartbeats explicitly marked the run prefix incomplete. No separate
collection failure counter increments were observed.

The offline M1 replay adds the following volume comparison. The stream-volume
proxy is admitted NDJSON records plus final ring drops; loss percentages use
that denominator. `measure.py cold-summary` derives every value from the
committed aggregate, without reading a guest or starting a tracer.

| Trial (execution order) | Admitted + drops | Loss proxy % | Find CPU s | NDJSON B/record |
| --- | ---: | ---: | ---: | ---: |
| disabled 1 | 337,166 | 32.6 | 0.969 | 659.5 |
| enabled 1 | 337,170 | 30.1 | 1.691 | 715.9 |
| enabled 2 | 337,170 | 44.6 | 1.503 | 708.6 |
| disabled 2 | 337,168 | 40.6 | 1.285 | 660.0 |
| disabled 3 | 337,169 | 43.7 | 1.557 | 660.0 |
| enabled 3 | 337,171 | 46.4 | 1.671 | 707.7 |

Enabled-minus-disabled paired loss differences, computed before rounding, are
**−2.4775, +4.0538 and +2.6468 percentage points** (−2.5, +4.1, +2.6 at one
decimal). The loss medians are 40.6% disabled and 44.6% enabled. Execution-order
drift is comparable to the configuration difference. The near-constant volume
proxy is consistent with changing record classes and sizes rather than adding a
large new record stream, but **does not prove exact BPF production counts**:
NDJSON includes readiness, heartbeats and userspace-derived lifecycle records,
whereas drops count failed BPF ring outputs. The historical aggregates do not
retain all heartbeat emitted deltas. Neither the proxy nor a saturated `find /`
run establishes the first zero-to-nonzero-drop rung at learner-plausible rates.

### Static ring-byte account (M1, not a live byte measurement)

The measured producer `6e30258b6d2978270d0ebe55be850cf071e458fa` and merged
producer `7aad75faa659a79ae4b43e33be773cb40da0cbd1` share these native x86_64
layouts: `EventHeader = 96`, `RawSyscallPayload = 64`,
`PathPayload = TwoPathPayload = ExecvePayload = 8`, and `OpenatPayload = 40`
bytes. The filesystem trailer
is **208 bytes**: four 32-byte anchors, six u64 arguments, two u64 timestamps,
and 16 bytes of metadata/padding. This evidence change adds the focused
integration test `bloodhound-common/tests/fs_cost_layout.rs` to check the
sizes used in this account without modifying producer source or layouts.

| Record class | Disabled BPF output bytes | Enabled BPF output bytes |
| --- | ---: | ---: |
| Uncovered raw syscall | 160 | 160 |
| Covered `PathPayload` (e.g. chdir) | 104 + P | 312 + P |
| Openat | 136 + P | 344 + P |
| Covered existing two paths | 104 + P1 + P2 | 312 + P1 + P2 |
| Exec | 104 + filename bytes + argv bytes | 312 + filename bytes + argv bytes |
| Newly collected stat/access/readlink | 160 (raw) | 312 + P (path-bearing Tier 2) |

`P` denotes the actual captured byte length, not a maximum pathname allocation.
The kernel BPF ring additionally reserves an 8-byte record header and rounds
the whole reservation to 8-byte alignment: `align8(output_bytes + 8)`. Thus a
raw record occupies 168 ring bytes; a covered path record occupies
`align8(320 + P)` enabled versus `align8(112 + P)` for an existing disabled
`PathPayload` collector. Openat reserves `align8(352 + P)` enabled versus
`align8(144 + P)` disabled. The new stat-family record replaces a 168-byte raw reservation with
`align8(320 + P)` (not merely a 208-byte increment). Uncovered records are
unchanged. These formulas describe per-record capacity, not measured ring
traffic, CPU acquisition cost, consumer throughput or NDJSON byte overhead.
The marked trailer is appended in `bloodhound-ebpf/src/fs_capture.rs`; raw and
path payload framing is in `layer3_raw.rs` and `layer3_rich.rs`.

### Warm workload ladder (M2, measured 2026-12-16)

The [measurement harness](../../e2e/fixtures/fs-context/README.md#warm-workload-ladder-m2)
completed **81 serial trials** in an isolated disposable QEMU/KVM guest:
**one vCPU, 1024 MiB**, kernel **6.8.0-155-generic**, audit/effective UID and
GID **1000**, default **4 MiB** ring and **file sink**, not Sanjaya. Candidate
`6e30258b6d2978270d0ebe55be850cf071e458fa` used explicit enabled/disabled flags;
the third binary was built from Story's pinned
`9adb59ef57b1e95cf391c949075b0efee73d588c` and received neither unsupported flag.
All 81 readiness records independently confirm the requested mode and ring;
all commands/daemons returned zero, all command/warmup stderr was empty and no
collection-failure increment was reported. The guest was powered off afterward.

`warm-ladder.results.json`, `.summary.json`, `.manifest.json` and
`.stderr-inventory.json` retain aggregate evidence, exact hashes and the build
and launch provenance. The image hash matches the previously verified cloud
image; BTF is the same digest as T13. One untraced identical command warmed the
cache before **each** trial, with no cache flushing. Candidate order was
AB, BA, AB (three trials per arm), followed by three pinned trials at each
command's earliest candidate knee, or the maximum rung if neither arm dropped.

An independent guest tree traversal counted 1,000 / 4,000 / 16,000 / 64,000
regular files, plus 10 / 40 / 160 / 640 subdirectories. Every arm used the same
fixture. Exec work was floor(rung/16), or **62 / 250 / 1,000 / 4,000** iterations
of `(cd /tmp && /bin/true)`; input counts are not inferred from surviving events.
The first untraced warmup exposed an inherited `/root` cwd permission failure
before any measured run. The harness now uses the principal's home for both
warmups and measured commands; the failed attempt was retained separately,
and the complete ladder restarted. No failing assertion was suppressed.

| Command | Rung (files) | Disabled drops (3 trials) | Enabled drops (3 trials) | Median wall s (D / E) | Median command CPU s (D / E) | Median tracer CPU s (D / E) |
| --- | ---: | --- | --- | --- | --- | --- |
| find | 1,000 | 0 / 0 / 0 | 0 / 0 / 0 | .028 / .024 | .008 / .003 | 1.492 / 1.858 |
| find | 4,000 | 0 / 0 / 0 | 0 / 0 / 0 | .027 / .026 | .011 / .006 | 1.533 / 1.797 |
| find | 16,000 | 0 / 0 / 0 | 0 / 0 / 0 | .029 / .068 | .015 / .023 | 1.596 / 1.900 |
| find | 64,000 | 0 / 0 / 0 | 0 / 0 / 0 | .131 / .112 | .054 / .045 | 1.727 / 2.082 |
| ls -lR | 1,000 | 0 / 0 / 0 | 0 / 0 / 0 | .047 / .049 | .017 / .020 | 1.585 / 1.796 |
| ls -lR | 4,000 | 0 / 0 / 0 | 0 / 0 / 0 | .088 / .091 | .033 / .037 | 1.845 / 2.225 |
| ls -lR | 16,000 | 14,518 / 14,829 / 14,168 | 21,977 / 22,203 / 22,233 | .250 / .269 | .116 / .119 | 2.037 / 2.362 |
| ls -lR | 64,000 | 145,492 / 145,717 / 146,203 | 154,027 / 154,154 / 154,262 | .841 / .936 | .386 / .435 | 2.674 / 2.806 |
| exec | 1,000 | 0 / 0 / 0 | 0 / 0 / 0 | .108 / .105 | .048 / .050 | 1.517 / 1.930 |
| exec | 4,000 | 0 / 0 / 0 | 0 / 0 / 0 | .332 / .351 | .168 / .182 | 1.628 / 1.942 |
| exec | 16,000 | 0 / 0 / 0 | 0 / 0 / 0 | 1.198 / 1.193 | .635 / .626 | 2.156 / 2.650 |
| exec | 64,000 | 10,360 / 2,001 / 511 | 8,194 / 11,864 / 12,767 | 4.216 / 4.479 | 2.200 / 2.305 | 4.037 / 4.414 |

Wall time includes process startup/preexec and up to **20 ms** of wait4 polling
latency; short-command differences at that scale are not resolved. Tracer CPU
includes attachment/startup and graceful draining, not just the command
interval, and must not be interpreted as a steady-state acquisition CPU cost.

| Command | Disabled knee | Enabled knee | Pinned reference (3 drop totals; median wall / command CPU / tracer CPU s) |
| --- | --- | --- | --- |
| find | Not reached through 64k | Not reached through 64k | 64k: 0 / 0 / 0; .131 / .059 / .565 |
| ls -lR | 16k | 16k | 16k: 14,582 / 15,487 / 14,875; .212 / .100 / .848 |
| exec | 64k (4,000 iterations) | 64k (4,000 iterations) | 64k: 4,153 / 4,837 / 7,865; 4.099 / 2.133 / 2.702 |

**The disabled candidate is not demonstrated to be cost-neutral versus the
pin.** At the three reference rungs, its median tracer CPU is higher by
**1.16 s (find), 1.19 s (ls) and 1.34 s (exec)**. The additional CPU is mainly
system time despite identical 51-key attached sets and 99 attached probes.
Startup, attachment and drain are included in these CPU measurements, but the
cause of the difference has not been established. Pinned trials ran after all
72 candidate trials, not interleaved, so trial order is a further confound.
Agreement in zero/nonzero-drop classification must not be read as CPU or
startup equivalence to the existing pin.

For M3, record tracer CPU or readiness latency for candidate-enabled,
candidate-disabled and pinned binaries under the same launch conditions. Before
using a pin bump with `--disable-fs-context` as the fallback, investigate this
candidate-versus-pin difference or obtain explicit owner acceptance of it.
This adds an evidence requirement, not an invented CPU/latency budget; the
enabled story E2E and its final drop counts remain independently required.

### S2 follow-up: the disabled-candidate difference is before readiness

The separate [S2 startup record](../../e2e/fixtures/fs-context/STARTUP.md)
uses Docker-built P (`9adb59e`) and D/E (`7aad75f`), not the historical M2
native binaries. On a standalone copy of the same M2 guest (one vCPU, 1024 MiB),
P D E E D P ran three cycles, six trials per arm. Each trial idled five seconds
after readiness before SIGTERM. Values below are medians; ranges, source/tooling
and binary hashes, raw-artifact hashes and offline replay are in that record.

| Arm | Startup system CPU s | Idle system CPU s | Drain system CPU s | Start-to-ready ms | SIGTERM-to-exit ms |
| --- | --- | --- | --- | --- | --- |
| P | .230 | .005 | .031 | 263 | 888 |
| D (explicit disable) | 1.380 | .000 | .041 | 1,489 | 878 |
| E (explicit enable) | 2.105 | .010 | .039 | 2,203 | 1,018 |

D's extra **1.15 s startup system CPU** versus P is consistent with M2's
1.16–1.34 s total-CPU difference; idle and drain do not explain it. Separate
untimed strace runs show identical P/D `BPF_PROG_LOAD` counts (106) and BTF
reads (2,992), but load syscall elapsed totals of .185 s / 1.440 s. Existing
truncated `sys_enter_renam` and `sys_enter_symli` program names grew from 778
to 3,954 instructions per load. This locates the additional work in startup
loading of enlarged existing programs; it does not identify a particular
verifier branch as the cause or justify optimization. E has 122 loads and
2.052 s load syscall elapsed time under tracing. Traced elapsed time is not CPU
and is not part of the timed distributions.

All 18 final trials have zero drops, zero exit status and complete shutdown.
No isolated producer interval crosses 6 s readiness or 2 s shutdown; the
largest start-to-ready is 2.453 s (E), and largest shutdown is 1.041 s (E).
These are not real story pipeline deadline tests. CPU snapshots lag readiness
by 1.54–6.16 ms; proc tick and starttime precision is 10 ms. The harness
explicitly converts proc CLOCK_BOOTTIME starttime into the readiness
CLOCK_MONOTONIC domain, rather than mixing the clocks. G2 still needs the
hosted/image binary-hash comparison. The phase of finding 1 is established,
but owner acceptance of headroom and the M3 story-function/loss gates remain
independent. No production activation is authorized.

### M2 loss and evidence limits (unchanged)

**A2 holds on this grid:** no enabled trial dropped at any rung for which all
three disabled trials had zero drops. Pinned reference classification agrees
with disabled at all three reference points, but a single reference rung does
not locate the pin's own knee or prove identical throughput. The coarse grid
bounds, rather than identifies, a physical cliff: ls transitions somewhere
between 4k and 16k files, and exec between 1,000 and 4,000 iterations. Enabled
could cross earlier inside those intervals. Synthetic `find` can use directory
entry types without statting each regular file; its 640-directory maximum is
not equivalent to the root-wide T13 tree.

The saturated enabled arm does lose more: at ls 16k the loss proxy ranges
**44.18–44.69%**, versus **28.48–29.81%** disabled; at ls 64k it is
77.56–77.68% versus 73.26–73.62%. Exec 4,000 iterations is noisier:
5.53–8.61% enabled versus 0.34–6.99% disabled. This is evidence of increased
cost under overload, not a zero-loss claim or a reason to ignore baseline loss.

Comparable input work does **not** make `produced_total` an exact kernel event
counter. Zero-loss candidate repetitions had identical emitted-plus-drop proxies
within each rung. At ls 64k the proxy differed by one heartbeat; exec 64k ranged
148,271–148,291 disabled and 148,282–148,285 enabled. Different retained
lifecycle precursors and heartbeat counts can affect the emitted proxy under
loss. The pinned producer also emits `exec_view` records absent in the
candidate: one extra stream record in find/ls, and about 4,000 in the exec
reference. The retained per-name counts expose that difference. Exact BPF
attempt stability under loss was **not established**; no count tolerance was
invented and `produced_totals_stable` remains false in the derived summary.

Build qualification is also explicit: the session's inherited
`RUSTUP_TOOLCHAIN=nightly` selected userspace rustc
`12c36e2539c54397c51d6ea4401defd8768a4f5b` (2026-08-10), while both embedded
BPF builds used the producer's explicit `nightly-2026-07-29`. Both comparison
binaries are source-pinned, normal release builds without test features and
used the same recorded compiler; they are not proven byte-identical to a
shipped or CI-built artifact. A later attempt to use the declared July-29
userspace toolchain failed before linking with E0463 because its musl standard
library target was not installed. No toolchain/host configuration was changed,
and no unreported replacement binary was measured. The hashes and actual build
commands in the manifest, rather than a claim about a default toolchain, define
this experiment. Release-toolchain confirmation remains a qualification limit.

M2 therefore answers the sampled **relative file-sink loss** question only.
Keep context opt-in; the fixed producer's full guest acceptance, independent
review and **M3 through Sanjaya with real story images** remain necessary.
No story pin, production image, runtime policy, consumer gate or ring size was
changed, and `activation_authorized` remains false.

Retained enabled records had complete cwd/root snapshots. Each enabled run had
one unavailable captured pathname and unknown base, explicitly preserved. Two
failed operations per run emitted unavailable targets. The 25,232 / 17,445 /
16,575 partial targets were newfstatat's unsupported mount component, not
silently completed identities. These counters describe retained records only,
not lost records. `find-guest-cold.results.json`, `.acquisition.json` and the
manifest retain aggregate data and exact hashes without exporting raw find
paths. The feature-built binary was rebuilt after committing and its measured
SHA-256 matched exactly.

**No production UX budget or zero-drop acceptance is established.** The default
buffer is demonstrably insufficient for this full-root burst on this VM, even
without the new context. Independent review must consider this measured cost;
there is no invented threshold that converts it into a platform-wide guarantee.
Consumer normalization, active observations, Runtime policy/export, independent
review and deployment qualification remain separate gates.

## Initial prerequisite inputs and prior evidence

The starting Bloodhound revision is
`72f1d6c3046a5d2ee06c2c318a1a7af2a3b821d4`. The architecture proposal is
`platform-observe` version 1, stages 2–3. The canonical contract consulted is
[abyss0 tracer at 85b4415](https://github.com/abyss0-dev/abyss0/tree/85b4415866ea3cffb15afe652e3672c5251b30d2/docs/spec/tracer).
That revision does not yet define filesystem anchors.

The findings index was searched for capture, kernel, fixture, and VM concerns.
[findings.md:25–31](https://github.com/abyss0-dev/abyss0/blob/85b4415866ea3cffb15afe652e3672c5251b30d2/docs/poc/findings.md#L25-L31)
(F-1) requires a real tracer capture before claiming producer/consumer
conformance. The native syscall oracle below is **not** such a capture.
F-3 concerns clock domains; any eventual exit snapshot must use guest
`CLOCK_MONOTONIC`, not process identity start time. F-4 concerns cleanup of
privileged QEMU processes; no QEMU process was started in the initial prerequisite phase.

Following Oracle First, offset-resolution tests were added first and failed to
compile because the filesystem prerequisite model did not yet exist. The
implementation then made these tests pass. The existing namespace, lifecycle,
and fd identity tests were retained.

## What the actual available kernel supports

The inspected kernel is **6.8.0-1077-azure, x86_64**, not the proposed production
guest **6.8.0-139**. Reading `/sys/kernel/btf/vmlinux` is read-only. The explicit
native probe is:

```sh
mise exec -- cargo test -p bloodhound --locked \
  running_kernel_filesystem_capture_prerequisites -- --ignored --nocapture
```

All 15 filesystem prerequisite offsets resolved. In `FS_FIELDS` order the byte
offsets were:

```text
[3000, 8, 0, 0, 40, 24, 0, 8, 48, 80, 56, 16, 32, 300, 152]
mount.mnt_id_unique = 304
```

`fs_struct.seq` is a `seqcount_spinlock_t`: the nested
`seqcount_spinlock.seqcount` and `seqcount.sequence` members both have offset
zero here. Those zeros are resolved values, not missing-field sentinels.
`mount.mnt` has offset 32, so an eventual reader must subtract 32 from a
`vfsmount` pointer before reading `mount.mnt_id` or `mount.mnt_id_unique`.
The existing fd traversal prerequisites also resolved.

Tests cover offset drift, every missing required filesystem member, valid zero
offsets, optional unique mount ID, bitfields, byte alignment, and reads extending
past the enclosing struct. Missing filesystem prerequisites leave
`TaskStructOffsets.filesystem` absent without disabling existing collectors.
The filesystem offsets do not by themselves imply dirfd traversal support.

The explicit real-kernel test is opt-in because missing optional kernel members
must remain a valid production outcome, not a universal unit-test failure.

## Stat-family syscall oracle

`e2e/fixtures/fs_context_probe.c` issues actual x86_64 Linux syscalls. It does not
change mounts, namespaces, cwd, or files. Its output is internal oracle data,
**not BehaviorEvent**. For each of cwd, root, an opened directory, a relative
regular file, and a relative symlink, it compares `newfstatat` device/inode with
`statx`, checks returned masks, and separately requests legacy and unique mount
IDs. It then calls `faccessat2` and `readlinkat` using the directory fd.

A native check with worktree-owned operands was run as follows:

```sh
mkdir -p target/fs-context-fixture
printf 'fixture\n' > target/fs-context-fixture/file
ln -sfn file target/fs-context-fixture/link
cc -std=c11 -Wall -Wextra -Werror -O2 \
  e2e/fixtures/fs_context_probe.c -o target/fs-context-probe
strace -o target/fs-context-syscalls.log \
  -e trace=newfstatat,statx,faccessat2,readlinkat \
  target/fs-context-probe target/fs-context-fixture file link \
  > target/fs-context-oracle.ndjson
```

The probe exited zero. All five device/inode comparisons matched. On this
kernel/filesystem `statx` returned masks `6143` (legacy mount ID) and `18431`
(unique mount ID), with IDs `30` and `4294967327`, respectively. They are not
interchangeable values. `faccessat2` returned zero, and `readlinkat` returned
four bytes. The target logs are local evidence only, not committed golden
captures; inode values depend on the fixture instance.

## Contract constraints requiring a decision

1. **A successful syscall does not imply a complete result identity.**
   `statx` supplies an identity buffer, but inode and mount-ID validity depend
   on its returned mask and the caller's requested mask. `newfstatat` supplies
   device/inode but no mount ID. `faccessat2` returns only success/error;
   `readlinkat` returns link bytes, not object identity. Therefore the proposal's
   requirement for a result `{dev, ino, mnt_id}` for every member of this family
   cannot be implemented by reading their syscall result buffers. Either the
   canonical contract must permit unavailable components, or resolved-object
   kernel hooks must be separately designed and validated. A second lookup or
   `/proc` read cannot fill this gap at the original operation's moment.
2. **Stat result buffers are user memory.** Even a successful syscall-exit
   `bpf_probe_read_user` is an observation of that buffer at exit, not proof
   against another thread modifying it. Its provenance and supported claim
   need to be explicit. Failed syscalls must never expose stale buffer bytes
   as an operation result.
3. **Descriptor traversal does not pin a file reference.** The existing fd
   reader acknowledges this limitation. A concurrently closed/reused dirfd
   cannot be certified as the object actually used by the later operation.
   `fs_struct.seq` protects a cwd/root snapshot from concurrent `CLONE_FS`
   mutation, not fd table changes or the interval from entry to path lookup.
4. **Unique and legacy mount IDs must be distinguishable.** The available
   kernel has both, with different values. Missing unique-ID support must
   never silently reinterpret a reusable legacy ID as a unique one.

These constraints are reported before publishing a wire contract rather than
resolved by guessing identity or strengthening the meaning of entry-time
observations.

## Disposable guest feasibility (subsequent internal capture)

The shared `bloodhound-common/src/fs_context.rs` reader is instantiated by a
separate guest-only BPF fixture (`bloodhound-ebpf/src/bin/fs-context-probe.rs`).
The production daemon does not load this fixture. The userspace example
`bloodhound/examples/fs_context_kernel.rs` refuses to run unless explicitly
marked as disposable and the DMI vendor is QEMU or Bochs. Kernel filtering limits
the fixture to its own configured thread, audit principal, and direct getpid
calls. Its map output is not BehaviorEvent or a replacement for golden captures.

A disposable QEMU/KVM guest was booted from a copied, snapshot-protected cached
artifact documented in abyss0 `85b4415`,
`docs/archive/2026-09-21-filesystem-story-next-steps.md:77–85`. The original
cache was not changed. The kernel image SHA-256 is
`9b7af34a5f065e1c8c80ea96fa13e9da492aa752ba7a105a2c86b0e46a3909aa`.
The actual guest reports **6.8.0-49-generic**; this matches this repository's
`e2e/Dockerfile:31–34` and `e2e/Makefile:3`. It is not 6.8.0-139.
The current story fetch inputs at abyss0 `85b4415`,
`pocs/story/ksu-f1/vm/fetch-image.sh:8–9`, use a moving Ubuntu release URL and
checksums, not a pinned kernel release. Historical 6.8.0-139 observations cannot
establish the current story image's kernel. A story-image input and digest remain
necessary to make a claim about that deployment.

The example was built statically for x86_64 musl using the project's pinned
Rust toolchain and `rust-lld` (no host packages or configuration changes).
Live guest BPF loading and verification succeeded. A 1,000-call run for each
case checked every captured cwd, root and dirfd against independently held fd
metadata and statx mount IDs, with exactly 1,000 observed invocations per run:

| Case | Result | Measured in-hook median / p99 |
| --- | --- | --- |
| Unique mount IDs | All identity comparisons passed | 234 / 681 ns |
| Legacy mount IDs | All identity comparisons passed | 380 / 922 ns |
| Unsupported initialization | All anchors unsupported with no numbers | 44 / 56 ns |
| Invalid dirfd | Cwd/root complete; dirfd unavailable | 149 / 198 ns |
| Shared-fs chdir contention | 306 changed pairs discarded; other cwd identities matched one of two fixture directories | 604 / 916 ns |

The first fixture compiled to 8,176 translated bytes and 4,339 verified
instructions. These are measurements of a narrow fixture, not production syscall
program size or UX overhead. It uses maps, not a ring, so its exact invocation
count says nothing about production ring drops. The elapsed interval includes
acquisition and snapshot-map publication, but excludes principal filtering and
consumer work. The complete reader performs 17 bounded kernel reads for cwd/root
and 17 for a dirfd with endpoint recheck. A deterministic unit test fixes that
budget. Distinct unique and legacy IDs were both compared to real guest statx.

The shared-fs check discards both cwd and root if the sequence is odd or changes.
It never keeps a partial identity after detected change. The fd endpoint check
can detect replacement but is explicitly not a reference pin or ABA exclusion.
The native C oracle also exercises non-at access/readlink and native faccessat,
preserving access mode independently from flags, following the contract review.

Reproduction (load the resulting binary only inside the disposable guest):

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld mise exec -- \
  cargo build -p bloodhound --example fs_context_kernel --release --locked \
  --target x86_64-unknown-linux-musl
BLOODHOUND_DISPOSABLE_GUEST=1 ./fs_context_kernel
BLOODHOUND_DISPOSABLE_GUEST=1 ./fs_context_kernel --legacy
BLOODHOUND_DISPOSABLE_GUEST=1 ./fs_context_kernel --unsupported
BLOODHOUND_DISPOSABLE_GUEST=1 ./fs_context_kernel --bad-fd
BLOODHOUND_DISPOSABLE_GUEST=1 ./fs_context_kernel --race
BLOODHOUND_DISPOSABLE_GUEST=1 ./fs_context_kernel --read-error
```

## Initial prerequisite commit's verification boundary

The following section describes the earlier prerequisite commit, before the
subsequent disposable guest probe above.

## Remaining verification and cost limits

There is no guest kernel image or rootfs in this dedicated worktree and no
running QEMU guest was present. No host BPF program was loaded and no host or
network configuration was changed. Consequently, target-guest BTF support,
verifier acceptance of a new capture reader, T1–T13 captures, golden fixtures,
CLONE_FS race behavior, loss injection, and overhead remain **unverified**.
The current change adds startup BTF parsing only, with no per-event reads,
ring-buffer growth, or new collection-loss path. It provides no evidence for a
future reader's drop rate or cost budget. Existing drop/collection diagnostics
must be preserved when hooks are added; on-event failures must not be counted
as absent-event loss.

Native workspace verification passed: 239 tests passed and the one explicit
kernel feasibility test was excluded by default, then passed separately.
`mise run actions:check` also passed. Native Cargo builds include the existing
eBPF object build via `bloodhound/build.rs`; this is compilation, not kernel
verifier acceptance. Docker/musl CI and guest E2E were not run.

An additional strict Clippy run (`cargo clippy -p bloodhound -p bloodhound-common
--locked --all-targets -- -D warnings`) failed in four unchanged files:
`deserializer.rs:202` (`len_zero`), `serializer.rs:37` (`io_other_error`),
`usdt/elf.rs:244` (`needless_borrow`), and `main.rs:363`
(`unnecessary_unwrap`). These are outside this change's scope; none was
suppressed or modified.
