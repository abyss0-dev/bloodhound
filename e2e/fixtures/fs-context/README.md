# Filesystem-context producer handoff

This directory contains a small **real production-daemon capture**, its independent native-C oracle, and copies of the canonical anchor/result schemas. It is an interim wire handoff, **not** evidence that the complete acceptance matrix or release gates passed.

## Current selection and evidence boundary

New runs must pass `--enable-fs-context` to select the context and the eight
additional rich collectors (seven stat/access/readlink collectors plus chroot).
The default and `--disable-fs-context` preserve legacy selection and unmarked
framing; specifying both flags is an error. The guest tests explicitly select
the enabled mode and cover both legacy modes.

The native/cwd captures and guest-cold T13 artifacts below are unchanged
historical evidence from their pinned binaries, before the opt-in switch and
the fchownat fifth-argument fix. The separate warm M2 ladder now measures the
fixed `6e30258` producer; it is not a rerun of that producer's functional guest
suite. M3 through the real story/Sanjaya pipeline and producer qualification
remain pending; merging alone must not enable story images.
`measure.py` now explicitly selects both arms. To repeat the historical T13
experiment, copy it into the disposable QEMU guest and run as root:
`python3 measure.py cold /root/bh-fs-measure --disposable-guest` (a new output directory). This remains
the guest-cold overload experiment, not the production-shaped M2 ladder.

## Focused offline dispatch build check

With the pinned Rust toolchain, bpf-linker and bpftool installed, run:

```sh
python3 e2e/fixtures/fs-context/check_dispatch_build.py
cargo test -p bloodhound --locked --offline loader::tests::filesystem
```

The first command builds the actual BPF object incrementally and offline using
its production debug/BTF flags, then checks that the entry-capture boundary is
static, has five register arguments and returns a scalar. A host-target
`cargo check` cannot catch the BPF backend's hidden-return-pointer argument
limit. The second command checks flag placement/patching and selection using
the embedded object. Neither command loads BPF or proves verifier pruning,
observation coverage, startup cost or readiness deadlines; the QEMU and startup
measurement gates remain required. The fast Python fixture suite only tests the
ABI checker's rejection cases and source-level dispatch guards.

## Pinned producer and inputs

- Producer source: [`3e1b0c8ad1b2236ac4776f2e8ba3c2ecd699f49b`](https://github.com/abyss0-dev/bloodhound/commit/3e1b0c8ad1b2236ac4776f2e8ba3c2ecd699f49b).
- Canonical specification/schema commit: [`bbe462eef1e3caa87e8fcac7992101dd088b810d`](https://github.com/abyss0-dev/abyss0/commit/bbe462eef1e3caa87e8fcac7992101dd088b810d). `spec-pin.json` records the copied schema hashes.
- `native-unique.manifest.json` pins the producer/oracle binaries, guest image checksum, kernel and capture hashes.
- The tested guest booted Ubuntu kernel **6.8.0-155-generic** from the same public cloud-image release URL used by the Story provisioning script. The exact image checksum, rather than the moving URL alone, identifies the tested input. This does not identify another running deployment.

## Files and replay check

```sh
python3 e2e/fixtures/fs-context/check_capture.py \
  e2e/fixtures/fs-context/native-unique.capture.ndjson \
  e2e/fixtures/fs-context/native-unique.oracle.ndjson
```

The check needs the repository's E2E `jsonschema` dependency; it does not load BPF, contact a guest or read `/proc`. It validates 70 anchors across the 51 captured records, result provenance, both statx masks, independent native stat values, separation of legacy/unique mount IDs, readiness and the final heartbeat. The native probe returned zero. The final cumulative drop count was zero **for this small capture only**.

`native-unique.capture.ndjson` preserves actual producer bytes and stream order. The workload uses only fixture-owned guest paths and the configured synthetic audit principal. No identities or timestamps were replaced and no stream records were dropped during sanitization. This is not a production capture. The boot ID, process references and namespace inodes belong to that disposed guest run; do not combine them with another run's identities.

`native-unique.oracle.ndjson` is the native probe's stdout, **not BehaviorEvent data**. Its first fifteen rows are five groups of `newfstatat`, legacy `statx`, unique `statx`, for cwd `.`, root `/`, directory fd with empty path, fixture file and symlink with `AT_SYMLINK_NOFOLLOW`. The final five rows cover the access/readlink variants. The source is `e2e/fixtures/fs_context_probe.c` at the producer commit.

## Observed wire details

The existing JSON envelope is unchanged: event name is `event.name`, syscall result is top-level `return_code`, and entry timestamp is `header.timestamp` in monotonic nanoseconds.

- Exec context is `args.fs_at_entry.{cwd,root}`; execveat can also carry `base` and raw flags/dirfd.
- Path operations retain captured operands and add `base` (or `base1`/`base2`) and `root_at_entry`.
- Cwd-changing calls expose `fs_at_exit.{cwd,root}` and `exit_timestamp_ns`.
- Stat/access/readlink records add `target`, `target_source` and `exit_timestamp_ns`; statx also retains `request_mask` and a valid `result_mask`.
- A matching requested/returned unique statx mask produces complete targets. A legacy-only statx result remains partial with `missing_components.mnt_id = unsupported` in this unique-domain stream. The oracle's legacy mount ID `28` is never substituted for unique ID `4294967325`.
- Successful access/readlink operations emit `target.status = unsupported`, `target_source = none`; success never fabricates resolved object identity.
- One actual static-runtime readlink has `path_status = read_error` and `base.status = unknown` despite syscall success. The unavailable captured operand is not repaired from the result, `/proc` or a later lookup.
- `proc.cwd` is absent. Readiness advertises `attached["context.fs_anchor"] = true` and `fs_anchor.mount_id_kind = unique` for this tested setup only.

The internal binary extension is described by `bloodhound-common/src/fs_wire.rs`. Its explicit header marker prevents legacy argument bytes from being interpreted as filesystem context; legacy unmarked records retain their old framing. Consumers should use the pinned NDJSON contract rather than depend on this private binary extension.

## Real chdir/fchdir handoff

`cwd-unique.capture.ndjson` adds an unmodified 65-record capture from production
commit `f8c1fc2771d137597611df7fd36c5fade29a0088`, with no test features. Its
`cwd-unique.manifest.json` pins the binaries, kernel/BTF/image and capture hashes.
`cwd-unique.oracle.ndjson` contains independent held-fd/native-statx observations
from `e2e/fixtures/fs_context_cwd.c`. The four operations are successful chdir,
successful fchdir, failed fchdir(-1), and failed chdir. The failed fchdir retains
signed `args.fd = -1`, kernel `return_code = -9`, and its unchanged complete exit
cwd/root. The oracle's libc syscall interface instead returns -1/errno 9.

```sh
python3 e2e/fixtures/fs-context/check_cwd_capture.py \
  e2e/fixtures/fs-context/cwd-unique.capture.ndjson \
  e2e/fixtures/fs-context/cwd-unique.oracle.ndjson
```

The replay checks readiness, exact exit identities, signed descriptor, return
values, labelled entry/exit times, unchanged snapshots after failure and final
zero drop count for this small capture. No identities/timestamps were replaced
and no stream records were removed. This proves neither downstream normalization
nor universal losslessness.

## Full producer verification and measurements

The expanded five-test isolated-guest suite now passes, including missing-BTF
startup injection, mount/chroot/deleted-cwd oracles, 1,000 execs and shared-fs,
output-buffer and descriptor races. See the current
[development note](../../../docs/devnotes/filesystem-context-feasibility.md)
for the exact evidence boundary, 64 MiB burst-test configuration and regressions.

`find-guest-cold.results.json`, `.acquisition.json` and `.manifest.json` retain
six aggregate trials (three each enabled/disabled) using the default 4 MiB ring.
**Every trial dropped records**, including the baseline. No zero-loss or UX
budget is established. `production-bytecode.json` records selected live program
sizes, not per-event CPU cost or exact stack depths. These aggregates do not
export the raw find paths.

## Offline cost replay (M1)

```sh
python3 e2e/fixtures/fs-context/measure.py cold-summary \
  e2e/fixtures/fs-context/find-guest-cold.results.json
python3 -m unittest discover -s e2e/fixtures/fs-context -p test_measure.py -v
```

The replay computes the volume/loss proxy, command/tracer CPU, bytes per record
and enabled-minus-disabled paired differences from the committed aggregate.
Percentages are calculated before rounding. `records + drops` is **not an exact
BPF attempt count**: stream records also include userspace-generated events.
The [devnote](../../../docs/devnotes/filesystem-context-feasibility.md) explains
that limitation and gives the static binary/ring size account.

The historical cold experiment remains available as
`measure.py cold OUTPUT --binary BINARY --disposable-guest`. It intentionally
uses auid 1000 / euid 0, drops **guest** caches and runs `find /`; do not use it
as the production-shaped M2 experiment. The former implicit positional command
is replaced by an explicit opt-in subcommand to avoid accidental measurements.

## Warm workload ladder (M2)

**81 trials completed on 2026-12-16** against producer `6e30258` and pinned
source `9adb59e`. See [Recorded evidence](#recorded-m2-evidence) below. Reruns
must use one disposable QEMU guest, serially, with verified binary inputs.
This is a relative file-sink comparison, not a Sanjaya pipeline qualification or
permission to activate the context. M3 still needs the real story images/E2E.

### Inputs and guest preparation

1. Use the previously verified Ubuntu image with SHA-256
   `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`.
   Verify its digest on the host before booting a disposable overlay. Retain
   that verification and the full QEMU launch command with the results.
2. Boot with **`-smp 1 -m 1024`** and no CPU hotplug/ballooning changes. Use the
   supported kernel/BTF from that image. Prepare a user with UID/GID **1000**
   and a writable home. Run the harness as guest root with an audit login UID
   other than 1000, so its own fixture setup and output writes are not traced.
   Each workload child sets auid 1000 and drops all groups and Unix IDs to
   UID/GID 1000 before exec. The tracer remains privileged.
3. Build and transfer **two different production binaries**, without test
   features or fault-injection settings. Copy `measure.py` into the guest.
   The candidate uses producer-fix base
   **`6e30258b6d2978270d0ebe55be850cf071e458fa`** or a qualified descendant;
   the pinned baseline is
   **`9adb59ef57b1e95cf391c949075b0efee73d588c`**, the `BLOODHOUND_COMMIT`
   in [Story mise.toml at the supplied abyss0 revision](https://github.com/abyss0-dev/abyss0/blob/bbe462eef1e3caa87e8fcac7992101dd088b810d/pocs/story/mise.toml#L8-L9).
   Do not substitute a new release, rebuild the same candidate as the pinned
   arm, or infer the binary from its filename.
4. Copy `ladder-manifest.example.json` and replace both binary SHA-256
   placeholders with verified values. Update the candidate source commit only
   if measuring a qualified descendant of the specified producer-fix base. Confirm the
   host-attested image digest and QEMU resource arguments. The harness checks
   binary bytes, full source-SHA syntax, pin identity, guest CPU/RAM, root and
   QEMU DMI before starting. Source/image provenance is **host-attested**, not
   magically verified from inside the guest. The emitted manifest records the
   actual kernel, BTF and harness hashes, binary inputs and guest resources.
5. Ensure no other tracer, learner workload or background benchmark is running.
   Start from a clean disposable guest: an existing output directory or
   `/home/<uid-1000-user>/fs-cost-ladder` fixture causes refusal, not deletion.

Offline plan inspection (safe on a host):

```sh
python3 e2e/fixtures/fs-context/measure.py plan
```

Actual invocation **inside the disposable guest only**, when authorized:

```sh
python3 measure.py ladder /root/fs-cost-results \
  --manifest /root/ladder-manifest.json --disposable-guest
```

The harness does not launch QEMU, change host settings, resize the ring, fetch
binaries/images or clean up other processes. On failure it kills its own child
process groups and preserves diagnostics/partial results. Dispose of the guest
after collecting evidence rather than reusing its caches or deleting home data.

### Work and arm controls

Each rung creates exactly **1,000, 4,000, 16,000 or 64,000 regular files**, eight
bytes each, in subdirectories of 100 files. Directory entries are additional;
`rung` always names the regular-file count. The fixed synthetic tree is owned by
the principal and lives below its home. Commands are `find DIR`, `ls -lR DIR`
and `for i in $(seq N); do (cd /tmp && /bin/true); done` for `N = rung / 16`.
All stdout goes to `/dev/null`; locale is C. Before **every** measured trial,
the same command gets an untraced warmup, including for the pinned arm. No
cache flushing occurs in the ladder.

Each trial starts a fresh daemon, writes NDJSON to a file, waits for readiness,
runs one workload and gracefully terminates the daemon to collect the final
heartbeat. All arms explicitly pass `--uid 1000 --ring-buffer-size 4194304`.
The candidate-disabled arm adds **`--disable-fs-context`**; the candidate-enabled
arm adds **`--enable-fs-context`**. The fixed producer defaults to legacy mode;
relying on that default for the enabled arm would silently invalidate the
comparison. **Readiness enforces the arm**: enabled requires `context.fs_anchor`
and all eight new collector keys (chroot plus seven stat-family collectors) true,
with an explicit unique/legacy mount domain. Disabled requires the context key,
mount domain and all eight collector keys **absent**, matching fixed producer
selection semantics. Pinned uses the separate pinned binary, receives **neither
filesystem-context flag** (its CLI predates them), and requires those keys/domain
absent too. Every arm verifies principal and ring
size from readiness. A failed readiness or nonzero command/daemon exit aborts
the experiment; it is never converted into a zero-drop result.

There are exactly three trials per candidate arm per command/rung: **AB, BA,
AB** (`disabled, enabled, enabled, disabled, disabled, enabled`). These are six
positions of the repeating ABBA order; complete ABBA blocks cannot provide
exactly three trials per arm. This preserves the balanced three-pair design
instead of silently claiming six trials per arm or an impossible full ABBA.

After the candidate ladder, the pinned binary runs three times at the earliest
observed candidate knee for each command. If neither candidate arm drops, it
runs at the maximum rung as a **reference**, not as an invented knee. The pin
check reports whether its all-repetitions-zero-loss classification matches the
disabled candidate there. This limited check cannot prove identical throughput
or locate the pinned binary's own knee.

### Results and decision boundary

`manifest.json` pins inputs. `results.json` is atomically updated after every
successful trial; raw captures, daemon stderr and command stderr remain beside
it, including on failure. Trials record exact argv, repetition/order, elapsed
wall time, command and tracer user/system CPU, return codes, readiness,
collection diagnostics, final drop total, stream count, capture hash/bytes and
**the sum of every heartbeat's `events_emitted_delta`**. The latter plus final
drops is `produced_total`, a **stream-volume proxy**, not an exact BPF-attempt
counter. It includes userspace-derived records and preceding heartbeats; the
final heartbeat samples its counter before its own emission. Variation in
heartbeat counts may therefore affect exact stability. The summary reports
produced ranges/stability without hiding variation or assuming a tolerance.

`summary.json` is derived, not handwritten. It reports each candidate knee
(the lowest rung with any drop in any of its three repetitions), per-group drop
counts/loss fractions, produced ranges, collection-failure presence, pinned
reference coverage/classification and A2. Missing/duplicate candidate
repetitions fail closed. A partial candidate-only summary explicitly reports
`pinned_complete: false`. Recompute offline with:

```sh
python3 e2e/fixtures/fs-context/measure.py ladder-summary RESULTS/results.json
```

A2 is checked **at every rung**, not merely by comparing knees: if all disabled
repetitions have zero drops, every enabled repetition must have zero drops.
This also catches non-monotonic results that a knee-only check would miss.
A lower enabled knee or any such rung is a regression. Retain its losses, keep
context disabled in story images and ask the owner before mitigation. No
latency/CPU budget is invented. Even with A2 true, incomplete pin checks,
collection failures or unexplained produced-count variation require review;
`activation_authorized` is always false. M3 and the remaining producer matrix
are independent activation gates.

Prior findings: the index and F-1–F-7 at abyss0
`bbe462eef1e3caa87e8fcac7992101dd088b810d`,
[findings.md:9–31](https://github.com/abyss0-dev/abyss0/blob/bbe462eef1e3caa87e8fcac7992101dd088b810d/docs/poc/findings.md#L9-L31),
were searched for ring/cost/capture/VM concerns. No ring/overhead record matched.
F-1 requires real pinned captures rather than synthetic proof of conformance;
these offline harness tests are not measurement evidence. F-4 warns about
privileged QEMU cleanup; this harness never launches or kills a guest. F-7's
single-vCPU contention is consistent with preserving production-shaped CPU
resources, but is provisioning evidence, not a tracer-cost measurement.

### Recorded M2 evidence

- `warm-ladder.results.json` contains all **81** real guest trial aggregates,
  exact argv, readiness, drops, emitted counters, timings and capture hashes.
- `warm-ladder.summary.json` is reproduced by `measure.py ladder-summary`.
  Candidate knees agree on the sampled grid: find does not drop through 64k
  files, ls first drops at 16k, exec at 64k (4,000 iterations). No enabled run
  drops at a rung where all disabled repetitions have zero drops: sampled A2
  is true. Pinned zero/nonzero-loss classification agrees at the three reference
  rungs. Enabled overload loss is larger; this is not a loss-free system.
  Disabled-candidate median tracer CPU is also **1.16–1.34 s above the pin**
  at those reference rungs despite identical attached sets/probe counts. The
  cause is unestablished and pinned trials were not interleaved. Matching drop
  classification does not make the disabled candidate a cost-neutral fallback;
  M3 must record candidate-enabled/disabled and pinned CPU or readiness latency,
  or the owner must explicitly accept that difference before fallback use.
- `warm-ladder.manifest.json` pins image, binaries, source archives, toolchains,
  harness, guest configuration, independent fixture counts, artifacts, failed
  preparation attempts and shutdown. `warm-ladder.user-data` is the exact
  **disposable guest-only** cloud-init input; its intentionally public fixture
  password is suitable only for the recorded loopback-bound QEMU SSH forward.
- `warm-ladder.stderr-inventory.json` retains the sizes/hashes of all command,
  warmup and daemon stderr files. All measured command and warmup stderr files
  were empty. Raw captures remain in the powered-off disposable overlay;
  aggregates export no raw register arguments or non-fixture paths.

```sh
python3 e2e/fixtures/fs-context/measure.py ladder-summary \
  e2e/fixtures/fs-context/warm-ladder.results.json
python3 -m unittest discover -s e2e/fixtures/fs-context -p test_measure.py -v
```

This evidence PR is based on merged producer `7aad75f`, but the recorded run
still identifies measured source `6e30258`, its actual binary hashes and the
original private harness commit/hash. Those historical identities are not
rewritten to the PR base. `measure.py` retains the recorded harness bytes; the
rebase is not a new measurement or qualification of a different binary.

The fixture test replays all 81 effective arms, source identities, exact daemon
arguments, complete repetitions, zero return codes, counter arithmetic, empty
command/warmup stderr and the derived summary. These are real aggregates, not
synthetic replacement events or proof of missing functional acceptance cases.

The main uncertainties are retained, not converted into a pass: the coarse grid
cannot rule out a shifted cliff inside an interval; emitted-plus-drops is not
an exact BPF attempt counter; pinned adds `exec_view`; overloaded exec proxies
vary; timings of very short commands include 20-ms wait polling; tracer CPU
includes startup and drain. Both measured userspace binaries were built with
the same inherited rustc nightly commit `12c36e253` (2026-08-10), not the
repository-declared July-29 userspace toolchain, while embedded BPF used the
declared July-29 toolchain. An explicit July-29 musl build later failed because
that toolchain's musl target was absent. No host toolchain was installed. See
the manifest and [devnote](../../../docs/devnotes/filesystem-context-feasibility.md)
for exact build hashes, results, CPU/timing tables and release-qualification
limits. This does not assert byte identity with a deployed release artifact,
M3 success, or permission to enable story images.

## S2 startup attribution follow-up

[STARTUP.md](STARTUP.md) records the interleaved Docker-built P/D/E startup,
five-second idle and drain experiment, exact provenance, 18 real trials,
separate untimed syscall attribution and offline replay. D's additional system
CPU is before readiness (median +1.15 s versus P), not steady-state idle or
drain. This narrows M2 finding 1 without changing its historical binary hashes,
authorizing production activation, or substituting for M3 story-load gates.

## Evidence boundary of the original native capture

This capture does not cover the full mount/chroot/deleted-cwd matrix, 1,000 execs, production shared-fs races, absent-BTF startup injection, or three cold `find /` measurements. It establishes no production overhead/UX budget, universal kernel support, CI result or independent review. The expanded guest suite and aggregate measurements are separate evidence described above; this small native capture alone does not establish those gates.
