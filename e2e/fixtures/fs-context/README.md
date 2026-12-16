# Filesystem-context producer handoff

This directory contains a small **real production-daemon capture**, its independent native-C oracle, and copies of the canonical anchor/result schemas. It is an interim wire handoff, **not** evidence that the complete acceptance matrix or release gates passed.

## Current selection and evidence boundary

New runs must pass `--enable-fs-context` to select the context and the eight
additional rich collectors (seven stat/access/readlink collectors plus chroot).
The default and `--disable-fs-context` preserve legacy selection and unmarked
framing; specifying both flags is an error. The guest tests explicitly select
the enabled mode and cover both legacy modes.

The artifacts below are unchanged historical evidence from their pinned
binaries, before the opt-in switch and the fchownat fifth-argument fix. Rerun
the producer guest suite on the fixed binary before claiming it was verified
there. Production-shaped paired loss measurements (M2) and enabled story E2E
qualification (M3) remain pending; merging alone must not enable story images.
`measure.py` now explicitly selects both arms. To repeat the historical T13
experiment, copy it into the disposable QEMU guest and run as root:
`python3 measure.py /root/bh-fs-measure` (a new output directory). This remains
the guest-cold overload experiment, not the production-shaped M2 ladder.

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

## Evidence boundary of the original native capture

This capture does not cover the full mount/chroot/deleted-cwd matrix, 1,000 execs, production shared-fs races, absent-BTF startup injection, or three cold `find /` measurements. It establishes no production overhead/UX budget, universal kernel support, CI result or independent review. The expanded guest suite and aggregate measurements are separate evidence described above; this small native capture alone does not establish those gates.
