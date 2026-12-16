# S2: startup, idle and drain attribution

This is a local disposable-guest experiment, not story-image activation approval.
It follows the M3 S2 plan and investigates finding 1 in
[the feasibility devnote](../../../docs/devnotes/filesystem-context-feasibility.md).
The M2 evidence is preserved from `841997fbd353752eee55488c8d4700c6fa8696c7`.
No producer implementation, timeout, ring size or production image was changed.

## Inputs and reproduction

`startup.results.json` includes the measured manifest, exact argv, readiness,
clock samples, `/proc` samples, `wait4` usage, final heartbeat and capture hashes.
`startup.provenance.json` records source archives, Docker tooling and artifact
hashes. P is `9adb59ef57b1e95cf391c949075b0efee73d588c`; D and E are
`7aad75faa659a79ae4b43e33be773cb40da0cbd1` with explicit disable/enable flags.
Both binaries were built by each commit's **unchanged `make build-docker`** from
separate clean `git archive` exports. There were no fault features. The toolchain
is nightly-2026-07-29 (`rustc 26ae60a9e`, LLVM 22.1.8), musl, bpf-linker 0.10.2.
The Docker base digest and shared toolchain image ID are recorded, rather than
assuming the mutable Ubuntu tag is a pin. Package repositories and rustup's
installer are not hermetic; future byte identity is not promised. Preserve the
recorded Docker image when repeating, and record all new binary hashes.

| Binary | SHA-256 |
| :--- | :--- |
| P | `31093219a5022319fa7727c7dc91a8db82ade520496f7237c802fbd2f3743219` |
| D/E | `3bce587848b4769f0f9f254fb5ba5e026f903103cc1b6016d104aa164398051f` |

The host is the existing Hyper-V nested VM. The original powered-off M2 overlay
was read with `qemu-img convert` to create a **standalone experiment-owned copy**
in this worktree; neither the original overlay nor its backing image was written.
The seed was copied. QEMU used KVM, `-cpu host -smp 1 -m 1024`, a loopback-only
SSH forward on 2293, no host mounts, and the same kernel `6.8.0-155-generic` and
BTF digest `34946fb571d40ed0ac0d793074ed8b2045cbab35c72667f1ebf2958ad4d2e709`.
There was no other Bloodhound process. The harness ran as guest root with auid 0;
Bloodhound admitted auid 1000. No learner workload ran during the five-second
idle interval. Files are the sink; no caches were flushed.

For a new authorized run, export the two sources into separate directories under
this worktree's ignored `target/`, and run `make build-docker` there with separate
absolute `DOCKER_OUTPUT` directories. Copy the two outputs, `measure.py` and
`startup.py` into the owned guest. Copy the config from
`startup.results.json`'s `metadata.config`, update binary paths, hashes and build
provenance, then run **inside the disposable guest only**:

```sh
python3 /root/measure.py startup /root/new-startup-results \
  --manifest /root/manifest.json --disposable-guest
```

Existing output directories are refused. Every completed timed trial is persisted
before starting the next. A missing ready record, wrong arm, timeout, nonzero
exit or missing `Shutdown complete` aborts. Clean up the guest explicitly even
if a run fails. Live mode neither boots nor powers off a guest itself.

Offline checks (no guest, BPF or builds):

```sh
python3 -m unittest discover -s e2e/fixtures/fs-context -p 'test_*.py' -v
python3 e2e/fixtures/fs-context/measure.py startup-plan
python3 e2e/fixtures/fs-context/measure.py startup-summary \
  e2e/fixtures/fs-context/startup.results.json > target/startup-replay.json
cmp target/startup-replay.json e2e/fixtures/fs-context/startup.summary.json
python3 e2e/fixtures/fs-context/startup_trace_summary.py \
  target/s2/final/attribution-*.strace > target/startup-trace-replay.json
cmp target/startup-trace-replay.json e2e/fixtures/fs-context/startup.trace-details.json
```

## Method and clock boundaries

Order is **P D E E D P, three cycles**, six trials per arm. For each trial:
start Bloodhound to a file, wait for its first readiness line, sample CPU and
VmHWM, idle at least five seconds, sample again, SIGTERM, and `wait4` for exit.
The stream must have readiness and a final heartbeat. All 18 trials ended with
zero drops, no collection failures, zero exit status and `Shutdown complete`.

`/proc/<pid>/stat` starttime is CLOCK_BOOTTIME ticks; the ready header is
CLOCK_MONOTONIC nanoseconds (`bloodhound/src/clock.rs`). The harness measures
boot-minus-monotonic before and after each trial, converts starttime to the
ready clock domain and rejects a discontinuity. It does not assume Linux proc
starttime and the header are interchangeable. Tick quantization is 10 ms on this
guest; start-to-ready is correspondingly approximate. CPU at readiness is a
post-line `/proc` sample, not a kernel-atomic timestamp sample: actual ready
sample lag was 1.54–6.16 ms. Startup CPU includes all process work up to that
sample, including load/attach; it cannot distinguish verifier work from every
other initialization operation by itself. Idle CPU is the difference between
the pre-SIGTERM and ready samples. Drain CPU is `wait4` total minus the
pre-SIGTERM sample. Signed sub-tick residuals are retained, not clamped.

Drain wall time is SIGTERM-to-observed-exit and includes up to the existing
20-ms `wait4` polling step; it is not the timestamp of the stderr line.
VmHWM samples are retained and `wait4.ru_maxrss` supplies the final high-water
mark. No child processes are expected for the timed binary.

## Results

Values below are median [minimum–maximum], n = 6. Full-precision replayable
values are in `startup.summary.json`. CPU columns are **system CPU seconds**;
user CPU is retained separately in the summary and is small (startup median
P .010, D .015, E .020 s).

| Arm | Startup system CPU s | Five-second idle system CPU s | Drain system CPU s | Start-to-ready ms | SIGTERM-to-exit ms | Final peak RSS KiB |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| P | .230 [.220–.260] | .005 [.000–.010] | .031 [.023–.071] | 263 [256–306] | 888 [874–898] | 23,530 [23,528–23,532] |
| D | 1.380 [1.290–1.570] | .000 [.000–.010] | .041 [.035–.048] | 1,489 [1,339–1,660] | 878 [873–891] | 27,608 [27,004–28,064] |
| E | 2.105 [1.660–2.330] | .010 [.000–.010] | .039 [.021–.078] | 2,203 [1,741–2,453] | 1,018 [1,014–1,041] | 27,546 [27,520–27,808] |

**Finding 1's extra disabled-candidate cost is before readiness**, not five-second
idle or drain: D minus P startup system-CPU medians is **1.15 s**, consistent
with M2's 1.16–1.34 s total-CPU difference. Start-to-ready median increases by
**1.225 s**. No trial exceeds the reference 6 s readiness or 2 s shutdown bounds.
These are isolated producer intervals, not proof that the real Runtime pipeline
meets its end-to-end phase deadlines under story load.

## Untimed syscall attribution

After the timed trials, one separate run per arm used:
`strace -f -C -T -yy -e trace=bpf,perf_event_open,open,openat,read`.
`-C` retains decoded calls and a summary; `-c` alone cannot identify BPF commands.
`open` is included because the musl binary uses it rather than `openat` for BTF.
`-yy` identifies the BTF read fd. These runs are excluded from every timed metric.

| Arm | BPF_PROG_LOAD calls | BPF_MAP_CREATE calls | BTF opens / reads | BPF_PROG_LOAD elapsed s under strace |
| :--- | ---: | ---: | :--- | ---: |
| P | 106 | 29 | 2 / 2,992 | .185 |
| D | 106 | 32 | 2 / 2,992 | 1.440 |
| E | 122 | 32 | 2 / 2,992 | 2.052 |

Counts include capability checks and failed attempts, not just attached probes.
The same P/D load count and BTF reads do **not** mean the programs cost the same
to load. Decoded truncated kernel program names `sys_enter_renam` and
`sys_enter_symli` each have two loads: 778 instructions each in P, 3,954 each in
D/E. Their combined observed load elapsed time is .00276 s in P and .31707 s
in D. Total load-call elapsed difference is 1.255 s. This independently locates
the additional work in loading the enlarged existing programs. It does not prove
which verifier branch or instruction causes the extra cost, nor justify an
optimization or a timeout change. `-T` elapsed time is not CPU, tracing affects
it, and n = 1 is attribution rather than a performance distribution.

The sanitized per-program instruction counts, durations and command totals are
in `startup.trace-details.json`; `startup.attribution.json` binds them to the
raw strace hashes. Raw traces/captures remain ignored under `target/s2/final/`
and in the powered-off owned guest. No raw register operands or read buffers
are committed. All program names in the sanitized evidence are kernel-provided
truncated names; collisions are intentionally aggregated rather than guessed.

## Limits and disposition

- The first complete preparation run is retained under `target/s2/guest-results/`.
  It also showed extra D startup CPU. The final run adds final-heartbeat capture
  validation, `open` tracing and per-call elapsed timing. No failed timed trial
  was removed from the final run; the committed run contains all 18 in order.
- An initial SSH connection used the wrong fixture password and failed before
  deployment; the exact committed M2 seed specifies public guest password `root`.
  No host known_hosts file or SSH configuration was changed.
- The owned guest was synced and powered off; console ends `reboot: Power down`,
  QEMU removed its pidfile and the loopback SSH port closed. No host BPF or host
  configuration change, push, production change or repository setting change ran.
- These Docker-built binaries differ from the earlier native M2 and G1 binaries.
  They qualify the local release build path; compare these hashes with hosted
  E2E and image manifests before treating numbers as shipped-artifact evidence.
- S2 resolves the **phase** of the regression, not owner acceptance of lower
  readiness headroom, real story-load cost, Sanjaya ingestion or producer gates.
  M3 local/hosted runs and independent review remain necessary. No activation
  authorization is encoded; `activation_authorized` is always false.

Prior knowledge: M2's findings search is recorded in the fixture README at
`841997f`. F-7 (single-vCPU startup contention) and F-3 (guest clock domains)
apply to this attribution; see the linked discussion in the devnote. Philosophy
`oracle-first` is implemented by offline arithmetic/mutation/replay tests;
`optimize-last-by-evidence` is respected by measuring without optimizing or
inventing budgets.
