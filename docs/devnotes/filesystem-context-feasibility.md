# Filesystem-context capture: prerequisite probe

This is implementation progress, not an extension of the output contract. The
canonical specification amendment is still required before hook integration,
readiness advertisement, event layouts, or release. No new facts are emitted by
this change. In particular, `context.fs_anchor` is not advertised merely because
some BTF members resolve.

## Inputs and prior evidence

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
privileged QEMU processes; no QEMU process was started in this investigation.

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
