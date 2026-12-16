"""Offline structural guards for verifier-visible selection, not kernel execution.

The embedded-object loader test checks real .rodata placement and patching;
QEMU capture/replay remains the behavioral oracle for enabled observations.
"""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]


class CaptureDispatchTests(unittest.TestCase):
    def source(self, name):
        return (ROOT / "bloodhound-ebpf" / "src" / name).read_text()

    def test_flag_remains_immutable_and_volatile(self):
        source = self.source("fs_capture.rs")
        self.assertRegex(source, r"#\[no_mangle\]\s+pub static FS_ENABLED: u32 = 0;")
        self.assertIn("core::ptr::read_volatile(&raw const FS_ENABLED)", source)

    def test_enter_dispatch_does_not_reload_kind_from_map_memory(self):
        source = self.source("fs_capture.rs")
        enter = source.split("pub unsafe fn enter(", 1)[1].split("unsafe fn stat_result(", 1)[0]
        self.assertIn("kind: u8", enter)
        self.assertNotIn("header.kind", enter)
        for operation in ("wire::covered(kind)", "wire::argc(kind)",
                          "E::from_u8(kind)", "record.kind = kind;"):
            self.assertIn(operation, enter)
        self.assertIn("record.entry_ns = header.timestamp_ns;", enter)

    def test_callers_forward_the_kind_used_to_construct_the_header(self):
        rich = self.source("layer3_rich.rs")
        exec_source = self.source("layer2_exec.rs")
        # Each expected call site is distinct; no caller may fall back to a
        # header read when passing the new verifier-visible argument.
        calls = re.findall(r"fs_capture::enter\(ctx, ([^,]+), &entry.header,", rich)
        self.assertEqual(calls, ["EventKind::Openat as u8", "kind", "kind", "kind as u8"])
        self.assertEqual(len(re.findall(r"fs_capture::enter\(", rich)), len(calls))
        self.assertIn("get_task_info(EventKind::Openat as u8)", rich)
        self.assertIn("entry.header = get_task_info(kind);", rich)
        self.assertIn("entry.header = get_task_info(kind as u8);", rich)
        self.assertEqual(re.findall(r"fs_capture::enter\(ctx, ([^,]+), &entry.header,", exec_source),
                         ["kind as u8"])
        self.assertIn("fill_task_info(kind as u8, &mut entry.header);", exec_source)
        for name in ("try_enter_path", "try_enter_at_path", "enter_path_arg",
                     "try_enter_fd", "try_enter_two_path"):
            self.assertIn(f"#[inline(always)]\nunsafe fn {name}(", rich)
        self.assertIn("#[inline(always)]\nunsafe fn capture_exec(", exec_source)


if __name__ == "__main__":
    unittest.main()
