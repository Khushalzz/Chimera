"""Owned static-musl hurdle probe schema and trace parser tests."""
import importlib.util
import json
import platform
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "probe_libc_owned.py"
SPEC = importlib.util.spec_from_file_location("owned_libc_probe", SCRIPT)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class OwnedLibcProbeTests(unittest.TestCase):
    def test_qemu_trace_parser(self):
        raw = (b"113 arch_prctl(4098,0x400) = 0\n"
               b"113 Unknown syscall 334\n"
               b"113 write(2,0x600,15)fixture stderr\n"
               b" = 15\n"
               b"113 writev(1,0x800,2) = 28\n"
               b"113 exit_group(37)\n")
        self.assertEqual(probe.parse_trace(raw),
                         ["arch_prctl", "unknown:334", "write", "writev", "exit_group"])
        self.assertEqual(probe.parse_trace(b"fixture stderr\n"), [])

    def test_observed_checks_all_three(self):
        out, err, status = probe.EXPECTED
        self.assertTrue(probe.observed(subprocess.CompletedProcess([], status, out, err))
                        ["exact_fixture_parity"])
        for o, e, s in ((out+b"!", err, status), (out, err+b"!", status), (out, err, 0)):
            self.assertFalse(probe.observed(subprocess.CompletedProcess([], s, o, e))
                             ["exact_fixture_parity"])

    def test_reject_arguments(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "unexpected"],
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"accepts no arguments", result.stderr)

    def test_owned_fixture_probe(self):
        if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
            self.skipTest("x86-64 Linux native oracle required")
        if not shutil.which("zig") and importlib.util.find_spec("ziglang") is None:
            self.skipTest("installed Zig required")
        if importlib.util.find_spec("capstone") is None:
            self.skipTest("CHIMERA dependencies required")
        result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, timeout=360)
        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, report)
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["fixture"], "tests/fixtures/argv_stdio.c")
        self.assertEqual(report["argv"], ["hello world", "--literal"])
        self.assertTrue(report["native"]["exact_fixture_parity"])
        self.assertEqual(report["native"]["exit_status"], 37)
        self.assertEqual(report["native"]["stdout_hex"], probe.EXPECTED[0].hex())
        self.assertEqual(report["native"]["stderr_hex"], probe.EXPECTED[1].hex())
        self.assertEqual(len(report["owned_elf_sha256"]), 64)
        self.assertEqual(len(report["fixture_sha256"]), 64)
        self.assertTrue(report["chimera_static_admission"])
        for outcome in report["chimera_static_admission"]:
            self.assertIn(outcome["status"],
                          ("unsupported", "rejected", "admitted_not_executed"))
            if outcome["status"] != "admitted_not_executed":
                self.assertTrue(outcome["first_reason"])
        self.assertIn(report["qemu"]["status"],
                      ("not_installed", "observed", "no_trace_events", "oracle_error"))
        if report["qemu"]["status"] == "observed":
            self.assertTrue(report["qemu"]["syscalls_in_order"])
            self.assertEqual(sorted(set(report["qemu"]["syscalls_in_order"])),
                             report["qemu"]["syscall_names"])


if __name__ == "__main__":
    unittest.main()
