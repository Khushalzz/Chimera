"""Owned static-musl hurdle probe schema and trace parser tests."""
import importlib.util
import inspect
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
        records = probe.parse_trace_records(b"\n" + raw)
        self.assertEqual(records[0], {"pid": 113, "name": "arch_prctl",
                                      "qemu_line": "113 arch_prctl(4098,0x400) = 0"})
        self.assertEqual(records[1]["qemu_line"], "113 Unknown syscall 334")
        self.assertEqual(records[-1]["name"], "exit_group")
        self.assertEqual([r["name"] for r in records], probe.parse_trace(raw))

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
        self.assertIn(b"unrecognized arguments", result.stderr)
        invalid = subprocess.run([sys.executable, str(SCRIPT), "--fixture", "/tmp/anything"],
                                 capture_output=True, timeout=15)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn(b"invalid choice", invalid.stderr)

    def test_tls_profile_preserves_legacy_loader_rejection(self):
        from unittest.mock import patch
        from chimera import elf, linux_guest_abi
        from chimera.x86_lifter import Unsupported
        calls=[]
        admitted=object()
        def load(path, *, allow_tls_metadata=False):
            calls.append(("load",allow_tls_metadata))
            if not allow_tls_metadata:raise ValueError("dynamic linking and TLS are unsupported")
            return admitted
        def lift(image, argv, *, allow_vector=False, allow_linux_runtime=False):
            self.assertIs(image,admitted)
            self.assertEqual(argv[-1],b"x")
            calls.append(("lift",allow_vector,allow_linux_runtime))
            raise Unsupported("fixture first unsupported instruction")
        with patch.object(elf,"load_supported_elf",load), patch.object(linux_guest_abi,"lift_x86_process",lift):
            result=probe.lift_profiles(Path("owned-fixture"),("x",))
        self.assertEqual(calls,[("load",False),("load",True),("lift",True,True)])
        self.assertEqual(result[0],{"profile":"loader","status":"rejected","first_reason":"dynamic linking and TLS are unsupported"})
        self.assertEqual(result[1],{"profile":"linux_entry+vector+runtime+tls_metadata",
                                   "options":{"allow_vector":True,"allow_linux_runtime":True},
                                   "loader_options":{"allow_tls_metadata":True},
                                   "status":"unsupported","first_reason":"fixture first unsupported instruction"})

    def test_tls_profile_when_available_independently_rejects_or_admits(self):
        from unittest.mock import patch
        from chimera import elf,linux_guest_abi
        def lift(image,argv,*,allow_vector=False,allow_linux_runtime=False):return object()
        def load_old(path):return object()
        def load_reject(path,*,allow_tls_metadata=False):
            if allow_tls_metadata:raise ValueError("missing PHDR")
            return object()
        def load_ok(path,*,allow_tls_metadata=False):return object()
        for loader,extra_status in ((load_old,None),(load_reject,"rejected"),(load_ok,"admitted_not_executed")):
            with self.subTest(loader=loader.__name__), patch.object(elf,"load_supported_elf",loader), patch.object(linux_guest_abi,"lift_x86_process",lift):
                result=probe.lift_profiles(Path("owned-fixture"))
                self.assertEqual([r["profile"] for r in result[:3]],["linux_entry","linux_entry+vector","linux_entry+vector+runtime"])
                self.assertTrue(all(r["status"]=="admitted_not_executed" for r in result[:3]))
                if extra_status is None:self.assertEqual(len(result),3)
                else:
                    self.assertEqual(len(result),4)
                    self.assertEqual(result[3]["status"],extra_status)
                    self.assertEqual(result[3]["loader_options"],{"allow_tls_metadata":True})
                    if extra_status=="rejected":self.assertEqual(result[3]["first_reason"],"missing PHDR")

    def check_fixture(self, key, command_args, fixture_path, args, expected):
        if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
            self.skipTest("x86-64 Linux native oracle required")
        if not shutil.which("zig") and importlib.util.find_spec("ziglang") is None:
            self.skipTest("installed Zig required")
        if importlib.util.find_spec("capstone") is None:
            self.skipTest("CHIMERA dependencies required")
        result = subprocess.run([sys.executable, str(SCRIPT), *command_args],
                                capture_output=True, timeout=360)
        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, report)
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["fixture"], fixture_path)
        self.assertEqual(report["fixture_key"], key)
        self.assertEqual(report["argv"], args)
        self.assertTrue(report["native"]["exact_fixture_parity"])
        self.assertEqual(report["native"]["exit_status"], 37)
        self.assertEqual(report["native"]["stdout_hex"], expected[0].hex())
        self.assertEqual(report["native"]["stderr_hex"], expected[1].hex())
        self.assertEqual(report["native"]["exit_status"], expected[2])
        self.assertEqual(len(report["owned_elf_sha256"]), 64)
        self.assertEqual(len(report["fixture_sha256"]), 64)
        self.assertTrue(report["chimera_static_admission"])
        from chimera.linux_guest_abi import lift_x86_process
        if ("allow_linux_runtime" in inspect.signature(lift_x86_process).parameters
                and report["chimera_static_admission"][0]["profile"] != "loader"):
            runtime = [r for r in report["chimera_static_admission"]
                       if r["profile"] == "linux_entry+vector+runtime"]
            self.assertEqual(len(runtime), 1)
            self.assertEqual(runtime[0]["options"],
                             {"allow_vector": True, "allow_linux_runtime": True})
        from chimera.elf import load_supported_elf
        if ("allow_tls_metadata" in inspect.signature(load_supported_elf).parameters
                and "allow_linux_runtime" in inspect.signature(lift_x86_process).parameters):
            tls = [r for r in report["chimera_static_admission"] if r["profile"] == "linux_entry+vector+runtime+tls_metadata"]
            self.assertEqual(len(tls),1)
            self.assertEqual(tls[0]["loader_options"],{"allow_tls_metadata":True})
            self.assertEqual(tls[0]["options"],{"allow_vector":True,"allow_linux_runtime":True})
        for outcome in report["chimera_static_admission"]:
            self.assertIn(outcome["status"],
                          ("unsupported", "rejected", "admitted_not_executed"))
            if outcome["status"] != "admitted_not_executed":
                self.assertTrue(outcome["first_reason"])
        self.assertIn(report["qemu"]["status"],
                      ("not_installed", "observed", "no_trace_events", "oracle_error"))
        if report["qemu"]["status"] == "observed":
            self.assertTrue(report["qemu"]["syscalls_in_order"])
            self.assertEqual([event["name"] for event in report["qemu"]["syscall_records"]],
                             report["qemu"]["syscalls_in_order"])
            self.assertEqual(sorted(set(report["qemu"]["syscalls_in_order"])),
                             report["qemu"]["syscall_names"])


        return report

    def test_owned_fixture_probe(self):
        self.check_fixture("argv", [], "tests/fixtures/argv_stdio.c",
                           ["hello world", "--literal"], probe.EXPECTED)

    def test_owned_alloc_probe(self):
        expected = (f"sum={sum(i*i+2 for i in range(32))} argc=2\n".encode(),
                    b"", 37)
        self.assertEqual(probe.ALLOC_EXPECTED, expected)
        report = self.check_fixture("alloc", ["--fixture", "alloc"],
                                    "tests/fixtures/libc_alloc.c", ["x"], expected)
        self.assertIn("-fno-builtin-malloc", report["compiler_flags"])
        self.assertIn("-fno-builtin-free", report["compiler_flags"])


if __name__ == "__main__":
    unittest.main()
