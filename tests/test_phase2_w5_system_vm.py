"""Worker 5 unit tests: full-system VM planning, acceleration policy and run gating.

Every test here is a unit test. Mocked ``subprocess.Popen`` calls are never
execution evidence and never justify a ``Verified`` route status.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chimera import system_vm as sv

FAKE_QEMU = "/opt/fake/bin/qemu-system-x86_64"


def _fake_runtime(*_args, **_kwargs):
    return ("qemu-system-x86_64", FAKE_QEMU, ("qemu-system-x86_64",))


def _raw_image(directory: Path, name: str = "guest.img", size: int = 4096) -> Path:
    path = directory / name
    path.write_bytes(b"\0" * size)
    return path


class _FakeProc:
    def __init__(self, *, exit_code=None, stdout_text=b"", stderr_text=b""):
        self.stdout = io.BytesIO(stdout_text)
        self.stderr = io.BytesIO(stderr_text)
        self._exit_code = exit_code
        self.terminated = False
        self.killed = False

    def poll(self):
        return self._exit_code

    def wait(self, timeout=None):
        if self._exit_code is None:
            if self.terminated or self.killed:
                self._exit_code = -15
                return self._exit_code
            raise subprocess.TimeoutExpired("fake-qemu", timeout or 0)
        return self._exit_code

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True
        self._exit_code = -9


def _popen_factory(*, serial_text=b"", exit_code=None, calls=None):
    def factory(argv, **kwargs):
        if calls is not None:
            calls.append((list(argv), kwargs))
        path = None
        for index, token in enumerate(argv):
            if token == "-chardev" and index + 1 < len(argv):
                match = re.search(r"path=(.+)$", argv[index + 1])
                if match:
                    path = match.group(1)
        if path and serial_text:
            Path(path).write_bytes(serial_text)
        return _FakeProc(exit_code=exit_code)
    return factory


class ImageFormatTests(unittest.TestCase):
    def test_qcow2_iso_and_raw_detection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            qcow2 = root / "disk.qcow2"
            qcow2.write_bytes(b"QFI\xfb" + (2).to_bytes(4, "big") + b"\0" * 96)
            self.assertEqual(sv.detect_image_format(qcow2), "qcow2")
            iso = root / "boot.iso"
            iso.write_bytes(b"\0" * 32769 + b"CD001" + b"\0" * 64)
            self.assertEqual(sv.detect_image_format(iso), "iso")
            self.assertEqual(sv.detect_image_format(_raw_image(root)), "raw")

    def test_unsupported_qcow2_version_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "disk.qcow2"
            path.write_bytes(b"QFI\xfb" + (9).to_bytes(4, "big") + b"\0" * 96)
            with self.assertRaisesRegex(ValueError, "qcow2 header version"):
                sv.detect_image_format(path)

    def test_directory_is_never_an_image(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "regular file"):
                sv.detect_image_format(Path(td))


class AccelerationPolicyTests(unittest.TestCase):
    def test_kvm_selected_only_when_device_ready(self):
        with patch.object(sv, "kvm_readiness", return_value={"status": "ready", "reason": "ok"}):
            accel, basis = sv.select_acceleration(host_os="Linux", host_arch="x86_64",
                                                  guest_arch="x86_64", requested="auto")
        self.assertEqual(accel, "kvm")
        self.assertIn("KVM_GET_API_VERSION", basis)

    def test_auto_falls_back_to_tcg_before_launch_for_cross_isa(self):
        accel, basis = sv.select_acceleration(host_os="Linux", host_arch="x86_64",
                                              guest_arch="aarch64", requested="auto")
        self.assertEqual(accel, "tcg")
        self.assertIn("software emulation", basis)

    def test_kvm_vm_never_falls_back_to_tcg(self):
        with patch.object(sv, "kvm_readiness", return_value={"status": "unavailable", "reason": "denied"}):
            with self.assertRaisesRegex(ValueError, "kvm-vm unavailable"):
                sv.select_acceleration(host_os="Linux", host_arch="x86_64", guest_arch="x86_64",
                                       requested="auto", backend="kvm-vm")
        with self.assertRaisesRegex(ValueError, "never falls back"):
            sv.select_acceleration(host_os="Linux", host_arch="x86_64", guest_arch="x86_64",
                                   requested="tcg", backend="kvm-vm")

    def test_kvm_requires_matching_isa_and_linux(self):
        with self.assertRaisesRegex(ValueError, "Linux kernel interface"):
            sv.select_acceleration(host_os="Windows", host_arch="x86_64", guest_arch="x86_64",
                                   requested="kvm")
        with self.assertRaisesRegex(ValueError, "guest ISA == host ISA"):
            sv.select_acceleration(host_os="Linux", host_arch="x86_64", guest_arch="aarch64",
                                   requested="kvm")

    def test_whpx_requires_windows_and_probe(self):
        with patch.object(sv, "whpx_readiness", return_value={"status": "unavailable", "reason": "absent"}):
            with self.assertRaisesRegex(ValueError, "whpx unavailable"):
                sv.select_acceleration(host_os="Windows", host_arch="x86_64", guest_arch="x86_64",
                                       requested="whpx")
        with patch.object(sv, "whpx_readiness",
                          return_value={"status": "present-unverified", "reason": "dll present"}):
            accel, _ = sv.select_acceleration(host_os="Windows", host_arch="x86_64",
                                              guest_arch="x86_64", requested="whpx")
        self.assertEqual(accel, "whpx")

    def test_hvf_requires_macos_and_matching_isa(self):
        with self.assertRaisesRegex(ValueError, "macOS host"):
            sv.select_acceleration(host_os="Linux", host_arch="aarch64", guest_arch="aarch64",
                                   requested="hvf")
        accel, _ = sv.select_acceleration(host_os="Darwin", host_arch="aarch64",
                                          guest_arch="aarch64", requested="hvf")
        self.assertEqual(accel, "hvf")

    def test_unknown_acceleration_refused(self):
        with self.assertRaisesRegex(ValueError, "accel must be one of"):
            sv.select_acceleration(host_os="Linux", host_arch="x86_64", guest_arch="x86_64",
                                   requested="xen")


class QemuPlanTests(unittest.TestCase):
    def _plan(self, **kwargs):
        with tempfile.TemporaryDirectory() as td:
            image = _raw_image(Path(td))
            kwargs.setdefault("guest_arch", "x86_64")
            with patch.object(sv, "_resolve_qemu_runtime", side_effect=_fake_runtime):
                return sv.plan_system_vm(image, host={"os": "Linux", "isa": "x86_64"},
                                         accel="tcg", **kwargs)

    def test_admitted_plan_is_json_and_never_executes(self):
        plan = self._plan(debug_exit=True, expected_marker="CHIMERA-W5")
        self.assertTrue(plan["admitted"], plan["reason"])
        json.dumps(plan, allow_nan=False)
        self.assertFalse(plan["executes_guest"])
        self.assertFalse(plan["runtime_verified"])
        self.assertEqual(plan["version"], "unprobed-in-plan")
        self.assertEqual(plan["acceleration"], "tcg")
        self.assertTrue(plan["software_emulation"])
        self.assertEqual(plan["expected_exit_status"], 1)
        self.assertEqual(plan["route_id"], "linux-x86_64-to-linux-x86_64-qemu-system")

    def test_command_is_hardened(self):
        plan = self._plan(debug_exit=True, memory_mib=256, cpus=2)
        command = plan["command"]
        self.assertEqual(command[0], FAKE_QEMU)
        self.assertIn("-nic", command)
        self.assertEqual(command[command.index("-nic") + 1], "none")
        self.assertIn("-no-reboot", command)
        self.assertEqual(command[command.index("-display") + 1], "none")
        self.assertEqual(command[command.index("-monitor") + 1], "none")
        self.assertEqual(command[command.index("-accel") + 1], "tcg")
        self.assertEqual(command[command.index("-m") + 1], "256")
        self.assertEqual(command[command.index("-smp") + 1], "2")
        self.assertEqual(command[command.index("-serial") + 1], "null")
        self.assertNotIn("-serial stdio", " ".join(command))
        drive = next(c for c in command if c.startswith("file="))
        self.assertIn("format=raw", drive)
        self.assertIn("snapshot=on", drive)
        self.assertIn("isa-debug-exit,iobase=0xf4,iosize=0x04", command)

    def test_serial_capture_is_added_only_at_run_time(self):
        plan = self._plan()
        rendered = sv.render_qemu_command(plan, "/tmp/run/serial.log")
        self.assertIn("-chardev", rendered)
        self.assertIn("file,id=ser0,path=/tmp/run/serial.log", rendered)
        self.assertEqual(rendered[rendered.index("-serial") + 1], "chardev:ser0")
        self.assertNotIn("-chardev", plan["command"])

    def test_virtio_attachment_for_non_x86(self):
        with tempfile.TemporaryDirectory() as td:
            image = _raw_image(Path(td))
            with patch.object(sv, "_resolve_qemu_runtime",
                              return_value=("qemu-system-aarch64", "/opt/qemu-system-aarch64",
                                            ("qemu-system-aarch64",))):
                plan = sv.plan_system_vm(image, host={"os": "Linux", "isa": "x86_64"},
                                         guest_arch="aarch64", accel="tcg")
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["machine"], "virt")
        self.assertEqual(plan["attach"], "virtio-blk-device")
        self.assertTrue(plan["software_emulation"])
        self.assertEqual(plan["route_id"], "cross-host-to-linux-aarch64-qemu-system-tcg")
        self.assertIn("virtio-blk-device,drive=hd0", plan["command"])

    def test_guest_args_are_refused(self):
        plan = self._plan(guest_args=("--flag",))
        self.assertFalse(plan["admitted"])
        self.assertIn("guest kernel command line", plan["reason"])

    def test_guest_arch_is_never_guessed(self):
        with tempfile.TemporaryDirectory() as td:
            image = _raw_image(Path(td))
            plan = sv.plan_system_vm(image, host={"os": "Linux", "isa": "x86_64"}, accel="tcg")
        self.assertFalse(plan["admitted"])
        self.assertIn("guest_arch is required", plan["reason"])

    def test_unknown_guest_isa_refused(self):
        plan = self._plan(guest_arch="sparc64")
        self.assertFalse(plan["admitted"])
        self.assertIn("unsupported full-system guest ISA", plan["reason"])

    def test_bounds_are_enforced(self):
        self.assertIn("memory_mib", self._plan(memory_mib=8192)["reason"])
        self.assertIn("cpus", self._plan(cpus=8)["reason"])
        self.assertIn("memory_mib", self._plan(memory_mib=True)["reason"])

    def test_debug_exit_is_x86_only(self):
        plan = self._plan(guest_arch="aarch64", debug_exit=True)
        self.assertFalse(plan["admitted"])
        self.assertIn("x86-only", plan["reason"])

    def test_kernel_boot_requires_append(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kernel = root / "vmlinuz"
            kernel.write_bytes(b"kernel")
            with patch.object(sv, "_resolve_qemu_runtime", side_effect=_fake_runtime):
                refused = sv.plan_system_vm(None, host={"os": "Linux", "isa": "x86_64"},
                                            kernel=kernel, guest_arch="x86_64", accel="tcg")
                admitted = sv.plan_system_vm(None, host={"os": "Linux", "isa": "x86_64"},
                                             kernel=kernel, append="console=ttyS0",
                                             guest_arch="x86_64", accel="tcg")
        self.assertFalse(refused["admitted"])
        self.assertIn("append", refused["reason"])
        self.assertTrue(admitted["admitted"], admitted["reason"])
        self.assertIn("-kernel", admitted["command"])
        self.assertEqual(admitted["command"][admitted["command"].index("-append") + 1], "console=ttyS0")

    def test_comma_in_path_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image = root / "we,ird.img"
            image.write_bytes(b"\0" * 512)
            with patch.object(sv, "_resolve_qemu_runtime", side_effect=_fake_runtime):
                plan = sv.plan_system_vm(image, host={"os": "Linux", "isa": "x86_64"},
                                         guest_arch="x86_64", accel="tcg")
        self.assertFalse(plan["admitted"])
        self.assertIn("comma", plan["reason"])

    def test_missing_runtime_is_runtime_unavailable(self):
        with tempfile.TemporaryDirectory() as td:
            image = _raw_image(Path(td))
            with patch.object(sv, "runtime_tool", return_value=None):
                plan = sv.plan_system_vm(image, host={"os": "Linux", "isa": "x86_64"},
                                         guest_arch="x86_64", accel="tcg")
        self.assertFalse(plan["admitted"])
        self.assertIn("QEMU-system runtime unavailable", plan["reason"])

    def test_unknown_backend_refused(self):
        plan = sv.plan_system_vm(None, backend="vmware")
        self.assertFalse(plan["admitted"])
        self.assertIn("backend must be one of", plan["reason"])


class ExecuteTests(unittest.TestCase):
    def _plan(self, **kwargs):
        with tempfile.TemporaryDirectory() as td:
            image = _raw_image(Path(td))
            with patch.object(sv, "_resolve_qemu_runtime", side_effect=_fake_runtime):
                return sv.plan_system_vm(image, host={"os": "Linux", "isa": "x86_64"},
                                         guest_arch="x86_64", accel="tcg", debug_exit=True,
                                         expected_marker="CHIMERA-W5-BAREMETAL-OK", **kwargs)

    def test_trust_gate_never_launches(self):
        plan = self._plan()
        with patch.object(sv.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(ValueError, "trust-input"):
                sv.execute_system_vm(plan, 5)
        popen.assert_not_called()

    def test_timeout_must_be_positive(self):
        plan = self._plan()
        with patch.object(sv.subprocess, "Popen") as popen:
            for bad in (0, -1, float("nan"), float("inf"), True):
                with self.subTest(timeout=bad):
                    with self.assertRaisesRegex(ValueError, "timeout"):
                        sv.execute_system_vm(plan, bad, trust_input=True)
        popen.assert_not_called()

    def test_guest_initiated_exit_is_recorded(self):
        plan = self._plan()
        calls = []
        with patch.object(sv, "probe_runtime_version", return_value="QEMU emulator version 9.0.0"), \
             patch.object(sv.subprocess, "Popen",
                          side_effect=_popen_factory(serial_text=b"CHIMERA-W5-BAREMETAL-OK\n",
                                                     exit_code=1, calls=calls)):
            observed = sv.execute_system_vm(plan, 30, trust_input=True)
        self.assertTrue(observed["marker_observed"])
        self.assertTrue(observed["guest_exit_observed"])
        self.assertTrue(observed["guest_initiated_exit"])
        self.assertEqual(observed["termination_reason"], "guest-exit")
        self.assertEqual(observed["exit_status"], 1)
        self.assertTrue(observed["observable_output_match"])
        argv, kwargs = calls[0]
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertNotIn("CHIMERA_SECRET", kwargs["env"])
        self.assertIn("format=raw", " ".join(argv))

    def test_host_terminated_vm_is_never_a_clean_guest_exit(self):
        plan = self._plan(marker_grace_seconds=0.0)
        with patch.object(sv, "probe_runtime_version", return_value="QEMU"), \
             patch.object(sv.subprocess, "Popen",
                          side_effect=_popen_factory(serial_text=b"CHIMERA-W5-BAREMETAL-OK\n")):
            observed = sv.execute_system_vm(plan, 30, trust_input=True)
        self.assertTrue(observed["marker_observed"])
        self.assertFalse(observed["guest_exit_observed"])
        self.assertFalse(observed["guest_initiated_exit"])
        self.assertEqual(observed["termination_reason"], "marker-observed-terminated-by-host")
        self.assertEqual(observed["exit_status"], 143)
        self.assertFalse(observed["observable_output_match"])

    def test_deadline_terminates_and_reports_timeout(self):
        plan = self._plan()
        with patch.object(sv, "probe_runtime_version", return_value="QEMU"), \
             patch.object(sv.subprocess, "Popen", side_effect=_popen_factory()):
            observed = sv.execute_system_vm(plan, 0.2, trust_input=True)
        self.assertEqual(observed["termination_reason"], "deadline-terminated-by-host")
        self.assertFalse(observed["guest_exit_observed"])
        self.assertFalse(observed["marker_observed"])
        self.assertFalse(observed["observable_output_match"])

    def test_kvm_run_boundary_refuses_without_fallback(self):
        plan = self._plan()
        plan["acceleration"] = "kvm"
        with patch.object(sv, "kvm_readiness", return_value={"status": "unavailable", "reason": "denied"}), \
             patch.object(sv.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(ValueError, "no fallback"):
                sv.execute_system_vm(plan, 5, trust_input=True)
        popen.assert_not_called()

    def test_unadmitted_plan_refuses(self):
        with patch.object(sv.subprocess, "Popen") as popen:
            with self.assertRaises(ValueError):
                sv.execute_system_vm({"admitted": False, "reason": "nope"}, 5, trust_input=True)
        popen.assert_not_called()

    def test_run_system_vm_returns_exit_status(self):
        plan = self._plan()
        with patch.object(sv, "probe_runtime_version", return_value="QEMU"), \
             patch.object(sv.subprocess, "Popen",
                          side_effect=_popen_factory(serial_text=b"CHIMERA-W5-BAREMETAL-OK\n",
                                                     exit_code=1)):
            self.assertEqual(sv.run_system_vm(plan, 30, trust_input=True), 1)


class HypervTests(unittest.TestCase):
    def setUp(self):
        # Mock only runtime discovery so Hyper-V plan/run unit tests exercise their logic
        # on non-Windows CI hosts without requiring a local powershell.exe binary.
        patcher = patch.object(sv, "_powershell_executable", return_value="powershell.exe")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_non_windows_host_refused(self):
        plan = sv.plan_system_vm("vm", host={"os": "Linux", "isa": "x86_64"}, backend="hyperv")
        self.assertFalse(plan["admitted"])
        self.assertIn("Windows host", plan["reason"])

    def test_invalid_name_refused(self):
        plan = sv.plan_system_vm("bad;name", host={"os": "Windows", "isa": "x86_64"}, backend="hyperv")
        self.assertFalse(plan["admitted"])
        self.assertIn("vm_name", plan["reason"])

    def test_dvd_attach_is_never_admitted(self):
        plan = sv.plan_system_vm("lab-vm", host={"os": "Windows", "isa": "x86_64"},
                                 backend="hyperv", allow_dvd_attach=True)
        self.assertFalse(plan["admitted"])
        self.assertIn("not admitted", plan["reason"])

    def test_start_script_never_stops_or_creates(self):
        plan = sv.plan_system_vm("lab-vm", host={"os": "Windows", "isa": "x86_64"}, backend="hyperv")
        self.assertTrue(plan["admitted"], plan["reason"])
        script = plan["command"][-1]
        self.assertIn("Start-VM", script)
        for forbidden in ("Stop-VM", "New-VM", "Set-VMDvdDrive", "Add-VM", "Remove-VM"):
            self.assertNotIn(forbidden, script)
        self.assertIn("$env:" + sv.HYPERV_NAME_ENV, script)

    def test_running_vm_is_never_hijacked(self):
        plan = sv.plan_system_vm("lab-vm", host={"os": "Windows", "isa": "x86_64"}, backend="hyperv")
        with patch.object(sv, "_powershell_executable", return_value="powershell.exe"), \
             patch.object(sv, "_bounded_run",
                          return_value={"returncode": 0, "stdout": json.dumps({"Name": "lab-vm", "State": "Running"}),
                                        "stderr": "", "timed_out": False}) as run:
            with self.assertRaisesRegex(ValueError, "not Off"):
                sv.run_hyperv_vm(plan, 10, trust_input=True)
        self.assertEqual(run.call_count, 1)

    def test_off_vm_is_started_once(self):
        plan = sv.plan_system_vm("lab-vm", host={"os": "Windows", "isa": "x86_64"}, backend="hyperv")
        responses = [
            {"returncode": 0, "stdout": json.dumps({"Name": "lab-vm", "State": "Off"}),
             "stderr": "", "timed_out": False},
            {"returncode": 1, "stdout": "", "stderr": "access denied", "timed_out": False},
        ]
        with patch.object(sv, "_powershell_executable", return_value="powershell.exe"), \
             patch.object(sv, "_bounded_run", side_effect=responses) as run:
            with self.assertRaisesRegex(ValueError, "Start-VM failed"):
                sv.run_hyperv_vm(plan, 10, trust_input=True)
        self.assertEqual(run.call_count, 2)
        # run_hyperv_vm rebuilds its argv from the validated executable and the fixed
        # Start-VM script rather than trusting a mutable plan["command"] at run time.
        second_argv = run.call_args_list[1].args[0]
        self.assertEqual(second_argv[0], "powershell.exe")
        self.assertEqual(second_argv[-1], sv._HYPERV_START_SCRIPT)

    def test_tampered_start_command_is_ignored(self):
        plan = sv.plan_system_vm("lab-vm", host={"os": "Windows", "isa": "x86_64"}, backend="hyperv")
        plan["command"] = ["powershell.exe", "-Command", "Stop-VM -Name lab-vm -Force"]
        responses = [
            {"returncode": 0, "stdout": json.dumps({"Name": "lab-vm", "State": "Off"}),
             "stderr": "", "timed_out": False},
            {"returncode": 0, "stdout": "CHIMERA_HYPERV_STARTED lab-vm Off",
             "stderr": "", "timed_out": False},
        ]
        with patch.object(sv, "_powershell_executable", return_value="powershell.exe"), \
             patch.object(sv, "_bounded_run", side_effect=responses) as run:
            self.assertEqual(sv.run_hyperv_vm(plan, 10, trust_input=True), 0)
        self.assertEqual(run.call_args_list[1].args[0][-1], sv._HYPERV_START_SCRIPT)
        self.assertNotIn("Stop-VM", run.call_args_list[1].args[0][-1])

    def test_trust_gate(self):
        plan = sv.plan_system_vm("lab-vm", host={"os": "Windows", "isa": "x86_64"}, backend="hyperv")
        with patch.object(sv, "_bounded_run") as run:
            with self.assertRaisesRegex(ValueError, "trust-input"):
                sv.run_hyperv_vm(plan, 10)
        run.assert_not_called()


class AvfTests(unittest.TestCase):
    def test_non_darwin_host_refused(self):
        plan = sv.plan_system_vm(None, host={"os": "Linux", "isa": "aarch64"}, backend="apple-avf",
                                 kernel="/boot/vmlinuz", append="console=hvc0")
        self.assertFalse(plan["admitted"])
        self.assertIn("macOS host", plan["reason"])

    def test_helper_must_be_provisioned_and_pinned(self):
        with tempfile.TemporaryDirectory() as td:
            kernel = Path(td) / "vmlinuz"
            kernel.write_bytes(b"kernel")
            plan = sv.plan_system_vm(None, host={"os": "Darwin", "isa": "aarch64"},
                                     backend="apple-avf", kernel=kernel, append="console=hvc0",
                                     config={})
        self.assertFalse(plan["admitted"])
        self.assertIn("CHIMERA_AVF_HELPER", plan["reason"])

    def test_helper_digest_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kernel = root / "vmlinuz"
            kernel.write_bytes(b"kernel")
            helper = root / "avf-helper"
            helper.write_bytes(b"\xfe\xed\xfa\xcf" + b"\0" * 60)
            helper.chmod(0o700)
            plan = sv.plan_system_vm(None, host={"os": "Darwin", "isa": "aarch64"},
                                     backend="apple-avf", kernel=kernel, append="console=hvc0",
                                     config={sv.AVF_ENV[0]: str(helper), sv.AVF_ENV[1]: "0" * 64})
        self.assertFalse(plan["admitted"])
        self.assertIn("checksum", plan["reason"])

    def test_verified_helper_binary_rules(self):
        with tempfile.TemporaryDirectory() as td:
            helper = Path(td) / "avf-helper"
            helper.write_bytes(b"helper-bytes")
            helper.chmod(0o700)
            digest = sv.sha256_file(helper)
            self.assertEqual(sv.verified_helper_binary(helper, digest=digest, system="Linux"), helper.resolve())
            with self.assertRaisesRegex(ValueError, "checksum"):
                sv.verified_helper_binary(helper, digest="1" * 64, system="Linux")
            with self.assertRaisesRegex(ValueError, "SHA-256 pin"):
                sv.verified_helper_binary(helper, digest="nothex", system="Linux")
            with self.assertRaisesRegex(ValueError, "absolute"):
                sv.verified_helper_binary(Path("relative/helper"), digest=digest, system="Linux")

    def test_kernel_and_image_are_mutually_exclusive(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kernel = root / "vmlinuz"
            kernel.write_bytes(b"kernel")
            image = _raw_image(root)
            with patch.object(sv, "verified_helper_binary", return_value=root / "avf-helper"):
                plan = sv.plan_system_vm(None, host={"os": "Darwin", "isa": "aarch64"},
                                         backend="apple-avf", kernel=kernel, image=image,
                                         append="console=hvc0",
                                         config={sv.AVF_ENV[0]: str(root / "avf-helper"),
                                                 sv.AVF_ENV[1]: "0" * 64})
        self.assertFalse(plan["admitted"])
        self.assertIn("exactly one", plan["reason"])

    def test_run_reverifies_helper_digest(self):
        plan = {"admitted": True, "backend": "apple-avf", "runtime_path": "/tmp/avf-helper",
                "helper_sha256": "0" * 64, "host_os": "Darwin", "memory_mib": 512, "cpus": 1,
                "kernel": "/tmp/vmlinuz", "append": "console=hvc0", "reason": None}
        with patch.object(sv, "verified_helper_binary", side_effect=ValueError("checksum")), \
             patch.object(sv.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(ValueError, "checksum"):
                sv.run_avf_vm(plan, 10, trust_input=True)
        popen.assert_not_called()


class DispatchTests(unittest.TestCase):
    def test_dispatch_routes_microvm_to_existing_runner(self):
        with patch("chimera.microvm_backend.run_microvm", return_value=7) as runner:
            self.assertEqual(sv.dispatch_system_vm({"backend": "muvm", "admitted": True}, 5,
                                                   trust_input=True), 7)
        runner.assert_called_once()

    def test_dispatch_rejects_unknown_backend(self):
        with self.assertRaisesRegex(ValueError, "unsupported system VM backend"):
            sv.dispatch_system_vm({"backend": "vmware"}, 5, trust_input=True)
        with self.assertRaisesRegex(ValueError, "plan must be a dict"):
            sv.dispatch_system_vm("not-a-plan", 5, trust_input=True)


class LabFixtureTests(unittest.TestCase):
    def test_multiboot_fixture_layout_checksum_and_offsets(self):
        path = Path(__file__).resolve().parents[1] / "lab" / "w5" / "build_fixture.py"
        spec = importlib.util.spec_from_file_location("chimera_lab_w5_build", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        blob = mod.build_flat_binary()
        self.assertEqual(len(blob), 89)
        magic, flags, checksum, haddr, laddr, lend, bss_end, entry = struct.unpack_from("<8I", blob, 0)
        self.assertEqual((magic, flags), (0x1BADB002, 0x00010000))
        self.assertEqual((magic + flags + checksum) & 0xFFFFFFFF, 0)
        self.assertEqual((haddr, laddr, lend, bss_end, entry),
                         (0x100000, 0x100000, 0x100000 + 89, 0, 0x100020))
        code = blob[32:67]
        self.assertEqual(code[0:5], bytes.fromhex("bc00002000"))  # mov esp, 0x200000
        self.assertEqual(code[10], 0xBE)  # mov esi, imm32
        self.assertEqual(struct.unpack_from("<I", code, 11)[0], 0x100043)
        self.assertEqual(code[15], 0xB9)  # mov ecx, imm32
        self.assertEqual(struct.unpack_from("<I", code, 16)[0], len(mod.MARKER))
        self.assertEqual(code[20:24], bytes.fromhex("aceee2fc"))  # lodsb; out; loop -> 24-4=20
        self.assertEqual(code[32:35], bytes.fromhex("f4ebfd"))    # hlt; jmp -3 -> 35-3=32
        self.assertEqual(blob[67:], b"CHIMERA_W5_SERIAL_OK\r\n")


if __name__ == "__main__":
    unittest.main()
