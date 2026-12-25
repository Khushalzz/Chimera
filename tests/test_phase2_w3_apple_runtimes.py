"""Unit tests for W3 macOS -> Linux Lima/OrbStack routes and registry planners.

Mocked subprocesses only; no VM was started and no live evidence is claimed.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chimera import apple_runtimes
from chimera.router import ExecutionPlan


def elf64(machine=62, osabi=3):
    return struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes([osabi]) + b"\0" * 8,
                       2, machine, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0)


def limactl_json(instances, as_array=False):
    if as_array:
        return json.dumps(instances)
    return "\n".join(json.dumps(i) for i in instances)


class LimaRouteTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.elf = self.root / "hello linux"
        self.elf.write_bytes(elf64())
        self.limactl = "/opt/homebrew/bin/limactl"
        for target, val in (("chimera.apple_runtimes.platform.system", "Darwin"),
                            ("chimera.apple_runtimes.shutil.which", self.limactl)):
            p = patch(target, return_value=val)
            p.start()
            self.addCleanup(p.stop)

    def fake_runner(self, instances, uname="x86_64\n", which_rc=1, which_out="", as_array=False):
        calls = []

        def run(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            self.assertFalse(kwargs["shell"])
            self.assertLessEqual(kwargs["timeout"], 10.0)
            if cmd[1:] == ["list", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, limactl_json(instances, as_array), "")
            if cmd[2:] == ["uname", "-m"] or (len(cmd) >= 4 and cmd[-2:] == ["uname", "-m"]):
                return subprocess.CompletedProcess(cmd, 0, uname, "")
            if "which" in cmd:
                return subprocess.CompletedProcess(cmd, which_rc, which_out, "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return run, calls

    def test_running_mounted_instance_plan_is_readonly_and_bounded(self):
        mounts = [{"location": str(self.root), "mountPoint": "/mnt/host"}]
        instances = [{"name": "default", "status": "Running", "arch": "aarch64", "mounts": mounts}]
        run, calls = self.fake_runner(instances)
        with patch("chimera.apple_runtimes.subprocess.run", side_effect=run):
            plan = apple_runtimes.plan_lima_linux(self.elf, guest_args=("arg 1", "--flag"))
        self.assertTrue(plan["admitted"], plan)
        self.assertEqual(plan["backend"], "macos-lima")
        self.assertEqual(plan["staging"], "mounted")
        self.assertEqual(plan["guest_binary_path"], "/mnt/host/hello linux")
        self.assertEqual(plan["command"], [self.limactl, "shell", "default", "/mnt/host/hello linux", "arg 1", "--flag"])
        verbs = [c[0][1] for c in calls]
        self.assertEqual(verbs, ["list", "shell"])  # never start/stop/copy during explain
        self.assertFalse(plan["software_emulation"])
        self.assertEqual(plan["translation_origin"], "native")
        json.dumps(plan)

        # Flow through router.ExecutionPlan.to_dict -> asdict -> json.dumps
        ep = ExecutionPlan(target=None, host=None, backend=plan["backend"],
                           command=tuple(plan["command"]), reason=plan["reason"],
                           candidates=(), platform_adapter=plan)
        json.dumps(ep.to_dict())

    def test_ndjson_and_array_lima_json_formats_supported(self):
        for as_array in (False, True):
            mounts = [{"location": str(self.root)}]
            instances = [{"name": "lima-1", "status": "Running", "arch": "x86_64", "mounts": mounts}]
            run, _ = self.fake_runner(instances, uname="x86_64\n", as_array=as_array)
            with patch("chimera.apple_runtimes.subprocess.run", side_effect=run):
                plan = apple_runtimes.plan_lima_linux(self.elf, instance="lima-1")
            self.assertTrue(plan["admitted"], plan)
            self.assertEqual(plan["instance"], "lima-1")

    def test_unmounted_binary_stages_via_bounded_copy_and_sha256_at_run_only(self):
        instances = [{"name": "default", "status": "Running", "arch": "x86_64", "mounts": []}]
        run, plan_calls = self.fake_runner(instances)
        with patch("chimera.apple_runtimes.subprocess.run", side_effect=run):
            plan = apple_runtimes.plan_lima_linux(self.elf)
        self.assertTrue(plan["admitted"], plan)
        self.assertEqual(plan["staging"], "lima-copy-runtime")
        self.assertTrue(plan["guest_binary_path"].startswith("/tmp/chimera-"))
        self.assertFalse(any(c[0][1] in ("copy", "start", "stop") for c in plan_calls))
        self.assertFalse(any(c[0][1] == "shell" and "mkdir" in c[0] for c in plan_calls))
        json.dumps(plan)

        sha = plan["artifact_sha256"]
        gbin = plan["guest_binary_path"]

        def runtime_run(cmd, **kwargs):
            runtime_calls.append(list(cmd))
            self.assertFalse(kwargs["shell"])
            if cmd[1] == "copy":
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if "sha256sum" in cmd:
                return subprocess.CompletedProcess(cmd, 0, f"{sha}  {gbin}\n", "")
            if "mkdir" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        runtime_calls = []
        with patch("chimera.apple_runtimes.platform.system", return_value="Darwin"), \
             patch("chimera.apple_runtimes.subprocess.run", side_effect=runtime_run):
            self.assertEqual(apple_runtimes.run_macos_linux_vm(plan, 30, trust_input=True), 0)
        self.assertTrue(any(c[1] == "copy" for c in runtime_calls))
        self.assertEqual(runtime_calls[-1], plan["command"])
        # mkdir -> copy -> sha256sum -> exec
        self.assertEqual(len(runtime_calls), 4)

        # Tampered guest sha256 refuses execution and never reaches final command
        bad_calls = []

        def bad_sha(cmd, **kwargs):
            bad_calls.append(list(cmd))
            if "sha256sum" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "0" * 64 + "  " + gbin + "\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with patch("chimera.apple_runtimes.platform.system", return_value="Darwin"), \
             patch("chimera.apple_runtimes.subprocess.run", side_effect=bad_sha):
            with self.assertRaises(RuntimeError):
                apple_runtimes.run_macos_linux_vm(plan, 30, trust_input=True)
        self.assertNotIn(plan["command"], bad_calls)

    def test_stopped_instance_refused_unless_explicit_vm_start_and_never_auto_stops(self):
        mounts = [{"location": str(self.root), "mountPoint": "/mnt/host"}]
        instances = [{"name": "vm2", "status": "Stopped", "arch": "x86_64", "mounts": mounts}]
        run, calls = self.fake_runner(instances)
        with patch("chimera.apple_runtimes.subprocess.run", side_effect=run):
            refused = apple_runtimes.plan_lima_linux(self.elf, instance="vm2", allow_vm_start=False)
        self.assertFalse(refused["admitted"])
        self.assertIn("never starts VMs", refused["reason"])
        self.assertEqual([c[0][1] for c in calls], ["list"])  # did not even shell into stopped VM

        run2, calls2 = self.fake_runner(instances)
        with patch("chimera.apple_runtimes.subprocess.run", side_effect=run2):
            allowed = apple_runtimes.plan_lima_linux(self.elf, instance="vm2", allow_vm_start=True)
        self.assertTrue(allowed["admitted"], allowed)
        self.assertTrue(allowed["vm_start_required"])
        self.assertFalse(any(c[0][1] == "start" for c in calls2))  # not started during plan

        start_calls = []

        def fake_start_run(cmd, **kwargs):
            start_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with patch("chimera.apple_runtimes.platform.system", return_value="Darwin"), \
             patch("chimera.apple_runtimes.subprocess.run", side_effect=fake_start_run):
            self.assertEqual(apple_runtimes.run_macos_linux_vm(allowed, 60, trust_input=True), 0)
        self.assertEqual(start_calls[0][:3], [self.limactl, "start", "vm2"])
        self.assertFalse(any(c[1] == "stop" for c in start_calls))

    def test_foreign_arch_requires_guest_qemu_user(self):
        mounts = [{"location": str(self.root), "mountPoint": "/mnt/host"}]
        instances = [{"name": "default", "status": "Running", "arch": "arm64", "mounts": mounts}]
        run_no_qemu, _ = self.fake_runner(instances, uname="aarch64\n", which_rc=1)
        with patch("chimera.apple_runtimes.subprocess.run", side_effect=run_no_qemu):
            refused = apple_runtimes.plan_lima_linux(self.elf)
        self.assertFalse(refused["admitted"])
        self.assertIn("qemu-x86_64", refused["reason"])
        self.assertIn("Unsupported", refused["reason"])

        run_qemu, _ = self.fake_runner(instances, uname="aarch64\n", which_rc=0, which_out="/usr/bin/qemu-x86_64\n")
        with patch("chimera.apple_runtimes.subprocess.run", side_effect=run_qemu):
            admitted = apple_runtimes.plan_lima_linux(self.elf)
        self.assertTrue(admitted["admitted"], admitted)
        self.assertTrue(admitted["software_emulation"])
        self.assertTrue(admitted["translation"])
        self.assertEqual(admitted["translation_origin"], "qemu-user-in-lima")
        self.assertIn("/usr/bin/qemu-x86_64", admitted["command"])

    def test_refusals_wrong_host_missing_limactl_and_non_linux_elf(self):
        with patch("chimera.apple_runtimes.platform.system", return_value="Linux"):
            p = apple_runtimes.plan_lima_linux(self.elf)
        self.assertFalse(p["admitted"])

        with patch("chimera.apple_runtimes.shutil.which", return_value=None):
            p2 = apple_runtimes.plan_lima_linux(self.elf)
        self.assertFalse(p2["admitted"])
        self.assertEqual(p2["missing_dependency"], "limactl")

        macho = self.root / "macho"
        macho.write_bytes(struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0))
        p3 = apple_runtimes.plan_lima_linux(macho)
        self.assertFalse(p3["admitted"])

    def test_lima_run_refuses_without_trust_or_wrong_host(self):
        plan = {"admitted": True, "command": ["x"], "backend": "macos-lima", "limactl": "l", "instance": "i"}
        with self.assertRaises(ValueError):
            apple_runtimes.run_macos_linux_vm(plan, 10, trust_input=False)
        with patch("chimera.apple_runtimes.platform.system", return_value="Linux"):
            with self.assertRaisesRegex(ValueError, "macOS"):
                apple_runtimes.run_macos_linux_vm(plan, 10, trust_input=True)


class OrbStackAndRegistryPlannerTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()

    def test_orbstack_running_machine_only_and_experimental(self):
        with patch("chimera.apple_runtimes.platform.system", return_value="Darwin"), \
             patch("chimera.apple_runtimes.shutil.which", return_value="/usr/local/bin/orb"), \
             patch("chimera.apple_runtimes.subprocess.run") as proc:
            proc.return_value = subprocess.CompletedProcess(["orb", "list"], 0,
                                                            "NAME STATUS\nubuntu running\nfedora stopped\n", "")
            # Non-/Users path refused on Windows test temp path
            elf = self.root / "a.elf"
            elf.write_bytes(elf64())
            p = apple_runtimes.plan_orbstack_linux(elf)
            self.assertFalse(p["admitted"])

            # Simulate a /Users binary path via mocked precheck
            with patch("chimera.apple_runtimes._linux_elf_precheck", return_value=("/Users/k/a", "x86_64")):
                ok = apple_runtimes.plan_orbstack_linux(Path("/Users/k/a"), instance="ubuntu")
            self.assertTrue(ok["admitted"], ok)
            self.assertEqual(ok["maturity"], "Experimental")
            self.assertEqual(ok["machine"], "ubuntu")

            with patch("chimera.apple_runtimes._linux_elf_precheck", return_value=("/Users/k/a", "x86_64")):
                stopped = apple_runtimes.plan_orbstack_linux(Path("/Users/k/a"), instance="fedora")
            self.assertFalse(stopped["admitted"])

    def test_plan_macos_linux_auto_returns_candidates_and_json(self):
        with patch("chimera.apple_runtimes.platform.system", return_value="Darwin"), \
             patch("chimera.apple_runtimes.shutil.which", return_value=None):
            elf = self.root / "e.elf"
            elf.write_bytes(elf64())
            res = apple_runtimes.plan_macos_linux_auto(elf)
        self.assertFalse(res["admitted"])
        self.assertEqual(len(res["candidates"]), 2)
        json.dumps(res)

    def test_registry_planners_callable_and_json_serializable(self):
        with patch("chimera.macho_backend.platform.system", return_value="Windows"):
            for route in apple_runtimes.get_mesh_routes():
                if route["plan_func"] is None:
                    continue
                fn = getattr(apple_runtimes, route["plan_func"])
                plan = fn("nonexistent-target")
                self.assertIn("admitted", plan)
                self.assertIn("command", plan)
                self.assertIn("reason", plan)
                self.assertIsInstance(plan["admitted"], bool)
                json.dumps(plan)
