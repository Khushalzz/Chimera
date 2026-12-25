"""Admission/fail-closed tests; no VM creation or simulated runtime success."""
import hashlib
import os
from pathlib import Path
import platform
import struct
import tempfile
import unittest
from unittest.mock import patch

from chimera import microvm_backend as vm


class MicrovmPolicyTests(unittest.TestCase):
    def test_trust_gate(self):
        with patch.object(vm.subprocess, "run") as launch:
            with self.assertRaisesRegex(ValueError, "trust-input"):
                vm.run_microvm({"admitted": True, "command": ["never"]}, 1)
            launch.assert_not_called()

    def test_unavailable_kvm_never_admits(self):
        with patch.object(vm.platform, "system", return_value="Linux"), \
             patch.object(vm, "host_arch", return_value="x86_64"), \
             patch.object(vm.os, "geteuid", return_value=1000, create=True), \
             patch.object(vm, "_guest_artifact", return_value=Path("/owned/guest")), \
             patch.object(vm, "kvm_readiness", return_value={"status": "unavailable", "reason": "denied"}):
            for backend in ("muvm", "libkrun"):
                with self.subTest(backend=backend):
                    plan = vm.make_microvm_plan("/owned/guest", backend)
                    self.assertFalse(plan["admitted"])
                    self.assertIsNone(plan["command"])
                    self.assertIn("KVM unavailable", plan["reason"])

    def test_no_digest_bypass(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "libkrun.so.1.19.0"
            p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 3, 62) + b"\0" * 44)
            with self.assertRaisesRegex(ValueError, "checksum"):
                vm.trusted_runtime_file(p, arch="x86_64", digest="0" * 64, library=True)
            # This is identity/type admission only; never load the fake header.
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(vm.trusted_runtime_file(p, arch="x86_64", digest=digest, library=True), p.resolve())

    @unittest.skipUnless(platform.system() == "Linux", "Linux mount inventory required")
    def test_rootfs_rejects_external_links(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("dev", "proc", "sys", "run", "tmp"):
                (root / name).mkdir()
            exe = root / "owned"
            exe.write_bytes(b"owned artifact test, not executable")
            self.assertEqual(vm._rootfs(root, exe), root)
            link = root / "unsafe"
            link.symlink_to("/etc/passwd")
            with self.assertRaisesRegex(ValueError, "symlink|owner"):
                vm._rootfs(root, exe)
            link.unlink()
            os.link(exe, link)
            with self.assertRaisesRegex(ValueError, "hardlinked"):
                vm._rootfs(root, exe)

    @unittest.skipUnless(platform.system() == "Linux", "Linux KVM device query")
    def test_actual_readiness_does_not_boot(self):
        report = vm.kvm_readiness()
        self.assertIn(report["status"], ("ready", "unavailable"))
        if report["status"] == "ready":
            self.assertEqual(report["api_version"], 12)
        else:
            self.assertTrue(report["reason"])


if __name__ == "__main__":
    unittest.main()
