"""Integration-hook regression tests for checkpoint-1 router wiring."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import types
import unittest
from unittest.mock import patch

from chimera.host import HostSpec
from chimera.inspector import TargetSpec
from chimera import router


def _host(**over):
    base = HostSpec(os="Linux", isa="aarch64", kernel="6.8", page_size=4096,
                    tools={"qemu-x86_64": "/usr/bin/qemu-x86_64"})
    return replace(base, **over)


def _target(arch="x86_64", fmt="ELF", path="/tmp/app"):
    return TargetSpec(format=fmt, architectures=(arch,), abi="GNU/Linux hint", kind="executable",
                      bits=64, endian="little", target_os="linux" if fmt == "ELF" else "windows", path=path)


class QemuLegacyFallbackTests(unittest.TestCase):
    def _route(self, qplan, host, target):
        with patch("chimera.qemu_multiarch.plan_qemu_linux", return_value=qplan) as planner:
            return router.route(target, host), planner

    def test_runtime_missing_with_legacy_candidate_uses_make_plan(self):
        qplan = {"admitted": False, "reason": "QEMU runtime unavailable: need one of qemu-x86_64 on PATH", "backend": "qemu"}
        legacy = {"admitted": True, "command": ["/usr/bin/qemu-x86_64", "/tmp/app"], "reason": "installed QEMU-user selected"}
        with patch("chimera.router.make_plan", return_value=legacy) as make_plan:
            plan, _ = self._route(qplan, _host(), _target())
        self.assertEqual(plan.backend, "qemu")
        self.assertEqual(plan.command, ("/usr/bin/qemu-x86_64", "/tmp/app"))
        make_plan.assert_called_once()

    def test_validation_refusal_never_consults_legacy_make_plan(self):
        qplan = {"admitted": False, "reason": "ELF entry outside executable PT_LOAD", "backend": "qemu"}
        with patch("chimera.router.make_plan") as make_plan:
            plan, _ = self._route(qplan, _host(), _target())
        self.assertIsNone(plan.backend)
        self.assertEqual(plan.candidates[-1].status, "incompatible")
        self.assertIn("PT_LOAD", plan.reason)
        make_plan.assert_not_called()

    def test_same_isa_uses_native_and_never_calls_qemu_planner(self):
        native = {"admitted": True, "command": ["/tmp/app"], "reason": "native ISA/header checks passed"}
        with patch("chimera.router.make_plan", return_value=native) as make_plan, \
             patch("chimera.qemu_multiarch.plan_qemu_linux") as qemu_planner:
            plan = router.route(_target("x86_64"), _host(isa="x86_64"))
        self.assertEqual(plan.backend, "native")
        qemu_planner.assert_not_called()
        make_plan.assert_called_once()

    def test_runtime_missing_without_legacy_candidate_rejects_missing(self):
        qplan = {"admitted": False, "reason": "QEMU runtime unavailable: need one of qemu-x86_64", "backend": "qemu"}
        host = _host(tools={})
        with patch("chimera.router.make_plan") as make_plan:
            plan, _ = self._route(qplan, host, _target())
        self.assertIsNone(plan.backend)
        self.assertEqual(plan.candidates[-1].status, "missing")
        make_plan.assert_not_called()

    def test_legacy_candidate_but_make_plan_refuses_keeps_original_reason(self):
        qplan = {"admitted": False, "reason": "QEMU runtime unavailable: need one of qemu-x86_64", "backend": "qemu"}
        legacy = {"admitted": False, "reason": "dynamic guest requires explicit --sysroot", "command": None}
        with patch("chimera.router.make_plan", return_value=legacy) as make_plan:
            plan, _ = self._route(qplan, _host(), _target())
        self.assertIsNone(plan.backend)
        self.assertEqual(plan.candidates[-1].status, "missing")
        self.assertIn("QEMU runtime unavailable", plan.reason)
        make_plan.assert_called_once()


class WindowsPeLabelTests(unittest.TestCase):
    def test_windows_arm64_os_emulated_pe_is_labeled_in_explain_dict(self):
        host = HostSpec(os="Windows", isa="aarch64", kernel="10", page_size=4096, tools={})
        target = _target("x86_64", fmt="PE", path="C:/apps/legacy.exe")
        target = replace(target, abi="Windows console hint")
        wplan = {"admitted": True, "backend": "native", "format": "PE",
                 "command": ["C:/apps/legacy.exe"], "reason": "x86 Windows PE via Windows ARM64 built-in OS emulation",
                 "cpu_translation": True, "translation_origin": "windows-os-emulation"}
        with patch("chimera.wsl_mesh.plan_windows_pe", return_value=wplan):
            plan = router.route(target, host)
        report = plan.to_dict()
        self.assertEqual(plan.backend, "native")
        self.assertEqual(report["translation_origin"], "windows-os-emulation")
        self.assertTrue(report["cpu_translation"])


if __name__ == "__main__":
    unittest.main()
