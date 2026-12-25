"""GPU preflight is fail-closed, never launches a guest or changes os.environ."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from chimera import gpu_capabilities as gpu


CPU = """Devices:
========
GPU0:
  apiVersion = 1.4.318
  deviceType = PHYSICAL_DEVICE_TYPE_CPU
  deviceName = llvmpipe (LLVM)
  driverID = DRIVER_ID_MESA_LLVMPIPE
"""
HW = """GPU1:
  apiVersion = 1.2.194
  deviceType = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
  deviceName = Intel UHD
"""

def record(output=CPU):
    return {"status": "ok", "devices": gpu.parse_vulkan_summary(output)}

def lvp(path="/usr/share/vulkan/icd.d/lvp_icd.json", trusted=True):
    return {"manifest": path, "trusted_system_manifest": path if trusted else None,
            "driver_hint": "lavapipe", "status": "library_file_found",
            "trusted_system_candidate": trusted}


class TestGPUCapabilities(unittest.TestCase):

    def test_files_do_not_prove_device_or_fallback(self):
        report = gpu.choose_preflight([lvp()], {"status": "not_requested", "devices": []}, allow_lavapipe=True)
        self.assertEqual(report["selection"], "undetermined")
        self.assertEqual(report["child_env_overrides"], {})

    def test_software_only_explicit_child_fallback(self):
        self.assertEqual(gpu.choose_preflight([lvp()], record())["selection"], "undetermined")
        before = dict(os.environ)
        plan = gpu.choose_preflight([lvp()], record(), allow_lavapipe=True)
        self.assertEqual(plan["selection"], "lavapipe-software-preflight")
        self.assertEqual(plan["child_env_overrides"], {"VK_DRIVER_FILES": lvp()["manifest"]})
        self.assertFalse(plan["launch_authorized"])
        self.assertEqual(plan["retries_after_launch"], 0)
        self.assertEqual(before, dict(os.environ))

    def test_hardware_priority(self):
        devices = gpu.parse_vulkan_summary(CPU + HW)
        self.assertEqual([x["classification"] for x in devices], ["software", "hardware"])
        plan = gpu.choose_preflight([lvp()], record(CPU + HW), allow_lavapipe=True)
        self.assertEqual(plan["selection"], "native-vulkan-hardware")
        self.assertEqual(plan["child_env_overrides"], {})

    def test_unknown_virtual_ambiguous_and_untrusted_fail_closed(self):
        unknown = HW.replace("INTEGRATED_GPU", "OTHER")
        virtual = HW.replace("INTEGRATED_GPU", "VIRTUAL_GPU")
        for icds, probe, expected in (
                ([lvp()], record(CPU + unknown), "undetermined"),
                ([lvp()], record(CPU + virtual), "native-vulkan-virtual"),
                ([lvp(), lvp("/etc/vulkan/icd.d/lvp.json")], record(), "undetermined"),
                ([lvp(trusted=False)], record(), "undetermined"),
                ([lvp()], {"status": "failed", "devices": []}, "undetermined")):
            with self.subTest(expected=expected):
                plan = gpu.choose_preflight(icds, probe, allow_lavapipe=True)
                self.assertEqual(plan["selection"], expected)
                self.assertEqual(plan["child_env_overrides"], {})

    def test_summary_validation(self):
        self.assertEqual(gpu.parse_vulkan_summary("deviceName = fake outside GPU"), [])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            gpu.parse_vulkan_summary("GPU0:\n  deviceName = missing type")

    def test_manifest_bounds_and_read_only_library_lookup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lib = root / "libvulkan_lvp.so"
            lib.write_bytes(b"artifact, never loaded")
            icd = root / "lvp_icd.json"
            icd.write_text(json.dumps({"file_format_version":"1.0.0","ICD":{"api_version":"1.3.0","library_path":lib.name}}))
            row = gpu._read_manifest(icd, "test-explicit", "Linux", [root])
            self.assertEqual(row["status"], "library_file_found")
            self.assertEqual(row["driver_hint"], "lavapipe")
            self.assertFalse(row["device_verified"])
            self.assertFalse(row["trusted_system_candidate"])
            icd.write_bytes(b"x" * (gpu.MAX_MANIFEST_BYTES + 1))
            self.assertEqual(gpu._read_manifest(icd, "test", "Linux", [])["status"], "invalid_manifest")
            icd.write_text("{broken")
            self.assertEqual(gpu._read_manifest(icd, "test", "Linux", [])["status"], "invalid_manifest")

    def test_bridge_artifacts_unverified(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("dxgi.dll", "d3d11.dll"):
                (root / name).write_bytes(b"not actual DLL")
            rows = gpu._bridge_rows("Windows", [], {"dxvk": (root,)})
            row = next(r for r in rows if r["bridge"] == "dxvk")
            self.assertEqual(row["status"], "candidate_artifacts")
            self.assertFalse(row["provenance_verified"])
            self.assertFalse(row["runtime_verified"])

    def test_untrusted_probe_never_executes(self):
        with tempfile.TemporaryDirectory() as td, patch.object(gpu.subprocess, "run") as run:
            fake = Path(td) / "vulkaninfo"
            fake.write_bytes(b"untrusted")
            fake.chmod(0o755)
            result = gpu.probe_devices("Linux", [], enabled=True, extracted_probe=fake)
            self.assertEqual(result["status"], "unavailable")
            run.assert_not_called()

    def test_dry_run_does_not_execute_system_tool(self):
        with patch.object(gpu, "_system_vulkaninfo", return_value=Path("/usr/bin/vulkaninfo")), patch.object(gpu.subprocess, "run") as run:
            self.assertEqual(gpu.probe_devices("Linux", [], enabled=False)["status"], "not_requested")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
