"""Unit tests for DXVK x64/x32, VKD3D-Proton opt-in, and GPU bridge discovery."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from chimera import d3d_bridge, gpu_capabilities, vkd3d_bridge


def fake_pe(machine=0x8664, magic=0x20B, is_dll=True):
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 60, 64)
    chars = (0x2000 if is_dll else 0) | 0x0002
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 112, chars)
    opt = struct.pack("<H", magic) + bytes(30)
    return bytes(dos + coff + opt)


def fake_d3d_artifact(arch, apis, deps=None):
    return type("Art", (), {
        "architectures": (arch,), "graphics_apis": tuple(apis),
        "dependencies": tuple(deps if deps is not None else ()),
    })()


def vk_gpu(api="1.3.0", selection="native-vulkan-hardware"):
    return {
        "preflight": {"selection": selection, "reason": "mock", "child_env_overrides": {}},
        "vulkan_probe": {"devices": [{"api_version": api, "classification": "hardware", "lavapipe": False}]},
    }


class DXVKBridgeTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.x64_bytes = fake_pe(0x8664, 0x20B)
        self.x32_bytes = fake_pe(0x14C, 0x10B)

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in (("dxvk-2.6.2/x64/d3d11.dll", self.x64_bytes),
                               ("dxvk-2.6.2/x64/dxgi.dll", self.x64_bytes),
                               ("dxvk-2.6.2/x32/d3d11.dll", self.x32_bytes),
                               ("dxvk-2.6.2/x32/dxgi.dll", self.x32_bytes)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        self.archive = self.root / "dxvk.tar.gz"
        self.archive.write_bytes(buf.getvalue())
        self.archive_sha = hashlib.sha256(buf.getvalue()).hexdigest()
        self.exe = self.root / "game.exe"
        self.exe.write_bytes(fake_pe(0x8664, 0x20B, is_dll=False))

    def test_verified_dlls_both_arches_and_arch_mismatch(self):
        with patch.object(d3d_bridge, "ARCHIVE_SHA256", self.archive_sha):
            x64 = d3d_bridge.verified_dlls(self.archive, dll_arch="x64")
            x32 = d3d_bridge.verified_dlls(self.archive, dll_arch="x32")
            self.assertEqual(x64["d3d11.dll"], self.x64_bytes)
            self.assertEqual(x32["d3d11.dll"], self.x32_bytes)

        # Corrupt archive member placement: x64 DLL under x32/ path must fail machine check.
        bad = self.root / "bad.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in (("dxvk-2.6.2/x32/d3d11.dll", self.x64_bytes),
                               ("dxvk-2.6.2/x32/dxgi.dll", self.x64_bytes)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        bad.write_bytes(buf.getvalue())
        with patch.object(d3d_bridge, "ARCHIVE_SHA256", hashlib.sha256(buf.getvalue()).hexdigest()):
            with self.assertRaisesRegex(ValueError, "PE32"):
                d3d_bridge.verified_dlls(bad, dll_arch="x32")

    def test_plan_d3d_non_d3d11_returns_none_and_i386_uses_x32(self):
        with patch.dict(os.environ, {"CHIMERA_DXVK_ARCHIVE": str(self.archive)}), \
             patch.object(d3d_bridge, "ARCHIVE_SHA256", self.archive_sha), \
             patch("chimera.d3d_bridge.local_display", return_value={"DISPLAY": ":0"}), \
             patch("chimera.d3d_bridge.automatic_preflight", return_value=vk_gpu()):
            # D3D12 and D3D9 return None cleanly (no archive/display even required).
            self.assertIsNone(d3d_bridge.plan_d3d(self.exe, [], fake_d3d_artifact("x86_64", ["Direct3D 12"])))
            self.assertIsNone(d3d_bridge.plan_d3d(self.exe, [], fake_d3d_artifact("x86_64", ["Direct3D 9", "Direct3D 11"])))
            # Mixed D3D11 + D3D12 is not pure D3D11 DXVK scope -> None (VKD3D/diagnostic policy).
            self.assertIsNone(d3d_bridge.plan_d3d(self.exe, [], fake_d3d_artifact("x86_64", ["Direct3D 11", "Direct3D 12"])))

            p32 = d3d_bridge.plan_d3d(self.exe, [], fake_d3d_artifact("x86", ["Direct3D 11"]))
            p64 = d3d_bridge.plan_d3d(self.exe, [], fake_d3d_artifact("x86_64", ["Direct3D 11"]))
        self.assertEqual(p32["dll_arch"], "x32")
        self.assertEqual(p64["dll_arch"], "x64")
        self.assertEqual(p32["dll_sha256"]["d3d11.dll"], hashlib.sha256(self.x32_bytes).hexdigest())
        self.assertTrue(p32["dll_arch_limitations"])

    def test_stage_d3d_x32_places_only_matching_bytes(self):
        bridge = {"bridge": "dxvk", "archive": str(self.archive), "dll_arch": "x32",
                  "dll_sha256": {"d3d11.dll": hashlib.sha256(self.x32_bytes).hexdigest(),
                                 "dxgi.dll": hashlib.sha256(self.x32_bytes).hexdigest()}}
        prefix = self.root / "prefix"
        sys32 = prefix / "drive_c" / "windows" / "system32"
        sys32.mkdir(parents=True)
        env = {}
        with patch.object(d3d_bridge, "ARCHIVE_SHA256", self.archive_sha):
            logs = d3d_bridge.stage_d3d(prefix, bridge, env)
        self.assertTrue(logs.is_dir())
        self.assertEqual((sys32 / "d3d11.dll").read_bytes(), self.x32_bytes)
        self.assertIn("d3d11,dxgi=n", env["WINEDLLOVERRIDES"])


class VKD3DBridgeTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.vk_root = self.root / "vkd3d"
        (self.vk_root / "x86_64-windows").mkdir(parents=True)
        (self.vk_root / "i386-windows").mkdir(parents=True)
        for sub, machine, magic in (("x86_64-windows", 0x8664, 0x20B), ("i386-windows", 0x14C, 0x10B)):
            for dll in vkd3d_bridge.DLLS:
                (self.vk_root / sub / dll).write_bytes(fake_pe(machine, magic))
        self.src = self.root / "d12.exe"
        self.src.write_bytes(fake_pe(0x8664, 0x20B, is_dll=False))

    def test_opt_in_and_arch_selection_and_pins(self):
        art64 = fake_d3d_artifact("x86_64", ["Direct3D 12"])
        art32 = fake_d3d_artifact("x86", ["Direct3D 12"])
        # No env opt-in -> None.
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CHIMERA_VKD3D_PATH", None)
            self.assertIsNone(vkd3d_bridge.plan_vkd3d(self.src, [], art64))
        # Non-D3D12 graphics APIs -> None even with path configured.
        with patch.dict(os.environ, {"CHIMERA_VKD3D_PATH": str(self.vk_root)}):
            self.assertIsNone(vkd3d_bridge.plan_vkd3d(self.src, [], fake_d3d_artifact("x86_64", ["Direct3D 11"])))

        with patch.dict(os.environ, {"CHIMERA_VKD3D_PATH": str(self.vk_root)}), \
             patch("chimera.vkd3d_bridge.automatic_preflight", return_value=vk_gpu("1.3.0")):
            p64 = vkd3d_bridge.plan_vkd3d(self.src, [], art64)
            p32 = vkd3d_bridge.plan_vkd3d(self.src, [], art32)
        self.assertIn("x86_64-windows", p64["dll_dir"])
        self.assertIn("i386-windows", p32["dll_dir"])
        self.assertFalse(p64["provenance_verified"])
        self.assertEqual(p64["status"], "Experimental")
        json.dumps(p64)

        pin12 = hashlib.sha256((self.vk_root / "x86_64-windows/d3d12.dll").read_bytes()).hexdigest()
        pincore = hashlib.sha256((self.vk_root / "x86_64-windows/d3d12core.dll").read_bytes()).hexdigest()
        with patch.dict(os.environ, {"CHIMERA_VKD3D_PATH": str(self.vk_root),
                                     "CHIMERA_VKD3D_SHA256_D3D12": pin12,
                                     "CHIMERA_VKD3D_SHA256_D3D12CORE": pincore}), \
             patch("chimera.vkd3d_bridge.automatic_preflight", return_value=vk_gpu("1.4.0")):
            pinned = vkd3d_bridge.plan_vkd3d(self.src, [], art64)
        self.assertTrue(pinned["provenance_verified"])

        # i386 guest cannot use an x64-only directory.
        x64only = self.root / "x64only"
        (x64only / "x86_64-windows").mkdir(parents=True)
        for dll in vkd3d_bridge.DLLS:
            (x64only / "x86_64-windows" / dll).write_bytes(fake_pe(0x8664, 0x20B))
        with patch.dict(os.environ, {"CHIMERA_VKD3D_PATH": str(x64only)}), \
             patch("chimera.vkd3d_bridge.automatic_preflight", return_value=vk_gpu()):
            with self.assertRaises(ValueError):
                vkd3d_bridge.plan_vkd3d(self.src, [], art32)

    def test_vulkan_1_3_required_and_stage_rechecks_hashes(self):
        art = fake_d3d_artifact("x86_64", ["Direct3D 12"])
        with patch.dict(os.environ, {"CHIMERA_VKD3D_PATH": str(self.vk_root)}), \
             patch("chimera.vkd3d_bridge.automatic_preflight", return_value=vk_gpu("1.2.180")):
            with self.assertRaisesRegex(ValueError, "Vulkan 1.3"):
                vkd3d_bridge.plan_vkd3d(self.src, [], art)

        with patch.dict(os.environ, {"CHIMERA_VKD3D_PATH": str(self.vk_root)}), \
             patch("chimera.vkd3d_bridge.automatic_preflight", return_value=vk_gpu()):
            bridge = vkd3d_bridge.plan_vkd3d(self.src, [], art)
        prefix = self.root / "fresh"
        (prefix / "drive_c" / "windows" / "system32").mkdir(parents=True)
        env = {}
        vkd3d_bridge.stage_vkd3d(prefix, bridge, env)
        self.assertEqual((prefix / "drive_c/windows/system32/d3d12core.dll").read_bytes(),
                         (self.vk_root / "x86_64-windows/d3d12core.dll").read_bytes())
        self.assertIn("d3d12,d3d12core=n", env["WINEDLLOVERRIDES"])
        # Tamper staged source after plan -> re-check fails closed.
        (self.vk_root / "x86_64-windows/d3d12.dll").write_bytes(fake_pe(0x8664, 0x20B) + b"tamper")
        with self.assertRaises(ValueError):
            vkd3d_bridge.stage_vkd3d(prefix, bridge, env)


class GPUDiscoveryTests(unittest.TestCase):
    def test_pe_file_info_arch_and_automatic_preflight_default_roots(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "x64").mkdir()
            (root / "x32").mkdir()
            for sub, m, mg in (("x64", 0x8664, 0x20B), ("x32", 0x14C, 0x10B)):
                for dll in ("d3d12.dll", "d3d12core.dll"):
                    (root / sub / dll).write_bytes(fake_pe(m, mg))
            info64 = gpu_capabilities._pe_file_info(root / "x64" / "d3d12.dll")
            info32 = gpu_capabilities._pe_file_info(root / "x32" / "d3d12.dll")
            self.assertEqual((info64["arch"], info64["pe_type"]), ("x86_64", "PE32+"))
            self.assertEqual((info32["arch"], info32["pe_type"]), ("x86", "PE32"))

            bridges_cfg = root / "home" / ".chimera" / "runtimes" / "bridges.json"
            bridges_cfg.parent.mkdir(parents=True)
            bridges_cfg.write_text(json.dumps({"vkd3d-proton": [str(root)]}), encoding="utf-8")
            env = {"HOME": str(root / "home"), "CHIMERA_VKD3D_PATH": str(root)}
            defaults = gpu_capabilities._default_bridge_roots("Linux", env)
            self.assertIn(root, defaults["vkd3d-proton"])

            # automatic_preflight() with no bridge_roots now discovers candidate groups.
            with patch.dict(os.environ, env, clear=True), \
                 patch("chimera.gpu_capabilities.Path.home", return_value=root / "home"), \
                 patch("chimera.gpu_capabilities.discover_icds", return_value=[]), \
                 patch("chimera.gpu_capabilities.probe_devices", return_value={"status": "not_requested", "devices": []}):
                report = gpu_capabilities.automatic_preflight()
            row = next(r for r in report["bridges"] if r["bridge"] == "vkd3d-proton")
            self.assertEqual(row["status"], "candidate_artifacts")
            self.assertFalse(row["provenance_verified"])
            self.assertTrue(row["searched_roots"])
            archs = sorted({f["arch"] for g in row["artifact_details"] for f in g})
            self.assertEqual(archs, ["x86", "x86_64"])
            json.dumps(report)
