"""Unit tests for Track 4 Wine i386/x64, prefixes, translator chain and bridge routing.

All Wine/Wineboot processes are mocked. No guest or synthetic executable runs.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chimera.runner import make_plan
from chimera.wine import run_wine
from chimera.wine_prefix import app_identity
from test_wine import _nonposix_prefix_session


def write_pe(path: Path, machine=0x8664, magic=0x20B, subsystem=3, flags=2, dlls=()):
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 60, 64)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 112, flags)
    optional = bytearray(112)
    struct.pack_into("<H", optional, 0, magic)
    struct.pack_into("<H", optional, 68, subsystem)
    blob = bytearray(dos + coff + optional + bytes(40))
    # Minimal import table is not built here; tests patch inspect_artifact for
    # graphics/DLL metadata cases and use real header bytes for PE checks.
    path.write_bytes(bytes(blob))
    return path


@contextmanager
def session_guard():
    cm = (patch("chimera.wine.prefix_session", new=_nonposix_prefix_session)
          if os.name != "posix" else patch("chimera.wine.prefix_session", wraps=__import__("chimera.wine_prefix", fromlist=["prefix_session"]).prefix_session))
    with cm:
        yield


class WineI386AndMeshTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.exe32 = write_pe(self.root / "app32.exe", machine=0x14C, magic=0x10B)
        self.exe64 = write_pe(self.root / "app64.exe", machine=0x8664, magic=0x20B)
        self.home = self.root / "home"
        self.home.mkdir()
        home = patch("pathlib.Path.home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)

        self.tool_dir = self.root / "tools"
        self.tool_dir.mkdir()
        for name in ("wine", "wine64", "wineserver", "wineserver64"):
            (self.tool_dir / name).write_bytes(name.encode())

        for target, val in (("chimera.runner.platform.system", "Linux"),
                            ("chimera.runner.host_architecture", "x86_64")):
            p = patch(target, return_value=val)
            p.start()
            self.addCleanup(p.stop)

        tools = {
            "wine": str(self.tool_dir / "wine"),
            "wine64": str(self.tool_dir / "wine64"),
            "wineserver": str(self.tool_dir / "wineserver"),
            "wineserver64": str(self.tool_dir / "wineserver64"),
        }
        self.tools = tools
        tp = patch("chimera.wine._tool", side_effect=lambda *names: next((tools[n] for n in names if n in tools), None))
        tp.start()
        self.addCleanup(tp.stop)

    def test_i386_plan_uses_win32_wine_and_identity_separation(self):
        p64 = make_plan(self.exe64, "wine")
        p32 = make_plan(self.exe32, "wine")
        self.assertTrue(p64["admitted"], p64["reason"])
        self.assertTrue(p32["admitted"], p32["reason"])
        self.assertEqual(p32["winearch"], "win32")
        self.assertEqual(p32["wow64_mode"], "win32-prefix")
        self.assertEqual(Path(p32["tools"]["wine"]).name, "wine")
        self.assertEqual(p64["winearch"], "win64")
        self.assertNotEqual(p32["wine_identity"]["key"], p64["wine_identity"]["key"])
        self.assertEqual(p32["wine_identity"]["identity"]["winearch"], "win32")
        json.dumps(p32)
        json.dumps(p64)

    def test_i386_refuses_wine64_only_loader(self):
        tools = {k: v for k, v in self.tools.items() if k != "wine"}
        with patch("chimera.wine._tool", side_effect=lambda *names: next((tools[n] for n in names if n in tools), None)):
            plan = make_plan(self.exe32, "wine")
        self.assertFalse(plan["admitted"])
        self.assertIn("win32", plan["reason"])

    def test_i386_wine64_named_loader_rejected(self):
        with patch("chimera.wine._tool", side_effect=lambda *names: str(self.tool_dir / "wine64")):
            plan = make_plan(self.exe32, "wine")
        self.assertFalse(plan["admitted"])
        self.assertIn("wine64", plan["reason"])

    @patch("chimera.wine.subprocess.run")
    def test_run_wine_sets_winearch_win32_and_win64_default(self, spawn):
        def simulated(cmd, **kw):
            if any("wineboot.exe" in a for a in cmd):
                prefix = Path(kw["env"]["WINEPREFIX"])
                (prefix / "system.reg").write_text("mock")
                (prefix / "user.reg").write_text("mock")
            return subprocess.CompletedProcess(cmd, 0)
        spawn.side_effect = simulated
        p32 = make_plan(self.exe32, "wine")
        with session_guard():
            self.assertEqual(run_wine(p32, 30, fresh_prefix=True), 0)
        for call in spawn.call_args_list:
            self.assertEqual(call.kwargs["env"]["WINEARCH"], "win32")

        legacy = dict(p32, winearch=None)
        legacy.pop("wine_identity")
        # Explicit missing winearch falls back to legacy default 'win64'.
        legacy_plan = make_plan(self.exe64, "wine")
        legacy_plan.pop("winearch")
        legacy_plan.pop("wine_identity")
        spawn.reset_mock()
        with session_guard():
            self.assertEqual(run_wine(legacy_plan, 30, fresh_prefix=True), 0)
        self.assertEqual(spawn.call_args_list[1].kwargs["env"]["WINEARCH"], "win64")

    def test_persistent_prefix_never_reuses_win64_for_win32(self):
        from chimera.wine_prefix import _persistent, _state_record
        base = self.home / "prefixes"
        base.mkdir(parents=True)
        ident64 = app_identity(make_plan(self.exe64, "wine"))["identity"]
        holder = base / "win64-key"
        pdir = holder / "prefix"
        pdir.mkdir(parents=True)
        (pdir / "system.reg").write_text("r")
        (pdir / "user.reg").write_text("u")
        (holder / "state.json").write_text(json.dumps(_state_record(ident64, "ready")))
        # Same holder key requested with win32 identity must fail closed.
        mismatched = {**ident64, "winearch": "win32", "key": "win64-key"}
        guards = ([patch("chimera.wine_prefix.owner_dir", side_effect=lambda p, **k: Path(p)),
                   patch("chimera.wine_prefix.validate_registry", return_value=None),
                   patch("chimera.wine_prefix.os.getuid", return_value=0, create=True),
                   patch.object(Path, "lstat", autospec=True,
                                side_effect=lambda self: type("S", (), {"st_mode": 0o100644, "st_uid": 0, "st_size": 100})()
                                if self.name == "state.json" else os.lstat(self))]
                  if os.name != "posix" else [])
        from contextlib import ExitStack
        with ExitStack() as stack:
            for g in guards:
                stack.enter_context(g)
            with self.assertRaisesRegex(ValueError, "mismatched|incomplete"):
                _persistent(base, mismatched)

    def test_linux_aarch64_requires_verified_translator(self):
        with patch("chimera.runner.host_architecture", return_value="aarch64"), \
             patch("chimera.wine._linux_translator", return_value=None):
            refused = make_plan(self.exe64, "wine")
        self.assertFalse(refused["admitted"])
        self.assertIn("translator", refused["reason"])

        fake_tr = {"path": str(self.tool_dir / "wine64"), "sha256": "0" * 64, "name": "box64"}
        # Note: translator sha256 verified by app_identity against real file sha256.
        import hashlib
        fake_tr["sha256"] = hashlib.sha256((self.tool_dir / "wine64").read_bytes()).hexdigest()
        with patch("chimera.runner.host_architecture", return_value="aarch64"), \
             patch("chimera.wine._linux_translator", return_value=fake_tr):
            admitted = make_plan(self.exe64, "wine")
        self.assertTrue(admitted["admitted"], admitted["reason"])
        self.assertEqual(admitted["command"][0], fake_tr["path"])
        self.assertEqual(admitted["command"][1], str(self.tool_dir / "wine64"))
        self.assertTrue(admitted["cpu_translation"])
        self.assertEqual(admitted["translation_origin"], "external")
        json.dumps(admitted)

    def test_translator_digest_change_detected_by_identity(self):
        import hashlib
        tr_file = self.root / "box64-bin"
        tr_file.write_bytes(b"translator-v1")
        tr = {"path": str(tr_file), "sha256": hashlib.sha256(b"translator-v1").hexdigest(), "name": "box64"}
        with patch("chimera.runner.host_architecture", return_value="aarch64"), \
             patch("chimera.wine._linux_translator", return_value=tr):
            plan = make_plan(self.exe64, "wine")
        self.assertTrue(plan["admitted"])
        tr_file.write_bytes(b"translator-v2")
        with self.assertRaisesRegex(ValueError, "translator digest"):
            app_identity(plan)

    @patch("chimera.wine.subprocess.run")
    def test_d3d12_and_d3d9_never_crash_plan_wine(self, spawn):
        from chimera.artifact_inspection import TargetSpec
        from chimera.metadata import classify_binary
        meta = classify_binary(self.exe64)
        for apis, deps, expected in (
            (("Direct3D 12", "DXGI"), ("d3d12.dll", "dxgi.dll", *[f"dll{i}.dll" for i in range(80)]), "diagnostic-only"),
            (("Direct3D 9",), ("d3d9.dll",), "diagnostic-only"),
        ):
            fake_art = TargetSpec(**{**meta.__dict__, "dependencies": deps, "graphics_apis": apis})
            with patch("chimera.artifact_inspection.inspect_artifact", return_value=fake_art), \
                 patch("chimera.wine._tool", side_effect=lambda *n: self.tools.get(n[0])), \
                 patch("chimera.gpu_capabilities.automatic_preflight", return_value={
                     "preflight": {"selection": "undetermined", "reason": "mock", "child_env_overrides": {}},
                     "vulkan_probe": {"devices": []}}):
                plan = make_plan(self.exe64, "wine", guest_args=("--x",))
            self.assertTrue(plan["admitted"], plan.get("reason"))
            self.assertEqual(plan["bridge_selected"], expected)
            self.assertEqual(plan["direct_dll_imports_count"], len(deps))
            self.assertEqual(len(plan["dll_names"]), min(64, len(deps)))
            self.assertTrue(plan["dependencies_unverified"])
            json.dumps(plan)
        spawn.assert_not_called()

    @patch("chimera.wine.subprocess.run")
    def test_vkd3d_plan_selected_and_staged_in_run_wine(self, spawn):
        from chimera.artifact_inspection import TargetSpec
        from chimera.metadata import classify_binary
        meta = classify_binary(self.exe64)
        fake_art = TargetSpec(**{**meta.__dict__, "dependencies": ("d3d12.dll",),
                                 "graphics_apis": ("Direct3D 12",)})
        fake_vk = {"bridge": "vkd3d", "guest_arch": "x86_64", "status": "Experimental",
                   "child_env_overrides": {}, "display_environment": {},
                   "dll_dir": str(self.root), "dll_sha256": {}}

        def simulated(cmd, **kw):
            if any("wineboot.exe" in a for a in cmd):
                prefix = Path(kw["env"]["WINEPREFIX"])
                (prefix / "system.reg").write_text("mock")
                (prefix / "user.reg").write_text("mock")
            return subprocess.CompletedProcess(cmd, 0)
        spawn.side_effect = simulated
        with patch("chimera.artifact_inspection.inspect_artifact", return_value=fake_art), \
             patch("chimera.vkd3d_bridge.plan_vkd3d", return_value=fake_vk):
            plan = make_plan(self.exe64, "wine")
        self.assertTrue(plan["admitted"], plan.get("reason"))
        self.assertEqual(plan["bridge_selected"], "vkd3d")

        staged = []
        def fake_stage(prefix, bridge, env):
            staged.append((bridge["bridge"], dict(env)))
            env["WINEDLLOVERRIDES"] = "mscoree,mshtml=;d3d12,d3d12core=n"
            return prefix
        with session_guard(), patch("chimera.vkd3d_bridge.stage_vkd3d", side_effect=fake_stage):
            rc = run_wine(plan, 30)
        self.assertEqual(rc, 0)
        self.assertEqual(staged[0][0], "vkd3d")
        guest_call = [c for c in spawn.call_args_list if str(self.exe64.resolve()) in c.args[0]][0]
        self.assertEqual(guest_call.kwargs["env"]["WINEDLLOVERRIDES"], "mscoree,mshtml=;d3d12,d3d12core=n")
