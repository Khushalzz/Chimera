"""UNIT TESTS for application classification and unified runtime discovery (§7/§8).

Static classification, discovery and ranking only — no guest execution evidence.
"""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from chimera import app_support, runtime_discovery as rd


def elf_bytes(osabi=3, machine=62, needed=()):
    ident = b"\x7fELF" + bytes([2, 1, 1, osabi]) + b"\0" * 8
    head = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0, 0, 0, 0,
                       64, 0, 0, 0, 0, 0)
    strings = b"".join(n.encode() + b"\0" for n in needed)
    dynstr = b"\0" + strings
    return head + dynstr


def pe_bytes(subsystem=3):
    blob = bytearray(0x200)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", blob, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 2)
    struct.pack_into("<H", blob, 0x80 + 24, 0x20B)
    struct.pack_into("<H", blob, 0x80 + 24 + 68, subsystem)
    return bytes(blob)


class AppSupportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _facts(self, bridges=(), icds=()):
        return {"bridges": list(bridges), "vulkan_icds": list(icds)}

    def test_cli_and_gui_pe_classification(self):
        cli = self.root / "tool.exe"
        cli.write_bytes(pe_bytes(subsystem=3))
        p = app_support.classify_application(cli)
        self.assertEqual(p["app_class"], "CLI")
        self.assertEqual(p["display_requirement"], "headless")
        self.assertEqual(p["graphics"]["rendering_mode"], "headless")
        gui = self.root / "window.exe"
        gui.write_bytes(pe_bytes(subsystem=2))
        p2 = app_support.classify_application(gui)
        self.assertEqual(p2["app_class"], "Desktop GUI")
        self.assertEqual(p2["display_requirement"], "display-required")

    def test_elf_game_and_gui_detection(self):
        game = self.root / "game-sdl2-opengl"
        game.write_bytes(elf_bytes(needed=("libSDL2-2.0.so.0", "libGL.so.1")))
        p = app_support.classify_application(game)
        self.assertEqual(p["app_class"], "Game")
        self.assertIn("OpenGL", p["graphics_apis"])
        self.assertEqual(p["graphics"]["display_required"], True)
        gui = self.root / "gtk-app"
        gui.write_bytes(elf_bytes(needed=("libgtk-3.so.0",)))
        self.assertEqual(app_support.classify_application(gui)["app_class"], "Desktop GUI")
        plain = self.root / "plain"
        plain.write_bytes(elf_bytes(needed=("libc.so.6",)))
        self.assertEqual(app_support.classify_application(plain)["app_class"], "CLI")

    def test_wasm_dos_and_disk_classification(self):
        wasm = self.root / "hello.wasm"
        from lab.w9.build_wasm import wasi_preview1_module
        wasm.write_bytes(wasi_preview1_module())
        self.assertEqual(app_support.classify_application(wasm)["app_class"], "CLI")
        com = self.root / "HELLO.COM"
        com.write_bytes(b"\xb4\x09\xba\x0b\x00\xcd\x21\xc3")
        self.assertEqual(app_support.classify_application(com)["app_class"], "CLI")
        disk = self.root / "guest.iso"
        disk.write_bytes(b"ISO")
        p = app_support.classify_application(disk)
        self.assertEqual(p["app_class"], "VM-hosted application")
        self.assertTrue(any("distinct from running an application" in x for x in p["limitations"]))

    def test_graphics_route_dxvk_vkd3d_vulkan_metal(self):
        facts = self._facts(bridges=[{"name": "dxvk"}, {"name": "vkd3d-proton"}],
                            icds=[{"name": "Lavapipe device"}])
        profile = {"graphics_apis": ["DirectX 12", "DirectX 9/10/11", "Vulkan", "Metal"],
                   "display_requirement": "display-required"}
        route = app_support.graphics_route(profile, host=self.__class__.__name__,
                                           facts=facts)
        # host_os falls back to platform.system() in _host_fields; test Linux facts explicitly
        for expected in ("vkd3d-proton", "dxvk", "vulkan-native", "apple-metal"):
            self.assertIn(expected, [c["backend"] for c in route["candidates"]])
        self.assertTrue(any(app_support.LIMITATION in x for x in route["limitations"]))
        route_darwin = app_support.graphics_route({"graphics_apis": ["Metal"]},
                                                  host=type("H", (), {"os": "Darwin", "isa": "aarch64"})(),
                                                  facts=facts)
        self.assertTrue(route_darwin["candidates"][0]["available"])

    def test_runtime_requirements_are_truthful(self):
        ios = app_support._runtime_requirements("iOS app", "IPA", "ios", "Windows")
        self.assertEqual(ios[0]["backend"], "unsupported-ios-on-windows")
        self.assertFalse(ios[0]["available_on_host"])
        vm = app_support._runtime_requirements("VM-hosted application", "DISK", None, "Linux")
        self.assertEqual(vm[0]["backend"], "qemu-system")
        foreign = app_support._runtime_requirements("CLI", "ELF", "freebsd", "Linux")
        self.assertIn("qemu-user is invalid", foreign[0]["requirement"])


class RuntimeDiscoveryTests(unittest.TestCase):
    def test_discover_runtimes_and_no_invalid_descriptors(self):
        info = rd.discover_runtimes()
        self.assertEqual(info["invalid_descriptors"], [])
        self.assertEqual(info["conflicts"], [])
        self.assertGreater(sum(info["summary"].values()), 100)

    def test_rank_routes_native_before_qemu_and_deterministic(self):
        host = {"os": "Linux", "isa": "x86_64", "tools": {"qemu-x86_64": "/usr/bin/qemu-x86_64"},
                "wsl_exe": None, "kvm_device": False, "rosetta_installed_hint": False}
        target = {"host_os": "Linux", "host_arch": "x86_64", "guest_os": "linux",
                  "guest_arch": "x86_64", "format": "ELF"}
        ranked = rd.rank_routes(target, host)
        self.assertTrue(ranked)
        self.assertEqual(ranked[0]["backend"], "native")
        self.assertEqual(ranked, rd.rank_routes(target, host))
        self.assertNotIn("Unsupported", [r["status"] for r in ranked])

    def test_plan_runtime_explains_selection_and_missing_actions(self):
        host = {"os": "Linux", "isa": "x86_64", "tools": {},
                "wsl_exe": None, "kvm_device": False, "rosetta_installed_hint": False}
        target = {"host_os": "Linux", "host_arch": "x86_64", "guest_os": "linux",
                  "guest_arch": "x86_64", "format": "ELF"}
        plan = rd.plan_runtime(target, host, policy="balanced")
        self.assertTrue(plan["admitted"])
        self.assertIn(plan["selected"]["route_id"], plan["explanation"])
        impossible = rd.plan_runtime({"host_os": "Windows", "host_arch": "x86_64",
                                      "guest_os": "ios", "guest_arch": "aarch64",
                                      "format": "IPA"},
                                     {"os": "Windows", "isa": "x86_64", "tools": {},
                                      "wsl_exe": None, "kvm_device": False,
                                      "rosetta_installed_hint": False})
        self.assertFalse(impossible["admitted"])
        self.assertIn("No eligible route", impossible["explanation"])

    def test_install_action_is_manual_and_privileged_flagged(self):
        action = rd.install_action("qemu-user")
        self.assertTrue(action["requires_user_approval"])
        self.assertFalse(action["executed_by_chimera"])
        self.assertTrue(action["privileged"])
        self.assertEqual(action["command"][0], "sudo")
        with self.assertRaises(ValueError):
            rd.install_action("nonexistent-runtime")

    def test_recheck_runtime_after_user_install(self):
        with mock.patch.object(rd.shutil, "which", return_value="/usr/bin/wasmtime"), \
             mock.patch.object(rd.subprocess, "run") as run:
            run.return_value = __import__("subprocess").CompletedProcess([], 0, "wasmtime 26.0.0\n", "")
            result = rd.recheck_runtime("wasmtime")
        self.assertTrue(result["detected"])
        self.assertEqual(result["version"], "wasmtime 26.0.0")
        self.assertIn("not guest execution evidence", result["note"])

    def test_detect_dependencies_reports_missing_tools(self):
        host = {"os": "Linux", "isa": "x86_64", "tools": {},
                "wsl_exe": None, "kvm_device": False, "rosetta_installed_hint": False}
        with tempfile.TemporaryDirectory() as td:
            wasm = Path(td) / "app.wasm"
            from lab.w9.build_wasm import wasi_preview1_module
            wasm.write_bytes(wasi_preview1_module())
            with mock.patch.object(rd.shutil, "which", return_value=None):
                deps = rd.detect_dependencies(wasm, host)
        self.assertEqual(deps["app_class"], "CLI")
        self.assertTrue(any(m["backend"] in ("wasmtime", "wasmer") for m in deps["missing"]))


if __name__ == "__main__":
    unittest.main()
