"""Unit tests for W3 Mach-O native, Rosetta 2, GUI/.app and runtime inspection.

All tests use synthetic headers/mocks on non-macOS hosts. They are NOT live
macOS execution evidence and never justify a 'Verified' label.
"""
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chimera import apple_runtimes, macho_backend
from chimera.macho_backend import inspect_macho, make_macho_plan, make_router_macho_plan, run_router_macho

ARM64 = 0x0100000C
X86_64 = 0x01000007


def build_ver(platform_id=1, minos=0x000B0000):
    return struct.pack("<6I", 0x32, 24, platform_id, minos, minos, 0)


def dylib_cmd(path, cmd=0xC):
    raw = path.encode() + b"\0"
    size = (24 + len(raw) + 7) // 8 * 8
    block = struct.pack("<6I", cmd, size, 24, 0, 0, 0) + raw
    return block.ljust(size, b"\0")


def dylinker_cmd(path="/usr/lib/dyld"):
    raw = path.encode() + b"\0"
    size = (12 + len(raw) + 7) // 8 * 8
    block = struct.pack("<3I", 0xE, size, 12) + raw
    return block.ljust(size, b"\0")


def cs_blob(hardened=True):
    cd = struct.pack(">4I", 0xFADE0C02, 16, 0x20400, 0x10000 if hardened else 0)
    return struct.pack(">3I", 0xFADE0CC0, 36, 1) + struct.pack(">2I", 0, 20) + cd


def thin(cpu=X86_64, subtype=3, kind=2, platform_id=1, minver=0x000B0000,
         extra=(), hardened=None):
    cmds = [] if platform_id is None else [build_ver(platform_id, minver)]
    cmds.extend(extra)
    tail = b""
    cs_off = 32 + sum(len(c) for c in cmds) + (16 if hardened is not None else 0)
    if hardened is not None:
        blob = cs_blob(hardened)
        cs_off = 32 + sum(len(c) for c in cmds)
        # compute cs command size: include 16-byte LC_CODE_SIGNATURE in table offset
        cs_off = 32 + sum(len(c) for c in cmds) + 16
        cmds.append(struct.pack("<4I", 0x1D, 16, cs_off, len(blob)))
        tail = blob
    cmd_bytes = b"".join(cmds)
    hdr = struct.pack("<8I", 0xFEEDFACF, cpu, subtype, kind, len(cmds), len(cmd_bytes), 0, 0)
    return hdr + cmd_bytes + tail


def fat(slices):
    # align slices at 16-byte boundaries (align=4)
    entries = []
    blobs = []
    cursor = 8 + 20 * len(slices)
    if cursor % 16:
        cursor += 16 - (cursor % 16)
    for cpu, subtype, data in slices:
        off = cursor
        cursor += len(data)
        if cursor % 16:
            cursor += 16 - (cursor % 16)
        entries.append(struct.pack(">5I", cpu, subtype, off, len(data), 4))
        blobs.append((off, data))
    out = struct.pack(">2I", 0xCAFEBABE, len(slices)) + b"".join(entries)
    out = out.ljust(blobs[0][0] if blobs else 8, b"\0")
    for off, data in blobs:
        if len(out) < off:
            out = out.ljust(off, b"\0")
        out += data
        if len(out) % 16:
            out = out.ljust((len(out) // 16 + 1) * 16, b"\0")
    return out


class MachoW3Base(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()

    def write(self, name, blob, mode_exec=True):
        p = self.root / name
        p.write_bytes(blob)
        return p

    def darwin_arm_env(self, min_macos="14.5", rosetta=True, machine="arm64", translated_arch=None):
        ctx = [
            patch("chimera.macho_backend.platform.system", return_value="Darwin"),
            patch("chimera.macho_backend.platform.machine", return_value=machine),
            patch("chimera.macho_backend.platform.mac_ver", return_value=(min_macos, ("", "", ""), machine)),
            patch("chimera.macho_backend.os.access", return_value=True),
            patch("chimera.macho_backend.rosetta_installed_hint", return_value=rosetta),
            patch("chimera.macho_backend._verify_arch_launcher", return_value=Path("/usr/bin/arch")),
        ]
        for c in ctx:
            c.start()
            self.addCleanup(c.stop)


class RosettaAndNativeTests(MachoW3Base):
    def test_rosetta_explicit_plan_and_command(self):
        src = self.write("x64bin", thin(cpu=X86_64))
        self.darwin_arm_env(rosetta=True)
        plan = make_macho_plan(src, "rosetta-macos", guest_args=("a b", "-n"))
        self.assertTrue(plan["admitted"], plan)
        self.assertEqual(plan["backend"], "rosetta-macos")
        self.assertEqual(plan["command"], ["/usr/bin/arch", "-x86_64", str(src), "a b", "-n"])
        self.assertTrue(plan["translation"])
        self.assertTrue(plan["cpu_translation"])
        self.assertEqual(plan["translation_origin"], "external-rosetta2")
        self.assertFalse(plan["executes_guest"])
        self.assertFalse(plan["runtime_verified"])
        json.dumps(plan)

    def test_router_mac_native_auto_routes_x64_only_to_rosetta_on_arm64(self):
        src = self.write("x64only", thin(cpu=X86_64))
        self.darwin_arm_env(rosetta=True)
        plan = make_router_macho_plan(src, "mac-native", guest_args=("z",), translated_process=False)
        self.assertTrue(plan["admitted"], plan)
        self.assertEqual(plan["backend"], "rosetta-macos")
        self.assertEqual(plan["command"], ["/usr/bin/arch", "-x86_64", str(src), "z"])
        self.assertEqual(plan["translation_origin"], "external-rosetta2")

    def test_router_universal_selects_native_arm64_not_rosetta(self):
        src = self.write("uni", fat([(X86_64, 3, thin(X86_64)), (ARM64, 0, thin(ARM64, subtype=0))]))
        self.darwin_arm_env(rosetta=True)
        plan = make_router_macho_plan(src, "mac-native")
        self.assertTrue(plan["admitted"], plan)
        self.assertEqual(plan["backend"], "mac-native")
        self.assertEqual(plan["guest_arch"], "aarch64")
        self.assertEqual(plan["command"], [str(src)])
        self.assertFalse(plan["translation"])
        self.assertEqual(plan["translation_origin"], "native")

    def test_rosetta_absent_refuses_cleanly_and_never_installs(self):
        src = self.write("x64only", thin(cpu=X86_64))
        self.darwin_arm_env(rosetta=False)
        with patch("chimera.macho_backend.subprocess.run") as proc:
            plan = make_router_macho_plan(src, "mac-native")
        self.assertFalse(plan["admitted"])
        self.assertIsNone(plan["command"])
        self.assertFalse(plan.get("rosetta_installed_hint", True))
        self.assertIn("softwareupdate --install-rosetta", plan["reason"])
        proc.assert_not_called()

    def test_rosetta_requires_apple_silicon_hardware(self):
        src = self.write("x64only", thin(cpu=X86_64))
        self.darwin_arm_env(machine="x86_64", rosetta=True)
        with patch("chimera.macho_backend._sysctl_hw_arm64", return_value=False):
            plan = make_macho_plan(src, "rosetta-macos")
        self.assertFalse(plan["admitted"])
        self.assertIn("Apple Silicon", plan["reason"])

    def test_translated_python_x64_slice_labeled_rosetta_not_native(self):
        src = self.write("x64uni", thin(cpu=X86_64))
        # platform.machine() == x86_64 because Python itself is x86_64 under Rosetta on Apple Silicon
        self.darwin_arm_env(machine="x86_64", rosetta=True)
        with patch("chimera.macho_backend._sysctl_hw_arm64", return_value=True):
            plan = make_router_macho_plan(src, "mac-native", translated_process=True)
        self.assertTrue(plan["admitted"], plan)
        self.assertEqual(plan["guest_arch"], "x86_64")
        self.assertTrue(plan["translation"])
        self.assertTrue(plan["cpu_translation"])
        self.assertEqual(plan["translation_origin"], "rosetta2")

    def test_translated_process_flag_is_not_rosetta_installation_check(self):
        src = self.write("armbin", thin(cpu=ARM64, subtype=0))
        # Native arm64 Python: translated_process=False does NOT mean Rosetta is absent,
        # nor does translated_process=True change native arm64 slice selection.
        self.darwin_arm_env(rosetta=True)
        plan = make_router_macho_plan(src, "mac-native", translated_process=False)
        self.assertTrue(plan["admitted"])
        self.assertEqual(plan["translation_origin"], "native")

    def test_refuses_ios_platform_and_newer_minos_and_arm64_on_intel(self):
        self.darwin_arm_env(min_macos="11.5", rosetta=True)
        ios = self.write("ios2", thin(cpu=X86_64, platform_id=2))
        io_sim = self.write("iossim", thin(cpu=ARM64, subtype=0, platform_id=7))
        new_os = self.write("minos13", thin(cpu=ARM64, subtype=0, minver=0x000D0000))
        for src in (ios, io_sim, new_os):
            p = make_router_macho_plan(src, "mac-native")
            self.assertFalse(p["admitted"], (src, p))
        self.assertIn("macOS platform version", make_macho_plan(ios, "rosetta-macos")["reason"])
        self.assertIn("host macOS older", make_macho_plan(new_os, "mac-native")["reason"])

    def test_mac_child_env_strips_dyld_and_secrets_and_no_retry(self):
        src = self.write("native", thin(cpu=ARM64, subtype=0))
        self.darwin_arm_env()
        plan = make_router_macho_plan(src, "mac-native")
        self.assertTrue(plan["admitted"])
        with patch.dict(os.environ, {"DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib", "API_TOKEN": "secret"}), \
             patch("chimera.macho_backend.subprocess.run", return_value=subprocess.CompletedProcess(["x"], 7)) as proc:
            self.assertEqual(run_router_macho(plan, 10, trust_input=True), 7)
        _, kwargs = proc.call_args
        self.assertFalse(kwargs["shell"])
        self.assertNotIn("DYLD_INSERT_LIBRARIES", kwargs["env"])
        self.assertNotIn("API_TOKEN", kwargs["env"])

        with patch("chimera.macho_backend.subprocess.run", side_effect=subprocess.TimeoutExpired("g", 1)) as proc:
            self.assertEqual(run_router_macho(plan, 5, trust_input=True), 124)
        self.assertEqual(proc.call_count, 1)
        with self.assertRaises(ValueError):
            run_router_macho(plan, 5, trust_input=False)


class GuiAndBundleTests(MachoW3Base):
    def test_gui_dylib_classification_and_opt_in(self):
        deps = [dylib_cmd("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit")]
        src = self.write("gui-bin", thin(cpu=ARM64, subtype=0, extra=deps))
        self.darwin_arm_env()
        refused = make_macho_plan(src, "mac-native", allow_gui=False)
        self.assertFalse(refused["admitted"])
        self.assertEqual(refused["ui_kind"], "gui")
        self.assertIn("allow_gui", refused["reason"])

        allowed = make_macho_plan(src, "mac-native", allow_gui=True)
        self.assertTrue(allowed["admitted"], allowed)
        self.assertEqual(allowed["ui_kind"], "gui")
        self.assertTrue(allowed["display_required"])
        self.assertIn("window lifecycle not supervised", allowed["reason"])
        json.dumps(allowed)

    def test_cli_binary_has_cli_kind_and_no_display(self):
        deps = [dylib_cmd("/usr/lib/libSystem.B.dylib")]
        src = self.write("cli-bin", thin(cpu=ARM64, subtype=0, extra=deps))
        self.darwin_arm_env()
        plan = make_macho_plan(src, "mac-native")
        self.assertTrue(plan["admitted"])
        self.assertEqual(plan["ui_kind"], "cli")
        self.assertFalse(plan["display_required"])

    def test_app_bundle_inspection_and_plan(self):
        app = self.root / "Sample.app"
        macos = app / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        exe_name = "SampleTool"
        (macos / exe_name).write_bytes(thin(cpu=ARM64, subtype=0, extra=[dylib_cmd("/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa")]))
        plist = {
            "CFBundleExecutable": exe_name,
            "CFBundleIdentifier": "org.example.sample",
            "LSMinimumSystemVersion": "11.0",
            "LSUIElement": False,
        }
        (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(plist))
        self.darwin_arm_env()
        info = macho_backend.inspect_macho_bundle(app)
        self.assertEqual(info["bundle_identifier"], "org.example.sample")
        self.assertEqual(info["executable_name"], exe_name)
        self.assertEqual(len(info["slices"]), 1)

        p = make_router_macho_plan(app, "mac-native", allow_gui=False)
        self.assertFalse(p["admitted"])
        self.assertEqual(p["ui_kind"], "gui")

        ok = make_router_macho_plan(app, "mac-native", allow_gui=True)
        self.assertTrue(ok["admitted"], ok)
        self.assertEqual(ok["command"], [str((macos / exe_name).resolve())])
        json.dumps(ok)

        # describe_macho_runtime handles bundle directly
        desc = apple_runtimes.describe_macho_runtime(app)
        self.assertEqual(desc["container"], "APP")
        self.assertEqual(desc["ui_kind"], "gui")
        self.assertEqual(desc["bundle"]["bundle_identifier"], "org.example.sample")

    def test_app_bundle_rejects_unsafe_cf_bundle_executable(self):
        app = self.root / "Evil.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "../escape"}))
        with self.assertRaises(ValueError):
            macho_backend.inspect_macho_bundle(app)


class DescribeRuntimeTests(MachoW3Base):
    def test_dylibs_dylinker_codesign_and_hardened_hint(self):
        deps = [
            dylib_cmd("/usr/lib/libSystem.B.dylib"),
            dylib_cmd("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"),
            dylib_cmd("@rpath/libcustom.dylib"),
            dylib_cmd("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib"),
            dylinker_cmd("/usr/lib/dyld"),
        ]
        src = self.write("complex", thin(cpu=X86_64, extra=deps, hardened=True))
        with patch("chimera.apple_runtimes.subprocess.run") as proc:
            info = apple_runtimes.describe_macho_runtime(src)
        proc.assert_not_called()  # codesign or any external probe never runs during describe
        self.assertIn("/usr/lib/libSystem.B.dylib", info["system_dylibs"])
        self.assertNotIn("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", info["system_dylibs"])
        self.assertIn("@rpath/libcustom.dylib", info["non_system_dylibs"])
        self.assertIn("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", info["non_system_dylibs"])
        self.assertEqual(info["interpreter"], "/usr/lib/dyld")
        self.assertTrue(info["code_signature_present_hint"])
        self.assertTrue(info["hardened_runtime_hint"])
        self.assertEqual(info["ui_kind"], "gui")
        self.assertTrue(info["rosetta_needed_on_apple_silicon"])
        self.assertTrue(info["unverified"])
        self.assertTrue(info["slices"][0]["has_lc_main"] is False)

    def test_hardened_false_and_universal_metadata(self):
        non_hr = self.write("nonhr", thin(X86_64, hardened=False))
        self.assertFalse(apple_runtimes.describe_macho_runtime(non_hr)["hardened_runtime_hint"])

        uni = self.write("uni", fat([(X86_64, 3, thin(X86_64)),
                                     (ARM64, 0, thin(ARM64, subtype=0))]))
        info = apple_runtimes.inspect_macho_app_or_binary(uni)
        self.assertTrue(info["universal"])
        self.assertEqual(info["architectures"], ["aarch64", "x86_64"])
        self.assertFalse(info["code_signature_present_hint"])
        self.assertFalse(info["rosetta_needed_on_apple_silicon"])


class MeshRoutesSchemaTests(unittest.TestCase):
    REQUIRED_KEYS = {
        "route_id", "track", "host_os", "host_arch", "guest_os", "guest_arch",
        "formats", "backend", "runtime", "base_status", "sandbox", "requires_trust",
        "dependencies", "graphics", "limitations", "module", "plan_func", "run_func",
    }

    def test_routes_schema_serializable_and_unique(self):
        routes = apple_runtimes.get_mesh_routes()
        json.dumps(routes)
        ids = [r["route_id"] for r in routes]
        self.assertEqual(len(ids), len(set(ids)))
        for r in routes:
            self.assertEqual(set(r.keys()), self.REQUIRED_KEYS)
            self.assertIn(r["base_status"], ("Implemented but unverified", "Experimental", "Unsupported"))
            self.assertIsNot(r["base_status"], "Verified")
            self.assertTrue(r["requires_trust"])
            self.assertEqual(r["sandbox"], "none")
            self.assertEqual(r["module"], "chimera.apple_runtimes")
            self.assertIsInstance(r["track"], int) and 1 <= r["track"] <= 8
            self.assertNotIn(" ", r["route_id"])
            if r["base_status"] == "Unsupported":
                self.assertIsNone(r["plan_func"])
                self.assertIsNone(r["run_func"])
            else:
                self.assertTrue(hasattr(apple_runtimes, r["plan_func"]))
                self.assertTrue(hasattr(apple_runtimes, r["run_func"]))
        for uid in apple_runtimes.UNSUPPORTED_ROUTE_IDS:
            self.assertIn(uid, ids)

    def test_planner_entrypoints_exist_and_return_contract(self):
        routes = apple_runtimes.get_mesh_routes()
        backends = {r["backend"] for r in routes}
        for expected in ("mac-native", "rosetta-macos", "darling", "macos-lima", "macos-orbstack"):
            self.assertIn(expected, backends)


if __name__ == "__main__":
    unittest.main()
