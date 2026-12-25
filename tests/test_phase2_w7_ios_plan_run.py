"""UNIT TESTS for W7 iOS planning and execution — MOCKED simctl/devicectl only.

No macOS host, Xcode, simulator or device exists on this Windows host: every child
call is intercepted through ``chimera.ios_backend._invoke``. These tests prove the
plan/run state machine, boot-ownership cleanup, no-retry rules and fail-closed TOCTOU
checks. They are NOT execution evidence and justify no ``Verified`` label.
"""
import json
import os
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from chimera import ios_backend as ib
from chimera.host import HostSpec
from chimera.mesh_registry import collect_routes, validate_route_descriptor

ARM64 = 0x0100000C
X86_64 = 0x01000007
PLATFORM_IOS = 2
PLATFORM_IOSSIMULATOR = 7

UDID = "11111111-2222-3333-4444-555555555555"
DEVICE_UDID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
BUNDLE_ID = "com.example.chimeralab"
XCRUN = "/usr/bin/xcrun"
RUNTIME_ID = "com.apple.CoreSimulator.SimRuntime.iOS-17-2"
DEVICE_TYPE_ID = "com.apple.CoreSimulator.SimDeviceType.iPhone-15"
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32


# --------------------------------------------------------------------------- fixtures
def build_version_cmd(platform_id, minos=0x00100000, sdk=0x00100000, ntools=0):
    tools = b"".join(struct.pack("<II", 1, 0) for _ in range(ntools))
    return struct.pack("<6I", 0x32, 24 + 8 * ntools, platform_id, minos, sdk, ntools) + tools


def encryption_cmd(cryptid=1, *, bits=64):
    if bits == 64:
        return struct.pack("<6I", 0x2C, 24, 0x1000, 0x2000, cryptid, 0)
    return struct.pack("<5I", 0x21, 20, 0x1000, 0x2000, cryptid)


def dylib_cmd(path="/System/Library/Frameworks/UIKit.framework/UIKit"):
    raw = path.encode() + b"\0"
    size = (24 + len(raw) + 7) // 8 * 8
    return struct.pack("<6I", 0x0C, size, 24, 0, 0, 0) + raw.ljust(size - 24, b"\0")


def build_thin(cpu=ARM64, subtype=0, filetype=2, cmds=(), bits=64):
    table = b"".join(cmds)
    if bits == 64:
        header = struct.pack("<8I", 0xFEEDFACF, cpu, subtype, filetype, len(cmds), len(table), 0, 0)
    else:
        header = struct.pack("<7I", 0xFEEDFACE, cpu, subtype, filetype, len(cmds), len(table), 0)
    return header + table


def make_bundle(root, *, exe_bytes, bundle_id=BUNDLE_ID, exe_name="ChimeraLab",
                supported_platforms=("iPhoneSimulator",), minimum_os="16.0",
                provisioning=False):
    bundle = Path(root) / f"{exe_name}.app"
    bundle.mkdir(parents=True)
    info = {
        "CFBundleExecutable": exe_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleSupportedPlatforms": list(supported_platforms),
        "CFBundlePackageType": "APPL",
        "MinimumOSVersion": minimum_os,
    }
    (bundle / "Info.plist").write_bytes(plistlib.dumps(info))
    (bundle / exe_name).write_bytes(exe_bytes)
    if provisioning:
        (bundle / "embedded.mobileprovision").write_bytes(b"mobileprovision-blob")
    return bundle


def make_ipa(path, bundle):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(bundle.rglob("*")):
            if item.is_file():
                archive.write(item, f"Payload/{bundle.name}/{item.relative_to(bundle).as_posix()}")
    return Path(path)


def device_entry(udid=DEVICE_UDID, *, pairing="paired", tunnel="connected", name="Test iPhone"):
    return {"identifier": udid, "deviceProperties": {"name": name},
            "connectionProperties": {"pairingState": pairing, "tunnelState": tunnel}}


# --------------------------------------------------------------------------- fake xcrun
class FakeXCrun:
    """Deterministic fake for every ``xcrun simctl`` / ``xcrun devicectl`` call."""

    def __init__(self, *, state="Shutdown", boot_rc=0, bootstatus_rc=0, install_rc=0,
                 install_timed_out=False, launch=None, screenshot_png=PNG,
                 runtimes=None, devicetypes=None, devicectl_devices=None,
                 devicectl_install_rc=0, devicectl_launch=None, device_pid=777):
        self.state = state
        self.booted = state == "Booted"
        self.boot_rc = boot_rc
        self.bootstatus_rc = bootstatus_rc
        self.install_rc = install_rc
        self.install_timed_out = install_timed_out
        self.launch = launch
        self.screenshot_png = screenshot_png
        self.runtimes = runtimes
        self.devicetypes = devicetypes
        self.devicectl_devices = devicectl_devices
        self.devicectl_install_rc = devicectl_install_rc
        self.devicectl_launch = devicectl_launch
        self.device_pid = device_pid
        self.calls = []

    @staticmethod
    def _result(argv, rc=0, stdout="", stderr="", timed_out=False, error=None):
        return {"argv": list(argv), "returncode": rc, "stdout": stdout, "stderr": stderr,
                "timed_out": timed_out, "error": error}

    def __call__(self, argv, timeout, env=None, max_bytes=None):
        argv = [str(part) for part in argv]
        self.calls.append(argv)
        tool = argv[1] if len(argv) > 1 else ""
        if tool == "simctl":
            return self._simctl(argv)
        if tool == "devicectl":
            return self._devicectl(argv)
        return self._result(argv, 127, stderr="unexpected tool")

    def matching(self, *parts):
        return [call for call in self.calls if call[1:1 + len(parts)] == list(parts)]

    def _simctl(self, argv):
        action = argv[2] if len(argv) > 2 else ""
        if action == "list":
            what = argv[3] if len(argv) > 3 else ""
            if what == "runtimes":
                runtimes = self.runtimes
                if runtimes is None:
                    runtimes = [{"identifier": RUNTIME_ID, "version": "17.2",
                                 "name": "iOS 17.2", "isAvailable": True}]
                doc = {"runtimes": runtimes}
            elif what == "devicetypes":
                types = self.devicetypes
                if types is None:
                    types = [{"identifier": DEVICE_TYPE_ID}]
                doc = {"devicetypes": types}
            else:
                state = "Booted" if self.booted else "Shutdown"
                entries = [{"udid": UDID, "name": "iPhone 15", "state": state,
                            "deviceTypeIdentifier": DEVICE_TYPE_ID, "isAvailable": True}]
                doc = {"devices": {RUNTIME_ID: entries}}
            return self._result(argv, 0, stdout=json.dumps(doc))
        if action == "boot":
            if self.boot_rc == 0:
                self.booted = True
            return self._result(argv, self.boot_rc,
                                stderr="" if self.boot_rc == 0 else "boot failed")
        if action == "bootstatus":
            return self._result(argv, self.bootstatus_rc,
                                stderr="" if self.bootstatus_rc == 0 else "bootstatus failed")
        if action == "install":
            if self.install_timed_out:
                return self._result(argv, 124, timed_out=True)
            return self._result(argv, self.install_rc,
                                stderr="" if self.install_rc == 0 else "install failed")
        if action == "launch":
            if self.launch is not None:
                return self.launch(argv)
            return self._result(argv, 0, stdout=f"{BUNDLE_ID}: 4242\n")
        if action == "spawn":
            return self._result(argv, 0, stdout="simulated log line\n")
        if action == "io":
            if self.screenshot_png is not None and "screenshot" in argv:
                Path(argv[-1]).write_bytes(self.screenshot_png)
            return self._result(argv, 0)
        if action in ("uninstall", "shutdown"):
            return self._result(argv, 0)
        return self._result(argv, 1, stderr=f"unhandled simctl {action}")

    def _devicectl(self, argv):
        action = argv[2] if len(argv) > 2 else ""
        if action == "list":
            path = Path(argv[argv.index("--json-output") + 1])
            path.write_text(json.dumps({"result": {"devices": self.devicectl_devices or []}}),
                            encoding="utf-8")
            return self._result(argv, 0)
        if action == "device":
            sub = argv[3] if len(argv) > 3 else ""
            if sub == "install":
                return self._result(argv, self.devicectl_install_rc,
                                    stderr="" if self.devicectl_install_rc == 0 else "install failed")
            if sub == "process":
                if "--json-output" in argv:
                    path = Path(argv[argv.index("--json-output") + 1])
                    path.write_text(json.dumps(
                        {"result": {"process": {"processIdentifier": self.device_pid}}}),
                        encoding="utf-8")
                if self.devicectl_launch is not None:
                    return self.devicectl_launch(argv)
                return self._result(argv, 0)
            if sub == "uninstall":
                return self._result(argv, 0)
        return self._result(argv, 1, stderr="unhandled devicectl")


def launch_returning(rc=0, *, stdout="", stderr="", timed_out=False):
    def handler(argv):
        return FakeXCrun._result(argv, rc, stdout=stdout, stderr=stderr, timed_out=timed_out)
    return handler


# --------------------------------------------------------------------------- base
class IosTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._patches = [
            mock.patch.object(ib, "_host_system", return_value="Darwin"),
            mock.patch.object(ib.shutil, "which", return_value=XCRUN),
            mock.patch.object(ib.time, "sleep", return_value=None),
        ]
        for patch in self._patches:
            patch.start()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for patch in reversed(self._patches):
            patch.stop()
        self._tmp.cleanup()

    def host(self, os_name="Darwin", isa="aarch64", tools=None):
        return HostSpec(os_name, isa, "23.4.0", 16384,
                        {"xcrun": XCRUN} if tools is None else tools)

    def simulator_bundle(self, *, minimum_os="16.0", uikit=False, name="ChimeraLab", root=None):
        cmds = [build_version_cmd(PLATFORM_IOSSIMULATOR)]
        if uikit:
            cmds.append(dylib_cmd())
        return make_bundle(root or self.root, exe_bytes=build_thin(cmds=cmds),
                           exe_name=name, minimum_os=minimum_os,
                           supported_platforms=("iPhoneSimulator",))

    def device_bundle(self, *, provisioning=True, root=None, name="ChimeraDevice"):
        return make_bundle(root or self.root,
                           exe_bytes=build_thin(cmds=[build_version_cmd(PLATFORM_IOS)]),
                           exe_name=name, supported_platforms=("iPhoneOS",),
                           provisioning=provisioning)

    def plan(self, target, fake, *, host=None, **kwargs):
        with mock.patch.object(ib, "_invoke", fake):
            return ib.plan_ios(target, host or self.host(), **kwargs)

    def run_detailed(self, plan, fake, timeout=30, **kwargs):
        with mock.patch.object(ib, "_invoke", fake):
            return ib.run_ios_detailed(plan, timeout, trust_input=True, **kwargs)


# --------------------------------------------------------------------------- planning: simulator
class PlanSimulatorTests(IosTestBase):
    def test_admitted_plan_is_complete_json_and_read_only(self):
        bundle = self.simulator_bundle()
        fake = FakeXCrun(state="Shutdown")
        plan = self.plan(bundle, fake)
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["backend"], "ios-simulator")
        self.assertEqual(plan["runtime"], "xcrun simctl")
        self.assertEqual(plan["route_id"], "darwin-aarch64-to-ios-simulator-aarch64")
        self.assertEqual(plan["udid"], UDID)
        self.assertEqual(plan["runtime_version"], "17.2.0")
        self.assertFalse(plan["already_booted"])
        self.assertTrue(plan["booted_by_chimera"])
        self.assertEqual(plan["guest_arch"], "aarch64")
        self.assertEqual(plan["sandbox"], "none")
        self.assertTrue(plan["trust_input_required"])
        self.assertEqual(plan["artifact_kind"], "app-dir")
        self.assertEqual(len(plan["bundle_tree_sha256"]), 64)
        self.assertEqual([s["action"] for s in plan["steps"]],
                         ["boot", "bootstatus", "install", "launch"])
        self.assertIn("not already Booted", plan["steps"][0]["only_if"])
        self.assertEqual(plan["command"][1:3], ["simctl", "launch"])
        self.assertTrue(plan["limitations"])
        json.dumps(plan)
        # plan-time discovery is strictly read-only
        self.assertTrue(fake.calls)
        for call in fake.calls:
            self.assertEqual(call[1:3], ["simctl", "list"], call)

    def test_prebooted_simulator_is_selected_and_never_owned(self):
        bundle = self.simulator_bundle()
        fake = FakeXCrun(state="Booted")
        plan = self.plan(bundle, fake)
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertTrue(plan["already_booted"])
        self.assertFalse(plan["booted_by_chimera"])
        self.assertTrue(any("never shut it down" in item for item in plan["limitations"]))

    def test_device_platform_app_refused_on_simulator(self):
        bundle = self.device_bundle()
        plan = self.plan(bundle, FakeXCrun())
        self.assertFalse(plan["admitted"])
        self.assertEqual(plan["unsupported_route_id"], ib.ROUTE_DEVICE_IPA_ON_SIMULATOR)
        self.assertIn("platform 2", plan["reason"])
        self.assertIn("Simulator", plan["reason"])
        self.assertIsNone(plan["command"])

    def test_drm_encrypted_app_refused(self):
        blob = build_thin(cmds=[build_version_cmd(PLATFORM_IOSSIMULATOR),
                                encryption_cmd(cryptid=1)])
        bundle = make_bundle(self.root, exe_bytes=blob)
        plan = self.plan(bundle, FakeXCrun())
        self.assertFalse(plan["admitted"])
        self.assertEqual(plan["unsupported_route_id"], ib.ROUTE_DRM_IPA)
        self.assertIn("DRM", plan["reason"])

    def test_non_macos_hosts_refused_with_specific_routes(self):
        bundle = self.simulator_bundle()
        win = self.plan(bundle, FakeXCrun(), host=self.host("Windows", "x86_64"))
        self.assertFalse(win["admitted"])
        self.assertEqual(win["unsupported_route_id"], ib.ROUTE_WINDOWS_IOS)
        self.assertIn("macOS host", win["reason"])
        linux = self.plan(bundle, FakeXCrun(), host=self.host("Linux", "x86_64"))
        self.assertFalse(linux["admitted"])
        self.assertEqual(linux["unsupported_route_id"], ib.ROUTE_LINUX_IOS)

    def test_missing_xcrun_refused(self):
        bundle = self.simulator_bundle()
        with mock.patch.object(ib.shutil, "which", return_value=None):
            plan = ib.plan_ios(bundle, self.host(tools={}))
        self.assertFalse(plan["admitted"])
        self.assertIn("xcrun not found", plan["reason"])

    def test_no_available_runtime_refused(self):
        bundle = self.simulator_bundle()
        fake = FakeXCrun(runtimes=[{"identifier": RUNTIME_ID, "version": "17.2",
                                    "name": "iOS 17.2", "isAvailable": False}])
        plan = self.plan(bundle, fake)
        self.assertFalse(plan["admitted"])
        self.assertIn("no available iOS Simulator runtime", plan["reason"])

    def test_minimum_os_newer_than_runtime_refused(self):
        bundle = self.simulator_bundle(minimum_os="18.0")
        plan = self.plan(bundle, FakeXCrun())
        self.assertFalse(plan["admitted"])
        self.assertIn("newer than the selected simulator runtime", plan["reason"])

    def test_arch_mismatch_refused_without_rosetta_claim(self):
        bundle = self.simulator_bundle()
        plan = self.plan(bundle, FakeXCrun(), host=self.host("Darwin", "x86_64"))
        self.assertFalse(plan["admitted"])
        self.assertIn("no ios-simulator slice for host ISA x86_64", plan["reason"])
        self.assertIn("Rosetta-in-Simulator", plan["reason"])

    def test_gui_app_requires_allow_gui(self):
        bundle = self.simulator_bundle(uikit=True)
        refused = self.plan(bundle, FakeXCrun(), allow_gui=False)
        self.assertFalse(refused["admitted"])
        self.assertIn("allow_gui=True", refused["reason"])
        admitted = self.plan(bundle, FakeXCrun(), allow_gui=True)
        self.assertTrue(admitted["admitted"], admitted["reason"])
        self.assertTrue(admitted["artifact_summary"]["ui_kit_hint"])

    def test_unknown_simulator_udid_refused(self):
        bundle = self.simulator_bundle()
        plan = self.plan(bundle, FakeXCrun(), device_udid="00000000-0000-0000-0000-000000000000")
        self.assertFalse(plan["admitted"])
        # a simulator app with an explicit device_udid is routed to the device route
        self.assertIn("device-platform app", plan["reason"])

    def test_unknown_runtime_id_refused(self):
        bundle = self.simulator_bundle()
        plan = self.plan(bundle, FakeXCrun(),
                         runtime_id="com.apple.CoreSimulator.SimRuntime.iOS-99-0")
        self.assertFalse(plan["admitted"])
        self.assertIn("is not available", plan["reason"])

    def test_expect_exit_plan_flags(self):
        bundle = self.simulator_bundle()
        plan = self.plan(bundle, FakeXCrun(), expect_exit=True, expect_marker="OK")
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertTrue(plan["expect_exit"])
        self.assertEqual(plan["expect_marker"], "OK")
        self.assertIn("--console", plan["command"])
        self.assertNotIn("--console-pty", plan["command"])
        self.assertFalse(plan["capture_logs"])
        self.assertFalse(plan["capture_screenshot"])

    def test_default_plan_captures_logs_and_screenshot(self):
        bundle = self.simulator_bundle()
        plan = self.plan(bundle, FakeXCrun())
        self.assertFalse(plan["expect_exit"])
        self.assertNotIn("--console", plan["command"])
        self.assertNotIn("--console-pty", plan["command"])
        self.assertTrue(plan["capture_logs"])
        self.assertTrue(plan["capture_screenshot"])

    def test_simulator_ipa_plan_records_file_sha256(self):
        bundle = self.simulator_bundle()
        ipa = make_ipa(self.root / "sim.ipa", bundle)
        plan = self.plan(ipa, FakeXCrun(), expect_exit=True)
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["artifact_kind"], "ipa")
        self.assertEqual(len(plan["artifact_sha256"]), 64)
        self.assertTrue(plan["install_path_resolved_at_run"])
        install_step = next(s for s in plan["steps"] if s["action"] == "install")
        self.assertEqual(install_step["argv"][-1], "<extracted .app from ipa>")


# --------------------------------------------------------------------------- planning: device
class PlanDeviceTests(IosTestBase):
    def test_device_plan_admitted(self):
        bundle = self.device_bundle()
        fake = FakeXCrun(devicectl_devices=[device_entry()])
        plan = self.plan(bundle, fake, device_udid=DEVICE_UDID)
        self.assertTrue(plan["admitted"], plan["reason"])
        self.assertEqual(plan["backend"], "ios-device")
        self.assertEqual(plan["runtime"], "xcrun devicectl")
        self.assertEqual(plan["route_id"], "darwin-aarch64-to-ios-device-aarch64")
        self.assertEqual(plan["guest_arch"], "aarch64")
        self.assertEqual([s["action"] for s in plan["steps"]], ["install", "launch"])
        self.assertEqual(plan["command"][1:6],
                         ["devicectl", "device", "process", "launch", "--device"])
        self.assertEqual(plan["command"][6], DEVICE_UDID)
        self.assertIn("Experimental", plan["reason"])
        self.assertFalse(plan["capture_screenshot"])
        self.assertEqual(len(plan["bundle_tree_sha256"]), 64)
        # discovery only: devicectl list devices
        for call in fake.calls:
            self.assertEqual(call[1:4], ["devicectl", "list", "devices"], call)

    def test_device_app_without_udid_is_refused_as_simulator_attempt(self):
        bundle = self.device_bundle()
        plan = self.plan(bundle, FakeXCrun(devicectl_devices=[device_entry()]))
        self.assertFalse(plan["admitted"])
        self.assertEqual(plan["unsupported_route_id"], ib.ROUTE_DEVICE_IPA_ON_SIMULATOR)

    def test_malformed_device_udid_refused(self):
        bundle = self.device_bundle()
        plan = self.plan(bundle, FakeXCrun(devicectl_devices=[device_entry()]),
                         device_udid="not-a-udid")
        self.assertFalse(plan["admitted"])
        self.assertIn("explicit device UDID", plan["reason"])

    def test_unpaired_device_refused(self):
        bundle = self.device_bundle()
        fake = FakeXCrun(devicectl_devices=[device_entry(pairing="unpaired")])
        plan = self.plan(bundle, fake, device_udid=DEVICE_UDID)
        self.assertFalse(plan["admitted"])
        self.assertIn("never pairs devices", plan["reason"])

    def test_disconnected_device_refused(self):
        bundle = self.device_bundle()
        fake = FakeXCrun(devicectl_devices=[device_entry(tunnel="disconnected")])
        plan = self.plan(bundle, fake, device_udid=DEVICE_UDID)
        self.assertFalse(plan["admitted"])
        self.assertIn("Developer Mode", plan["reason"])

    def test_unknown_device_refused(self):
        bundle = self.device_bundle()
        fake = FakeXCrun(devicectl_devices=[])
        plan = self.plan(bundle, fake, device_udid=DEVICE_UDID)
        self.assertFalse(plan["admitted"])
        self.assertIn("was not reported", plan["reason"])

    def test_missing_provisioning_profile_refused(self):
        bundle = self.device_bundle(provisioning=False)
        fake = FakeXCrun(devicectl_devices=[device_entry()])
        plan = self.plan(bundle, fake, device_udid=DEVICE_UDID)
        self.assertFalse(plan["admitted"])
        self.assertIn("embedded.mobileprovision", plan["reason"])

    def test_device_app_requires_arm64_slice(self):
        blob = build_thin(cpu=X86_64, cmds=[build_version_cmd(PLATFORM_IOS)])
        bundle = make_bundle(self.root, exe_bytes=blob, exe_name="ChimeraDevice",
                             supported_platforms=("iPhoneOS",), provisioning=True)
        fake = FakeXCrun(devicectl_devices=[device_entry()])
        plan = self.plan(bundle, fake, device_udid=DEVICE_UDID)
        self.assertFalse(plan["admitted"])
        self.assertIn("requires an arm64 device slice", plan["reason"])


# --------------------------------------------------------------------------- execution: simulator
class RunSimulatorTests(IosTestBase):
    def _plan(self, fake, **kwargs):
        bundle = self.simulator_bundle()
        kwargs.setdefault("expect_exit", True)
        plan = self.plan(bundle, fake, **kwargs)
        self.assertTrue(plan["admitted"], plan["reason"])
        return bundle, plan

    def test_run_requires_trust_input_true(self):
        fake = FakeXCrun()
        _, plan = self._plan(fake)
        with mock.patch.object(ib, "_invoke", fake):
            with self.assertRaises(ValueError):
                ib.run_ios(plan, 10)
            with self.assertRaises(ValueError):
                ib.run_ios(plan, 10, trust_input="yes")

    def test_run_refuses_non_macos_host(self):
        fake = FakeXCrun()
        _, plan = self._plan(fake)
        with mock.patch.object(ib, "_host_system", return_value="Linux"):
            with mock.patch.object(ib, "_invoke", fake):
                with self.assertRaises(ValueError) as ctx:
                    ib.run_ios(plan, 10, trust_input=True)
        self.assertIn("real macOS host", str(ctx.exception))

    def test_run_refuses_unadmitted_plan(self):
        bundle = self.device_bundle()
        plan = self.plan(bundle, FakeXCrun())
        self.assertFalse(plan["admitted"])
        with self.assertRaises(ValueError):
            ib.run_ios(plan, 10, trust_input=True)

    def test_console_success_marker_and_owned_shutdown(self):
        fake = FakeXCrun(launch=launch_returning(0, stdout="starting\nCHIMERA_IOS_SIM_OK\n"))
        _, plan = self._plan(fake, expect_marker="CHIMERA_IOS_SIM_OK")
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        self.assertTrue(obs["process_launched"])
        self.assertTrue(obs["guest_clean_exit"])
        self.assertTrue(obs["marker_found"])
        self.assertTrue(obs["observable_output_match"])
        self.assertTrue(obs["booted_by_chimera"])
        self.assertEqual(len(fake.matching("simctl", "boot")), 1)
        self.assertEqual(len(fake.matching("simctl", "bootstatus")), 1)
        self.assertEqual(len(fake.matching("simctl", "install")), 1)
        self.assertEqual(len(fake.matching("simctl", "launch")), 1)
        self.assertEqual(fake.matching("simctl", "launch")[0][2:5],
                         ["launch", "--console", UDID])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)
        self.assertEqual(fake.matching("simctl", "shutdown")[0][3], UDID)
        self.assertEqual(fake.matching("simctl", "uninstall"), [])

    def test_prebooted_simulator_never_booted_or_shut_down(self):
        fake = FakeXCrun(state="Booted",
                         launch=launch_returning(0, stdout="CHIMERA_IOS_SIM_OK\n"))
        _, plan = self._plan(fake, expect_marker="CHIMERA_IOS_SIM_OK")
        self.assertTrue(plan["already_booted"])
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        self.assertFalse(obs["booted_by_chimera"])
        self.assertEqual(fake.matching("simctl", "boot"), [])
        self.assertEqual(fake.matching("simctl", "bootstatus"), [])
        self.assertEqual(fake.matching("simctl", "shutdown"), [])
        self.assertEqual(len(fake.matching("simctl", "install")), 1)

    def test_failed_install_returns_rc_without_retry(self):
        fake = FakeXCrun(install_rc=1, launch=launch_returning(0, stdout="OK\n"))
        _, plan = self._plan(fake, uninstall_after=True)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 1)
        self.assertEqual(len(fake.matching("simctl", "install")), 1)
        self.assertEqual(fake.matching("simctl", "launch"), [])
        self.assertEqual(fake.matching("simctl", "uninstall"), [])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)

    def test_failed_boot_returns_rc_without_install_or_shutdown(self):
        fake = FakeXCrun(boot_rc=2)
        _, plan = self._plan(fake)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 2)
        self.assertEqual(fake.matching("simctl", "bootstatus"), [])
        self.assertEqual(fake.matching("simctl", "install"), [])
        self.assertEqual(fake.matching("simctl", "shutdown"), [])

    def test_failed_bootstatus_shuts_down_owned_device(self):
        fake = FakeXCrun(bootstatus_rc=3)
        _, plan = self._plan(fake)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 3)
        self.assertEqual(fake.matching("simctl", "install"), [])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)

    def test_install_timeout_returns_124(self):
        fake = FakeXCrun(install_timed_out=True)
        _, plan = self._plan(fake)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 124)
        self.assertEqual(fake.matching("simctl", "launch"), [])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)

    def test_launch_timeout_returns_124_without_retry(self):
        fake = FakeXCrun(launch=launch_returning(124, timed_out=True))
        _, plan = self._plan(fake)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 124)
        self.assertEqual(len(fake.matching("simctl", "launch")), 1)
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)

    def test_exhausted_deadline_returns_124_before_install(self):
        fake = FakeXCrun()
        _, plan = self._plan(fake)
        # Deterministic clock jump avoids depending on host monotonic() granularity.
        clock = iter([1000.0, 1030.0])
        with mock.patch.object(ib.time, "monotonic", side_effect=lambda: next(clock, 1030.0)):
            obs = self.run_detailed(plan, fake, timeout=1e-6)
        self.assertEqual(obs["exit_status"], 124)
        self.assertEqual(fake.matching("simctl", "install"), [])
        self.assertEqual(fake.matching("simctl", "shutdown"), [])

    def test_deadline_after_boot_reports_ownership_and_bounded_cleanup(self):
        fake = FakeXCrun()
        _, plan = self._plan(fake)
        timeouts = []

        def recording(argv, timeout, **kwargs):
            timeouts.append((argv[2], timeout))
            return fake(argv, timeout, **kwargs)

        clock = iter([1000.0, 1000.1, 1000.2, 1005.0, 1005.1])
        with mock.patch.object(ib, "_invoke", recording), \
             mock.patch.object(ib.time, "monotonic", side_effect=lambda: next(clock, 1005.1)):
            obs = ib.run_ios_detailed(plan, 1.0, trust_input=True)
        self.assertEqual(obs["exit_status"], 124)
        self.assertTrue(obs["booted_by_chimera"])
        self.assertEqual(fake.matching("simctl", "bootstatus"), [])
        self.assertEqual(fake.matching("simctl", "install"), [])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)
        self.assertEqual([t for action, t in timeouts if action == "shutdown"], [10.0])

    def test_invoke_timeout_reap_wait_is_capped(self):
        waits = []

        class _Proc:
            pid = 999999
            stdout = None
            stderr = None

            def wait(self, timeout=None):
                waits.append(timeout)
                if len(waits) == 1:
                    raise ib.subprocess.TimeoutExpired("xcrun", timeout)
                return 0

        with mock.patch.object(ib.subprocess, "Popen", return_value=_Proc()), \
             mock.patch.object(ib, "_terminate", return_value=None):
            result = ib._invoke(["xcrun", "simctl", "list"], 2.0)
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["returncode"], 124)
        self.assertEqual(waits, [2.0, 5.0])

    def test_uninstall_after_runs_before_shutdown(self):
        fake = FakeXCrun(launch=launch_returning(0, stdout="OK\n"))
        _, plan = self._plan(fake, uninstall_after=True)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        uninstall = fake.matching("simctl", "uninstall")
        self.assertEqual(len(uninstall), 1)
        self.assertEqual(uninstall[0][3:], [UDID, BUNDLE_ID])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)
        self.assertLess(fake.calls.index(uninstall[0]),
                        fake.calls.index(fake.matching("simctl", "shutdown")[0]))

    def test_launch_without_expect_exit_observes_logs_and_screenshot(self):
        fake = FakeXCrun(launch=launch_returning(0, stdout=f"{BUNDLE_ID}: 4242\n"))
        _, plan = self._plan(fake, expect_exit=False)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        self.assertTrue(obs["process_launched"])
        self.assertEqual(obs["process_identifier"], 4242)
        self.assertIsNone(obs["guest_clean_exit"])
        self.assertIsNone(obs["observable_output_match"])
        log_calls = fake.matching("simctl", "spawn")
        self.assertEqual(len(log_calls), 1)
        self.assertIn("log", log_calls[0])
        self.assertIn("show", log_calls[0])
        predicate = log_calls[0][log_calls[0].index("--predicate") + 1]
        self.assertEqual(predicate, 'processImagePath CONTAINS "ChimeraLab"')
        shot_calls = fake.matching("simctl", "io")
        self.assertEqual(len(shot_calls), 1)
        self.assertTrue(obs["screenshot"]["png"])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)

    def test_launch_failure_no_retry_no_capture(self):
        fake = FakeXCrun(launch=launch_returning(1, stderr="launch failed"))
        _, plan = self._plan(fake, expect_exit=False)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 1)
        self.assertEqual(len(fake.matching("simctl", "launch")), 1)
        self.assertEqual(fake.matching("simctl", "spawn"), [])
        self.assertEqual(fake.matching("simctl", "io"), [])
        self.assertEqual(len(fake.matching("simctl", "shutdown")), 1)

    def test_unsafe_executable_name_never_reaches_log_predicate(self):
        fake = FakeXCrun(launch=launch_returning(0, stdout=f"{BUNDLE_ID}: 7\n"))
        _, plan = self._plan(fake, expect_exit=False)
        plan["executable_name"] = 'Bad"Name OR true'
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        log_calls = fake.matching("simctl", "spawn")
        self.assertEqual(len(log_calls), 1)
        predicate = log_calls[0][log_calls[0].index("--predicate") + 1]
        self.assertEqual(predicate, 'processImagePath CONTAINS ""')

    def test_bundle_modified_after_plan_fails_closed(self):
        fake = FakeXCrun()
        bundle, plan = self._plan(fake)
        fake.calls.clear()
        (bundle / "injected.txt").write_text("tampered", encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            self.run_detailed(plan, fake)
        self.assertIn("changed since planning", str(ctx.exception))
        self.assertEqual(fake.matching("simctl", "install"), [])
        self.assertEqual(fake.calls, [])

    def test_ipa_modified_after_plan_fails_closed(self):
        bundle = self.simulator_bundle()
        ipa = make_ipa(self.root / "tamper.ipa", bundle)
        fake = FakeXCrun()
        plan = self.plan(ipa, fake, expect_exit=True)
        self.assertTrue(plan["admitted"], plan["reason"])
        fake.calls.clear()
        with ipa.open("ab") as handle:
            handle.write(b"tamper")
        with self.assertRaises(ValueError) as ctx:
            self.run_detailed(plan, fake)
        self.assertIn("sha256 changed", str(ctx.exception))
        self.assertEqual(fake.calls, [])

    def test_ipa_run_extracts_and_cleans_up_temp_dir(self):
        bundle = self.simulator_bundle()
        ipa = make_ipa(self.root / "run.ipa", bundle)
        fake = FakeXCrun(launch=launch_returning(0, stdout="CHIMERA_IOS_SIM_OK\n"))
        plan = self.plan(ipa, fake, expect_exit=True, expect_marker="CHIMERA_IOS_SIM_OK")
        self.assertTrue(plan["admitted"], plan["reason"])
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        install = fake.matching("simctl", "install")
        self.assertEqual(len(install), 1)
        installed_path = Path(install[0][-1])
        self.assertEqual(installed_path.name, "ChimeraLab.app")
        self.assertEqual(installed_path.parent.name, "Payload")
        self.assertNotEqual(installed_path, ipa)
        self.assertFalse(installed_path.exists())

    def test_xcrun_env_is_sanitized(self):
        with mock.patch.dict(os.environ, {
            "OPENAI_API_KEY": "secret-value",
            "SIMCTL_CHILD_INJECT": "1",
            "HOME": "/Users/chimera",
        }, clear=False):
            env = ib._xcrun_env()
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("SIMCTL_CHILD_INJECT", env)
        self.assertEqual(env.get("HOME"), "/Users/chimera")


# --------------------------------------------------------------------------- execution: device
class RunDeviceTests(IosTestBase):
    def _plan(self, fake, **kwargs):
        bundle = self.device_bundle()
        kwargs.setdefault("device_udid", DEVICE_UDID)
        plan = self.plan(bundle, fake, **kwargs)
        self.assertTrue(plan["admitted"], plan["reason"])
        return plan

    def test_device_run_success_marker_and_uninstall(self):
        fake = FakeXCrun(devicectl_devices=[device_entry()],
                         devicectl_launch=launch_returning(0, stdout="DEV_OK\n"))
        plan = self._plan(fake, expect_exit=True, expect_marker="DEV_OK", uninstall_after=True)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        self.assertTrue(obs["process_launched"])
        self.assertTrue(obs["guest_clean_exit"])
        self.assertTrue(obs["marker_found"])
        self.assertEqual(obs["process_identifier"], 777)
        install = fake.matching("devicectl", "device", "install")
        self.assertEqual(len(install), 1)
        launch = fake.matching("devicectl", "device", "process", "launch")
        self.assertEqual(len(launch), 1)
        self.assertIn("--console", launch[0])
        self.assertIn("--json-output", launch[0])
        uninstall = fake.matching("devicectl", "device", "uninstall")
        self.assertEqual(len(uninstall), 1)
        self.assertEqual(uninstall[0][-2:], [DEVICE_UDID, BUNDLE_ID])

    def test_device_launch_without_expect_exit_parses_pid(self):
        fake = FakeXCrun(devicectl_devices=[device_entry()])
        plan = self._plan(fake)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 0)
        self.assertEqual(obs["process_identifier"], 777)
        self.assertIsNone(obs["guest_clean_exit"])
        launch = fake.matching("devicectl", "device", "process", "launch")
        self.assertNotIn("--console", launch[0])

    def test_device_disconnected_at_run_refuses_before_install(self):
        fake = FakeXCrun(devicectl_devices=[device_entry()])
        plan = self._plan(fake, expect_exit=True)
        fake.devicectl_devices = [device_entry(tunnel="disconnected")]
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 1)
        self.assertFalse(obs["device_gate"]["ok"])
        self.assertEqual(fake.matching("devicectl", "device", "install"), [])
        self.assertEqual(fake.matching("devicectl", "device", "process"), [])

    def test_device_missing_at_run_refuses(self):
        fake = FakeXCrun(devicectl_devices=[device_entry()])
        plan = self._plan(fake, expect_exit=True)
        fake.devicectl_devices = []
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 1)
        self.assertEqual(fake.matching("devicectl", "device", "install"), [])

    def test_device_install_failure_no_retry_no_uninstall(self):
        fake = FakeXCrun(devicectl_devices=[device_entry()], devicectl_install_rc=1)
        plan = self._plan(fake, expect_exit=True, uninstall_after=True)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 1)
        self.assertEqual(len(fake.matching("devicectl", "device", "install")), 1)
        self.assertEqual(fake.matching("devicectl", "device", "process"), [])
        self.assertEqual(fake.matching("devicectl", "device", "uninstall"), [])

    def test_device_launch_timeout_returns_124(self):
        fake = FakeXCrun(devicectl_devices=[device_entry()],
                         devicectl_launch=launch_returning(124, timed_out=True))
        plan = self._plan(fake, expect_exit=True, uninstall_after=True)
        obs = self.run_detailed(plan, fake)
        self.assertEqual(obs["exit_status"], 124)
        self.assertEqual(len(fake.matching("devicectl", "device", "process", "launch")), 1)
        self.assertEqual(len(fake.matching("devicectl", "device", "uninstall")), 1)


# --------------------------------------------------------------------------- descriptors
class RouteDescriptorTests(IosTestBase):
    def test_all_routes_schema_valid(self):
        routes = ib.get_mesh_routes()
        self.assertEqual(len(routes), 9)
        for route in routes:
            self.assertEqual(validate_route_descriptor(route), [], route["route_id"])

    def test_expected_statuses_and_unsupported_ids(self):
        routes = {route["route_id"]: route for route in ib.get_mesh_routes()}
        self.assertEqual(routes[ib.ROUTE_SIMULATOR_ARM64]["base_status"],
                         "Implemented but unverified")
        self.assertEqual(routes[ib.ROUTE_SIMULATOR_X86_64]["base_status"],
                         "Implemented but unverified")
        self.assertEqual(routes[ib.ROUTE_DEVICE_ARM64]["base_status"], "Experimental")
        self.assertEqual(routes[ib.ROUTE_DEVICE_X86_64]["base_status"], "Experimental")
        unsupported = {rid for rid, route in routes.items() if route["base_status"] == "Unsupported"}
        self.assertEqual(unsupported, set(ib.UNSUPPORTED_ROUTE_IDS))
        for rid in ib.UNSUPPORTED_ROUTE_IDS:
            self.assertIsNone(routes[rid]["plan_func"])
            self.assertIsNone(routes[rid]["run_func"])

    def test_registry_collects_ios_provider(self):
        routes, providers, invalid, conflicts = collect_routes(("chimera.ios_backend",))
        self.assertTrue(providers["chimera.ios_backend"]["loaded"])
        self.assertEqual(providers["chimera.ios_backend"]["count"], 9)
        self.assertEqual(invalid, [])
        self.assertEqual(conflicts, [])
        ids = {route["route_id"] for route in routes}
        self.assertIn(ib.ROUTE_SIMULATOR_ARM64, ids)
        self.assertIn(ib.ROUTE_DEVICE_ARM64, ids)


if __name__ == "__main__":
    unittest.main()
