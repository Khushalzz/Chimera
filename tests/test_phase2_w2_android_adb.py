"""UNIT TESTS (mocked subprocess.run) for Track 2 ADB + Android Emulator adapter.

All execution evidence here is synthetic/mocked and never counts as Verified.
"""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from chimera.android_adb import (
    MAX_LOGCAT_BYTES, MAX_SCREENSHOT_BYTES, PNG_MAGIC, _adb_env, shell_cmd,
    validate_serial,
)
from chimera.android_local import get_mesh_routes, plan_android, run_android, UNSUPPORTED_ROUTE_IDS
from chimera.android_manifest import NS, manifest_fields, read_manifest
from chimera.host import HostSpec

ADB_FAKE = "fake-adb"


def make_manifest(**kw):
    m = dict(
        package="org.example.app", min_sdk=21, target_sdk=34, max_sdk=None,
        requires_splits=False, required_features=[], required_libraries=[],
        launchers=["org.example.app.Main"], test_only=False,
        source="unit-test manifest",
    )
    m.update(kw)
    return m


def make_host(os_name="Windows", isa="x86_64"):
    return HostSpec(os=os_name, isa=isa, kernel="test-kernel", page_size=4096,
                    tools={}, wsl2=(), translated_process=None)


class FakeAdb:
    """Synthetic ADB server model; handles quoted `adb shell` strings via shlex."""

    def __init__(self, devices=(("emulator-5554", "device"),), sdk="34",
                 abilist="x86_64", boot="1", qemu="1", installed=(), install_rc=0,
                 install_out="Performing Streamed Install\nSuccess\n",
                 am_rc=0, am_out="Starting: Intent { cmp=org.example.app/.Main }\nStatus: ok\nActivity: org.example.app/.Main\nComplete\n",
                 logcat="I/ChimeraLab: CHIMERA_ANDROID_OK sdk=34 abi=x86_64\n",
                 screenshot=None, aapt_out=None):
        self.devices = list(devices)
        self.sdk = sdk
        self.abilist = abilist
        self.boot = boot
        self.qemu = qemu
        self.installed = set(installed)
        self.install_rc = install_rc
        self.install_out = install_out
        self.am_rc = am_rc
        self.am_out = am_out
        self.logcat = logcat
        self.screenshot = screenshot if screenshot is not None else (PNG_MAGIC + b"\x00" * 64)
        self.aapt_out = aapt_out
        self.install_timeout = False
        self.am_timeout = False
        self.sha256_value = None
        self.sha256_rc = 0
        self.calls = []
        self.install_calls = []
        self.am_calls = []

    def __call__(self, cmd, *args, **kwargs):
        cmd = list(cmd)
        timeout = kwargs.get("timeout")
        self.calls.append(cmd)
        if "aapt" in os.path.basename(str(cmd[0])).lower() and self.aapt_out is not None:
            return subprocess.CompletedProcess(cmd, 0, self.aapt_out.encode(), b"")
        rest = cmd[3:] if len(cmd) > 1 and cmd[1] == "-s" else cmd[1:]
        serial = cmd[2] if len(cmd) > 1 and cmd[1] == "-s" else None

        def cp(rc, out="", err=""):
            return subprocess.CompletedProcess(cmd, rc, out.encode("utf-8") if isinstance(out, str) else out,
                                               err.encode("utf-8") if isinstance(err, str) else err)

        if rest[:2] == ["devices", "-l"]:
            lines = "".join(f"{s}\t{st} model:Fake\n" for s, st in self.devices)
            return cp(0, "List of devices attached\n" + lines)
        if rest[:1] == ["version"]:
            return cp(0, "Android Debug Bridge version 1.0.41\nVersion 37.0.1\n")
        if rest[:1] == ["get-state"]:
            st = next((s for se, s in self.devices if se == serial), "device")
            return cp(0, st + "\n")
        if rest[:1] == ["install"]:
            self.install_calls.append(cmd)
            if self.install_timeout:
                raise subprocess.TimeoutExpired(cmd, timeout)
            if self.install_rc == 0:
                # package name derived from test setup via self.next_pkg
                self.installed.add(getattr(self, "pkg", "org.example.app"))
            return cp(self.install_rc, self.install_out, self.install_out if self.install_rc else "")
        if rest[:1] == ["logcat"]:
            return cp(0, self.logcat)
        if rest[:2] == ["exec-out", "screencap"]:
            return cp(0, self.screenshot)
        if rest[:1] == ["shell"]:
            tokens = shlex.split(rest[1])
            if tokens[:1] == ["getprop"]:
                name = tokens[1]
                val = {"sys.boot_completed": self.boot, "ro.build.version.sdk": self.sdk,
                       "ro.product.cpu.abilist": self.abilist, "ro.product.cpu.abi": self.abilist.split(",")[0],
                       "ro.kernel.qemu": self.qemu}.get(name, "")
                return cp(0, val + "\n")
            if tokens[:2] == ["pm", "path"]:
                pkg = tokens[2]
                if pkg in self.installed:
                    return cp(0, f"package:/data/app/~~xyz==/{pkg}/base.apk\n")
                return cp(1, "")
            if tokens[:1] == ["sha256sum"]:
                if self.sha256_rc != 0:
                    return cp(self.sha256_rc, "", "Permission denied")
                val = self.sha256_value or (hashlib.sha256(b"other-build").hexdigest())
                return cp(0, f"{val}  {tokens[1]}\n")
            if tokens[:2] == ["am", "start"]:
                self.am_calls.append((cmd, tokens))
                if self.am_timeout:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                return cp(self.am_rc, self.am_out)
        return cp(1, "", f"unexpected command: {cmd}")


class BaseAdbTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="w2-test-")
        self.addCleanup(self.tmp.cleanup)
        self.apk = Path(self.tmp.name) / "app with spaces.apk"
        self.apk.write_bytes(b"PK\x03\x04 fake standalone apk content for hashing")
        self.apk_sha = hashlib.sha256(self.apk.read_bytes()).hexdigest()
        self.artifacts = Path(self.tmp.name) / "artifacts"

    def target(self, native_abis=(), manifest=None):
        return SimpleNamespace(path=str(self.apk), distro=None, native_abis=tuple(native_abis),
                               details={"manifest": manifest or make_manifest()},
                               architectures=("aarch64",) if native_abis else ())

    def run_fake(self, fake, target=None, host=None, **plan_kw):
        target = target or self.target()
        host = host or make_host("Windows", "x86_64")
        with patch("chimera.android_adb.find_adb", return_value=ADB_FAKE), \
             patch("chimera.android_adb.find_emulator", return_value=None), \
             patch("chimera.android_adb.subprocess.run", side_effect=fake):
            plan = plan_android(target, host, **plan_kw)
        return plan


class ManifestAndSerialTests(BaseAdbTest):
    def test_manifest_parser_missing_message(self):
        import zipfile
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        with patch.dict(sys.modules, {"pyaxmlparser": None, "pyaxmlparser.axmlprinter": None}), \
             patch("chimera.android_manifest.classify_binary", return_value=SimpleNamespace(format="APK")):
            with self.assertRaises(ValueError) as ctx:
                read_manifest(self.apk)
        msg = str(ctx.exception)
        self.assertIn('pip install -e ".[android]"', msg)
        self.assertNotIn("requirements-android.txt", msg)

    def test_manifest_fields_elementtree_without_pyaxmlparser(self):
        root = ET.fromstring(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.app">'
            '<uses-sdk android:minSdkVersion="23"/><application>'
            '<activity android:name=".Main" android:exported="true"><intent-filter>'
            '<action android:name="android.intent.action.MAIN"/>'
            '<category android:name="android.intent.category.LAUNCHER"/>'
            '</intent-filter></activity></application></manifest>')
        m = manifest_fields(root)
        self.assertEqual(m["min_sdk"], 23)
        self.assertEqual(m["launchers"], ["org.example.app.Main"])

    def test_serial_validation_and_network_refusal(self):
        self.assertEqual(validate_serial("emulator-5554"), "emulator-5554")
        for bad in ("", "-s", "ser ial", "ser;id", "$(id)", "a\nb"):
            with self.assertRaises(ValueError):
                validate_serial(bad)
        with self.assertRaisesRegex(ValueError, "remote network ADB endpoints not admitted"):
            validate_serial("192.168.1.5:5555")
        fake = FakeAdb()
        plan = self.run_fake(fake, device_serial="remote.example.com:5555")
        self.assertIsNone(plan["backend"])
        self.assertIn("remote network ADB endpoints not admitted", plan["reason"])
        self.assertFalse(fake.calls, "no adb connection attempted for network serial")

    def test_remote_shell_quoting_and_env_sanitization(self):
        argv = shell_cmd(ADB_FAKE, "emulator-5554", "am", "start", "-n", "pkg/act; id")
        self.assertEqual(argv[:4], [ADB_FAKE, "-s", "emulator-5554", "shell"])
        self.assertEqual(shlex.split(argv[4]), ["am", "start", "-n", "pkg/act; id"])
        with patch.dict(os.environ, {"ADB_SERVER_SOCKET": "tcp:evil.invalid:5037"}):
            env = _adb_env()
        self.assertNotIn("ADB_SERVER_SOCKET", env)


class AdbPlanGateTests(BaseAdbTest):
    def test_admitted_across_windows_linux_darwin_dex_only(self):
        for os_name, isa, abilist in (
            ("Windows", "x86_64", "x86_64"),
            ("Linux", "x86_64", "x86_64"),
            ("Darwin", "aarch64", "arm64-v8a"),
            ("Darwin", "x86_64", "x86_64,x86"),
        ):
            fake = FakeAdb(abilist=abilist)
            plan = self.run_fake(fake, target=self.target(native_abis=()), host=make_host(os_name, isa))
            self.assertEqual(plan["backend"], "android-emulator", (os_name, plan.get("reason")))
            self.assertTrue(plan["admitted"])
            self.assertTrue(plan["command"])
            self.assertEqual(plan["device_serial"], "emulator-5554")
            self.assertEqual(plan["device_kind"], "emulator")

    def test_device_states_offline_unauthorized_bootloader_refused(self):
        for st in ("offline", "unauthorized", "bootloader", "recovery"):
            fake = FakeAdb(devices=(("emulator-5554", st),))
            plan = self.run_fake(fake)
            self.assertIsNone(plan["backend"], st)
            self.assertIn(st, plan["reason"])
            self.assertEqual(fake.install_calls, [])
            self.assertEqual(fake.am_calls, [])

    def test_boot_incomplete_and_get_state_offline_refused(self):
        plan = self.run_fake(FakeAdb(boot="0"))
        self.assertIsNone(plan["backend"])
        self.assertIn("sys.boot_completed", plan["reason"])
        fake = FakeAdb(devices=(("emulator-5554", "device"),))
        fake_orig = fake.__call__
        def wrapper(cmd, *a, **kw):
            if cmd[3:] == ["get-state"]:
                return subprocess.CompletedProcess(cmd, 0, b"offline\n", b"")
            return fake_orig(cmd, *a, **kw)
        with patch("chimera.android_adb.find_adb", return_value=ADB_FAKE), \
             patch("chimera.android_adb.subprocess.run", side_effect=wrapper):
            plan = plan_android(self.target(), make_host())
        self.assertIsNone(plan["backend"])
        self.assertIn("offline", plan["reason"])

    def test_multiple_ready_devices_require_explicit_serial(self):
        fake = FakeAdb(devices=(("emulator-5554", "device"), ("emulator-5556", "device")))
        plan = self.run_fake(fake)
        self.assertIsNone(plan["backend"])
        self.assertIn("multiple ready ADB devices", plan["reason"])
        plan2 = self.run_fake(FakeAdb(devices=(("emulator-5554", "device"), ("emulator-5556", "device"))),
                              device_serial="emulator-5556")
        self.assertEqual(plan2["backend"], "android-emulator")
        self.assertEqual(plan2["device_serial"], "emulator-5556")

    def test_network_device_in_list_not_auto_selected(self):
        fake = FakeAdb(devices=(("192.168.1.99:5555", "device"),))
        plan = self.run_fake(fake)
        self.assertIsNone(plan["backend"])
        self.assertIn("remote network ADB endpoints not admitted", plan["reason"])

    def test_abi_mismatch_arm_only_on_x86_refused(self):
        fake = FakeAdb(abilist="x86_64")
        plan = self.run_fake(fake, target=self.target(native_abis=("arm64-v8a",)))
        self.assertIsNone(plan["backend"])
        self.assertIn("native ABI mismatch", plan["reason"])
        self.assertIn("without verified native bridge", plan["reason"])
        # arm64 APK on arm64 emulator works
        plan_ok = self.run_fake(FakeAdb(abilist="arm64-v8a"), target=self.target(native_abis=("arm64-v8a",)))
        self.assertEqual(plan_ok["backend"], "android-emulator")

    def test_sdk_and_manifest_gates(self):
        plan = self.run_fake(FakeAdb(sdk="24"), target=self.target(manifest=make_manifest(min_sdk=28)))
        self.assertIsNone(plan["backend"])
        self.assertIn("SDK", plan["reason"])
        for m in (make_manifest(requires_splits=True), make_manifest(test_only=True),
                  make_manifest(launchers=[])):
            p = self.run_fake(FakeAdb(), target=self.target(manifest=m))
            self.assertIsNone(p["backend"])

    def test_aapt2_fallback_and_fail_closed_without_tools(self):
        aapt_badging = (
            "package: name='org.example.app' versionCode='1' versionName='1.0'\n"
            "sdkVersion:'23'\ntargetSdkVersion:'34'\n"
            "launchable-activity: name='org.example.app.Main' label='' icon=''\n"
        )
        target = SimpleNamespace(path=str(self.apk), distro=None, native_abis=(), details={}, architectures=())
        fake = FakeAdb(aapt_out=aapt_badging)
        with patch("chimera.android_adb.find_adb", return_value=ADB_FAKE), \
             patch("chimera.android_adb.read_manifest", side_effect=ValueError('APK manifest parser unavailable; install with pip install -e ".[android]"')), \
             patch("chimera.android_adb.find_build_tool", side_effect=lambda n: "/fake/aapt2" if n == "aapt2" else None), \
             patch("chimera.android_adb.subprocess.run", side_effect=fake):
            plan = plan_android(target, make_host())
        self.assertEqual(plan["backend"], "android-emulator")
        self.assertEqual(plan["package"], "org.example.app")
        self.assertEqual(plan["device_sdk"], 34)
        self.assertIn("aapt", plan["manifest"]["source"])

        with patch("chimera.android_adb.find_adb", return_value=ADB_FAKE), \
             patch("chimera.android_adb.read_manifest", side_effect=ValueError("APK manifest parser unavailable")), \
             patch("chimera.android_adb.find_build_tool", return_value=None), \
             patch("chimera.android_adb.subprocess.run", side_effect=FakeAdb()):
            closed = plan_android(target, make_host())
        self.assertIsNone(closed["backend"])
        self.assertIn('pip install -e ".[android]"', closed["reason"])
        self.assertIn("aapt2", closed["reason"])


class AdbRunSafetyTests(BaseAdbTest):
    def test_requires_trust_input(self):
        fake = FakeAdb()
        plan = self.run_fake(fake)
        with self.assertRaisesRegex(ValueError, "trust-input"):
            run_android(plan, 30, trust_input=False, allow_install=True)
        self.assertEqual(fake.install_calls, [])
        self.assertEqual(fake.am_calls, [])

    def test_fresh_install_and_launch_full_diagnostics(self):
        fake = FakeAdb()
        plan = self.run_fake(fake)
        plan["artifacts_dir"] = str(self.artifacts)
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc, 0, plan.get("execution_report"))
        self.assertEqual(len(fake.install_calls), 1)
        icmd = fake.install_calls[0]
        self.assertNotIn("-r", icmd)
        self.assertEqual(icmd[-1], str(self.apk))  # space-containing APK path passed as argv item
        self.assertEqual(len(fake.am_calls), 1)
        self.assertEqual(fake.am_calls[0][1], ["am", "start", "-W", "-n", "org.example.app/org.example.app.Main"])
        rep = plan["execution_report"]
        self.assertTrue(rep["installed"])
        self.assertEqual(rep["action"], "installed-and-launched")
        self.assertEqual(rep["observable_marker"], "CHIMERA_ANDROID_OK sdk=34 abi=x86_64")
        self.assertTrue(Path(rep["report_path"]).is_file())
        loaded = json.loads(Path(rep["report_path"]).read_text(encoding="utf-8"))
        self.assertEqual(loaded["package"], "org.example.app")
        self.assertTrue(Path(rep["screenshot_path"]).read_bytes().startswith(PNG_MAGIC))

    def test_fresh_install_without_allow_install_fails_cleanly(self):
        fake = FakeAdb()
        plan = self.run_fake(fake)
        plan["artifacts_dir"] = str(self.artifacts)
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=False)
        self.assertNotEqual(rc, 0)
        self.assertEqual(fake.install_calls, [])
        self.assertEqual(fake.am_calls, [])
        self.assertIn("--allow-install", plan["execution_report"]["reason"])
        # Non-install plan refuses install even if allow_install passed later
        fake2 = FakeAdb()
        plan2 = self.run_fake(fake2, install=False)
        plan2["artifacts_dir"] = str(self.artifacts / "ni")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake2):
            rc2 = run_android(plan2, 30, trust_input=True, allow_install=True)
        self.assertNotEqual(rc2, 0)
        self.assertEqual(fake2.install_calls, [])

    def test_non_install_launch_existing_with_allow_install_false(self):
        fake = FakeAdb(installed=("org.example.app",))
        fake.sha256_value = self.apk_sha
        plan = self.run_fake(fake, install=False)
        plan["artifacts_dir"] = str(self.artifacts)
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=False)
        self.assertEqual(rc, 0)
        self.assertEqual(fake.install_calls, [])
        self.assertEqual(len(fake.am_calls), 1)
        self.assertEqual(plan["execution_report"]["installed_hash_match"], True)
        self.assertEqual(plan["execution_report"]["action"], "launch-existing")

    def test_existing_package_never_replaced_without_allow_replace(self):
        # Different installed hash: refuse to launch unrelated build or replace
        fake = FakeAdb(installed=("org.example.app",))
        fake.sha256_value = "f" * 64
        plan = self.run_fake(fake)
        plan["artifacts_dir"] = str(self.artifacts)
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=True, allow_replace=False)
        self.assertNotEqual(rc, 0)
        self.assertEqual(fake.install_calls, [])
        self.assertEqual(fake.am_calls, [])

        # Matching hash + allow_install=True without allow_replace: still NO reinstall
        fake2 = FakeAdb(installed=("org.example.app",))
        fake2.sha256_value = self.apk_sha
        plan2 = self.run_fake(fake2)
        plan2["artifacts_dir"] = str(self.artifacts / "m")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake2):
            rc2 = run_android(plan2, 30, trust_input=True, allow_install=True, allow_replace=False)
        self.assertEqual(rc2, 0)
        self.assertEqual(fake2.install_calls, [])
        self.assertEqual(len(fake2.am_calls), 1)

    def test_explicit_replace_requires_both_flags(self):
        fake = FakeAdb(installed=("org.example.app",))
        fake.sha256_value = "e" * 64
        plan = self.run_fake(fake)
        plan["artifacts_dir"] = str(self.artifacts)
        # allow_replace alone (without allow_install) does not install
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc0 = run_android(plan, 30, trust_input=True, allow_install=False, allow_replace=True)
        self.assertEqual(fake.install_calls, [])
        # both flags -> -r allowed once
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=True, allow_replace=True)
        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.install_calls), 1)
        self.assertIn("-r", fake.install_calls[0])
        self.assertNotEqual(rc0, 0)  # hash mismatch blocks non-install launch

    def test_install_failures_no_retry_no_launch_and_clear_reasons(self):
        cases = {
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE": "signature",
            "INSTALL_FAILED_OLDER_SDK": "SDK",
            "INSTALL_FAILED_NO_MATCHING_ABIS": "ABI",
            "INSTALL_FAILED_VERSION_DOWNGRADE": "downgrade",
        }
        for code, word in cases.items():
            fake = FakeAdb(install_rc=1, install_out=f"Performing Streamed Install\nFailure [{code}]\n")
            plan = self.run_fake(fake)
            plan["artifacts_dir"] = str(self.artifacts / code)
            with patch("chimera.android_adb.subprocess.run", side_effect=fake):
                rc = run_android(plan, 30, trust_input=True, allow_install=True)
            self.assertNotEqual(rc, 0)
            self.assertEqual(len(fake.install_calls), 1, code)
            self.assertNotIn("-r", fake.install_calls[0])
            self.assertNotIn("-d", fake.install_calls[0])
            self.assertEqual(fake.am_calls, [], code)
            self.assertIn(word, plan["execution_report"]["reason"])

    def test_launch_error_and_timeout_124_without_relaunch(self):
        fake = FakeAdb(am_rc=0, am_out="Error type 3\nError: Activity class {org.example.app/org.example.app.Main} does not exist.\n")
        plan = self.run_fake(fake)
        plan["artifacts_dir"] = str(self.artifacts / "err")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertNotEqual(rc, 0)
        self.assertEqual(len(fake.am_calls), 1)
        self.assertFalse(plan["execution_report"]["launch"]["status_ok"])

        fake_t = FakeAdb()
        fake_t.am_timeout = True
        plan_t = self.run_fake(fake_t)
        plan_t["artifacts_dir"] = str(self.artifacts / "to")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake_t):
            rc_t = run_android(plan_t, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc_t, 124)
        self.assertEqual(len(fake_t.am_calls), 1)
        self.assertTrue(plan_t["execution_report"]["timed_out"])
        self.assertTrue(plan_t["execution_report"]["launch"]["error"])

    def test_install_timeout_124_without_retry(self):
        fake = FakeAdb()
        fake.install_timeout = True
        plan = self.run_fake(fake)
        plan["artifacts_dir"] = str(self.artifacts / "ito")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc, 124)
        self.assertEqual(len(fake.install_calls), 1)
        self.assertEqual(fake.am_calls, [])
        self.assertTrue(plan["execution_report"]["timed_out"])

    def test_logcat_bounds_redaction_and_crash_detection(self):
        huge_prefix = "D/Noise: " + ("x" * 1000 + "\n") * 400  # ~400 KiB
        logcat = (
            "D/Auth: Authorization: Bearer supersecretvalue123\n"
            + huge_prefix
            + "E/AndroidRuntime: FATAL EXCEPTION: main\n"
            + "E/AndroidRuntime: Process: org.example.app, PID: 4242\n"
            + "E/AndroidRuntime: java.lang.RuntimeException: boom\n"
        )
        fake = FakeAdb(logcat=logcat)
        fake.sha256_value = self.apk_sha
        plan = self.run_fake(fake, target=self.target())
        plan["artifacts_dir"] = str(self.artifacts / "logcat")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc, 1, "crash in logcat overrides am start Status: ok")
        rep = plan["execution_report"]
        self.assertTrue(rep["crash_detected"])
        saved = Path(rep["logcat_path"]).read_bytes()
        self.assertLessEqual(len(saved), MAX_LOGCAT_BYTES)
        self.assertNotIn(b"supersecretvalue123", saved)
        self.assertIn(b"FATAL EXCEPTION", saved)

    def test_screenshot_validation_bounds_and_exclusive_creation(self):
        bad_png = FakeAdb(screenshot=b"NOTAPNG" * 10)
        plan = self.run_fake(bad_png)
        self.artifacts.mkdir(parents=True, exist_ok=True)
        keep_log = self.artifacts / "logcat.txt"
        keep_shot = self.artifacts / "screenshot.png"
        keep_log.write_bytes(b"KEEP_LOG")
        keep_shot.write_bytes(b"KEEP_SHOT")
        plan["artifacts_dir"] = str(self.artifacts)
        with patch("chimera.android_adb.subprocess.run", side_effect=bad_png):
            rc = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc, 0)
        self.assertIsNone(plan["execution_report"]["screenshot_path"])
        self.assertEqual(keep_log.read_bytes(), b"KEEP_LOG")
        self.assertEqual(keep_shot.read_bytes(), b"KEEP_SHOT")
        self.assertTrue((self.artifacts / "logcat-1.txt").is_file())

        big_png = FakeAdb(screenshot=PNG_MAGIC + b"0" * (MAX_SCREENSHOT_BYTES + 64))
        plan2 = self.run_fake(big_png)
        plan2["artifacts_dir"] = str(self.artifacts / "big")
        with patch("chimera.android_adb.subprocess.run", side_effect=big_png):
            run_android(plan2, 30, trust_input=True, allow_install=True)
        self.assertIsNone(plan2["execution_report"]["screenshot_path"])
        self.assertIn("32 MiB", plan2["execution_report"]["screenshot_error"])

    def test_apk_tamper_and_serial_injection_at_run(self):
        fake = FakeAdb()
        plan = self.run_fake(fake)
        self.apk.write_bytes(b"tampered apk bytes")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            with self.assertRaisesRegex(ValueError, "changed since preflight"):
                run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(fake.install_calls, [])
        self.apk.write_bytes(b"PK\x03\x04 fake standalone apk content for hashing")
        plan["device_serial"] = "evil; reboot"
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            with self.assertRaises(ValueError):
                run_android(plan, 30, trust_input=True, allow_install=True)


if __name__ == "__main__":
    unittest.main()
