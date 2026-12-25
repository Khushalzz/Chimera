"""UNIT TESTS (mocked subprocess.run / probes) for Waydroid, physical ADB, routes.

Synthetic/mock tests never count as live Verified execution evidence.
"""
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chimera.android_local import get_mesh_routes, plan_android, run_android, UNSUPPORTED_ROUTE_IDS
from chimera.android_manifest import manifest_fields
from chimera.host import HostSpec
import xml.etree.ElementTree as ET

EXPECTED_ROUTE_KEYS = {
    "route_id", "track", "host_os", "host_arch", "guest_os", "guest_arch", "formats",
    "backend", "runtime", "base_status", "sandbox", "requires_trust", "dependencies",
    "graphics", "limitations", "module", "plan_func", "run_func",
}


def manifest_fields_fixture():
    root = ET.fromstring("""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.app">
      <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
      <application android:enabled="true">
      <activity android:name=".Main" android:exported="true">
        <intent-filter><action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/></intent-filter>
      </activity></application></manifest>""")
    return manifest_fields(root)


class WaydroidOptInTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="w2-wd-")
        self.addCleanup(self.tmp.cleanup)
        self.apk = Path(self.tmp.name) / "sample.apk"
        self.apk.write_bytes(b"PK\x03\x04 synthetic waydroid test apk")
        self.target = SimpleNamespace(path=str(self.apk), distro=None, native_abis=(),
                                      details={"manifest": manifest_fields_fixture()}, architectures=())
        self.host = HostSpec(os="Linux", isa="x86_64", kernel="6.8", page_size=4096, tools={}, wsl2=())

    def _plan(self, outputs, pm_rc_out=(1, ""), **kw):
        with patch("chimera.android_local._plan_adb_route", return_value=None), \
             patch("chimera.android_local._which", side_effect=lambda n, p: "/usr/bin/waydroid" if n == "waydroid" else None), \
             patch("chimera.android_local._binder_nodes", return_value=["/dev/binder"]), \
             patch("chimera.android_local._probe", side_effect=outputs), \
             patch("chimera.android_local._probe_rc", return_value=pm_rc_out):
            return plan_android(self.target, self.host, **kw)

    def test_waydroid_launch_existing_opt_in_without_allow_install(self):
        plan = self._plan(
            ["Session: RUNNING\nContainer: RUNNING", "34", "x86_64", "Name: App\npackageName: org.example.app"],
            pm_rc_out=(0, "package:/data/app/org.example.app/base.apk"),
            launch_existing=True,
        )
        self.assertEqual(plan["backend"], "waydroid")
        self.assertFalse(plan["install"])
        self.assertEqual(plan["waydroid_action"], "launch-existing")

        calls = []
        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            if cmd[1:2] == ["status"]:
                out = "Session: RUNNING\nContainer: RUNNING\n"
            elif "pm" in cmd:
                out = "package:/data/app/org.example.app/base.apk\n"
            else:
                out = "Launched\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")

        with patch("chimera.android_local.subprocess.run", side_effect=fake_run):
            rc = run_android(plan, 30, trust_input=True, allow_install=False)
        self.assertEqual(rc, 0)
        self.assertFalse(any("install" in c for cmd in calls for c in cmd))
        self.assertTrue(any(cmd[1:4] == ["app", "launch", "org.example.app"] for cmd in calls))

    def test_waydroid_fresh_install_requires_allow_install_at_run(self):
        plan = self._plan(
            ["Session: RUNNING\nContainer: RUNNING", "34", "x86_64", "Name: Other\npackageName: org.other"],
            pm_rc_out=(1, ""), allow_install=True,
        )
        self.assertEqual(plan["backend"], "waydroid")
        self.assertTrue(plan["install"])
        self.assertIn("non-atomic", plan["reason"].lower())

        with patch("chimera.android_local._wd_exec", return_value=(0, "", False)) as ex:
            rc = run_android(plan, 30, trust_input=True, allow_install=False)
        self.assertNotEqual(rc, 0)
        # Only status + pm path may run; never `app install` or `app launch`.
        for c in ex.call_args_list:
            self.assertNotEqual(c.args[0][1:3], ["app", "install"])
            self.assertNotEqual(c.args[0][1:3], ["app", "launch"])

    def test_waydroid_install_success_flow_and_timeout_no_retry(self):
        plan = self._plan(
            ["Session: RUNNING\nContainer: RUNNING", "34", "x86_64", "Name: Other\npackageName: org.other"],
            pm_rc_out=(1, ""), allow_install=True,
        )
        seq = [
            (0, "Session: RUNNING\nContainer: RUNNING", False),  # status
            (1, "", False),   # initial pm path -> absent
            (1, "", False),   # pre-install race recheck -> absent
            (0, "Success", False),  # waydroid app install
            (0, "package:/data/app/base.apk", False),  # verify pm path
            (0, "ok", False),  # waydroid app launch
        ]
        with patch("chimera.android_local._wd_exec", side_effect=seq) as ex:
            rc = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc, 0)
        self.assertTrue(plan["execution_report"]["installed"])
        install_calls = [c.args[0] for c in ex.call_args_list if c.args[0][1:3] == ["app", "install"]]
        self.assertEqual(len(install_calls), 1)
        self.assertEqual(install_calls[0][3], str(Path(self.apk).absolute()))

        timeout_seq = [(0, "Session: RUNNING\nContainer: RUNNING", False), (1, "", False), (1, "", False), (124, "", True)]
        with patch("chimera.android_local._wd_exec", side_effect=timeout_seq) as ex2:
            rc_t = run_android(plan, 30, trust_input=True, allow_install=True)
        self.assertEqual(rc_t, 124)
        self.assertTrue(plan["execution_report"]["timed_out"])
        self.assertEqual(len(ex2.call_args_list), 4)  # stopped immediately, never retried

    def test_waydroid_race_protection_refuses_concurrent_package_appearance(self):
        plan = self._plan(
            ["Session: RUNNING\nContainer: RUNNING", "34", "x86_64", "Name: Other\npackageName: org.other"],
            pm_rc_out=(1, ""), allow_install=True,
        )
        seq = [
            (0, "Session: RUNNING\nContainer: RUNNING", False),  # status
            (1, "", False),  # initial pm path absent
            (0, "package:/data/app/base.apk", False),  # race recheck: someone installed it!
        ]
        with patch("chimera.android_local._wd_exec", side_effect=seq) as ex:
            rc = run_android(plan, 30, trust_input=True, allow_install=True, allow_replace=False)
        self.assertEqual(rc, 1)
        self.assertFalse(any(c.args[0][1:3] == ["app", "install"] for c in ex.call_args_list))
        self.assertEqual(plan["execution_report"]["action"], "race-package-appeared")


class PhysicalDeviceAndMeshTests(unittest.TestCase):
    def test_physical_device_backend_and_kind(self):
        from tests.test_phase2_w2_android_adb import BaseAdbTest, FakeAdb
        t = BaseAdbTest("run")
        t.setUp()
        self.addCleanup(t.tearDown)
        t.apk.write_bytes(b"PK\x03\x04 physical device test bytes")
        import hashlib
        t.apk_sha = hashlib.sha256(t.apk.read_bytes()).hexdigest()
        fake = FakeAdb(devices=(("R58M12ABC34", "device"),), qemu="", abilist="arm64-v8a",
                       installed=("org.example.app",))
        fake.sha256_value = t.apk_sha
        plan = t.run_fake(fake, target=t.target(native_abis=("arm64-v8a",)), host=HostSpec(
            os="Linux", isa="x86_64", kernel="6.8", page_size=4096, tools={}, wsl2=()))
        self.assertEqual(plan["backend"], "android-adb")
        self.assertEqual(plan["device_kind"], "physical")
        plan["artifacts_dir"] = str(Path(t.tmp.name) / "phys-art")
        with patch("chimera.android_adb.subprocess.run", side_effect=fake):
            rc = run_android(plan, 30, trust_input=True, allow_install=False)
        self.assertEqual(rc, 0)
        self.assertEqual(plan["execution_report"]["device_kind"], "physical")
        self.assertEqual(plan["execution_report"]["device_serial"], "R58M12ABC34")

    def test_get_mesh_routes_schema_and_unsupported(self):
        routes = get_mesh_routes()
        self.assertIsInstance(routes, list)
        self.assertGreaterEqual(len(routes), 8)
        ids = [r["route_id"] for r in routes]
        self.assertEqual(len(ids), len(set(ids)))
        for r in routes:
            self.assertEqual(set(r.keys()), EXPECTED_ROUTE_KEYS)
            self.assertNotRegex(r["route_id"], r"\s")
            self.assertEqual(r["track"], 2)
            self.assertIn(r["base_status"], ("Implemented but unverified", "Experimental", "Unsupported"))
            self.assertIs(r["requires_trust"], True)
            self.assertIn(r["sandbox"], ("none", "bwrap"))
            self.assertEqual(r["guest_os"], "android")
            self.assertIsInstance(r["formats"], list)
            self.assertIsInstance(r["host_arch"], list)
            self.assertIsInstance(r["guest_arch"], list)
            self.assertIsInstance(r["limitations"], list)
        self.assertNotIn("Verified", {r["base_status"] for r in routes})
        ids_set = set(ids)
        for uid in UNSUPPORTED_ROUTE_IDS:
            self.assertIn(uid, ids_set)
        unsupported = [r for r in routes if r["base_status"] == "Unsupported"]
        self.assertTrue(unsupported)
        for r in unsupported:
            self.assertIsNone(r["plan_func"])
            self.assertIsNone(r["run_func"])
        blob = json.dumps(routes)
        self.assertIn("android-emulator", blob)
        self.assertIn("android-adb", blob)
        self.assertIn("waydroid", blob)
        self.assertIn("atl", blob)

    def test_router_compatible_android_plan_fields(self):
        # router.py calls Candidate(**candidate) and ExecutionPlan(android=..., command=tuple(...)).
        from chimera.router import Candidate, ExecutionPlan
        from tests.test_phase2_w2_android_adb import BaseAdbTest, FakeAdb, ADB_FAKE
        t = BaseAdbTest("run")
        t.setUp()
        self.addCleanup(t.tearDown)
        target = t.target()
        host = HostSpec(os="Windows", isa="x86_64", kernel="10.0", page_size=4096, tools={}, wsl2=())
        fake = FakeAdb()
        with patch("chimera.android_adb.find_adb", return_value=ADB_FAKE), \
             patch("chimera.android_adb.subprocess.run", side_effect=fake):
            android = plan_android(target, host)
        cands = tuple(Candidate(**c) for c in android["candidates"])
        ep = ExecutionPlan(target, host, android["backend"],
                           tuple(android["command"]) if android["command"] else None,
                           android["reason"], cands, android=android)
        d = ep.to_dict()
        self.assertTrue(d["admitted"])
        self.assertEqual(d["backend"], "android-emulator")
        self.assertTrue(d["android"]["command"])
        d["target"] = {}  # SimpleNamespace test double is replaced by real TargetSpec in router
        json.dumps(d)


if __name__ == "__main__":
    unittest.main()
