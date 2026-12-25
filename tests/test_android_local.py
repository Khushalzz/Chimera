import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from chimera.android_manifest import manifest_fields, NS
from chimera.android_local import _abi_gate, _check_manifest, _sdk_gate, plan_android, run_android


def manifest(extra="", dependency="", launcher_extra=""):
    return ET.fromstring(f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="org.example.app" {extra}>
      <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="35"/>
      {dependency}
      <application android:enabled="true">
      <activity android:name=".Main" android:exported="true" {launcher_extra}>
        <intent-filter><action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/></intent-filter>
      </activity></application></manifest>""")


class AndroidLocalTests(unittest.TestCase):
    def test_manifest_metadata(self):
        result = manifest_fields(manifest(dependency='<uses-feature android:name="camera" android:required="false"/>'))
        self.assertEqual(result["package"],"org.example.app")
        self.assertEqual(result["min_sdk"],21)
        self.assertEqual(result["launchers"],["org.example.app.Main"])
        self.assertFalse(result["requires_splits"])
        self.assertEqual(result["required_features"],[])

    def test_split_and_sdk_abi_gates(self):
        result=manifest_fields(manifest(extra='android:isSplitRequired="true"'))
        self.assertTrue(result["requires_splits"])
        with self.assertRaisesRegex(ValueError,"split"):
            _check_manifest(result)
        result=manifest_fields(manifest())
        with self.assertRaisesRegex(ValueError,"SDK"):
            _sdk_gate(result,20)
        with self.assertRaisesRegex(ValueError,"different native ABI"):
            _abi_gate(["arm64-v8a"],["x86_64","arm64-v8a"],"x86_64")
        _abi_gate([],["x86_64"],"x86_64")
        _abi_gate(["x86_64"],["x86_64"],"x86_64")

    def test_missing_engines(self):
        target=SimpleNamespace(path="placeholder.apk",distro=None,native_abis=())
        host=SimpleNamespace(os="Linux",isa="x86_64",tools={},wsl2=())
        with patch("chimera.android_local._plan_adb_route",return_value=None), \
             patch("chimera.android_local.read_manifest",return_value=manifest_fields(manifest())), \
             patch("chimera.android_local._which",return_value=None), \
             patch("chimera.android_local._binder_nodes",return_value=[]), \
             patch("chimera.android_local._probe") as probe:
            report=plan_android(target,host)
        self.assertIsNone(report["backend"])
        self.assertEqual([c["status"] for c in report["candidates"]],["missing","missing"])
        probe.assert_not_called()

    def test_waydroid_never_installs(self):
        target=SimpleNamespace(path="placeholder.apk",distro=None,native_abis=())
        host=SimpleNamespace(os="Linux",isa="x86_64",tools={},wsl2=())
        outputs=["Session: RUNNING\nContainer: RUNNING","34","x86_64","Name: Other\npackageName: org.example.other"]
        with patch("chimera.android_local._plan_adb_route",return_value=None), \
             patch("chimera.android_local.read_manifest",return_value=manifest_fields(manifest())), \
             patch("chimera.android_local._which",side_effect=lambda n,p:"/usr/bin/waydroid" if n=="waydroid" else None), \
             patch("chimera.android_local._binder_nodes",return_value=["/dev/binder"]), \
             patch("chimera.android_local._probe",side_effect=outputs) as probe:
            report=plan_android(target,host)
        self.assertIsNone(report["backend"])
        self.assertIn("cannot atomically refuse replacement",report["reason"])
        self.assertEqual(report["waydroid_guest"],dict(sdk=34,abis=["x86_64"]))
        self.assertFalse(any("install" in call.args[0] for call in probe.call_args_list))

    def test_existing_waydroid_package(self):
        target=SimpleNamespace(path="placeholder.apk",distro=None,native_abis=())
        host=SimpleNamespace(os="Linux",isa="x86_64",tools={},wsl2=())
        outputs=["Session: RUNNING\nContainer: RUNNING","34","x86_64","Name: Existing\npackageName: org.example.app"]
        with patch("chimera.android_local._plan_adb_route",return_value=None), \
             patch("chimera.android_local.read_manifest",return_value=manifest_fields(manifest())), \
             patch("chimera.android_local._which",side_effect=lambda n,p:"/usr/bin/waydroid" if n=="waydroid" else None), \
             patch("chimera.android_local._binder_nodes",return_value=["/dev/binder"]), \
             patch("chimera.android_local._probe",side_effect=outputs):
            report=plan_android(target,host)
        self.assertIn("already present",report["reason"])

    def test_no_untrusted_launch(self):
        plan=dict(backend="atl",command=["atl","example.apk","-l","org/example/Main"])
        with patch("chimera.android_local.subprocess.run") as process:
            with self.assertRaisesRegex(ValueError,"trust-input"):
                run_android(plan,30)
            with self.assertRaisesRegex(ValueError,"allow-install"):
                run_android(plan,30,trust_input=True)
            process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
