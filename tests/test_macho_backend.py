import contextlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chimera.macho_backend import inspect_macho, make_macho_plan, execute_macho, main


def thin(cpu=0x01000007, subtype=3, kind=2, platform_id=1, minver=0x000B0000):
    cmd = struct.pack("<6I", 0x32, 24, platform_id, minver, minver, 0)
    return struct.pack("<8I", 0xFEEDFACF, cpu, subtype, kind, 1, len(cmd), 0, 0) + cmd


def universal(x86, arm):
    first, second = 64, 128
    header = struct.pack(">2I", 0xCAFEBABE, 2)
    header += struct.pack(">5I", 0x01000007, 3, first, len(x86), 0)
    header += struct.pack(">5I", 0x0100000C, 0, second, len(arm), 0)
    return (header.ljust(first, b"\0") + x86).ljust(second, b"\0") + arm


class MachoBackendTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.src = self.root / "test app"
        self.src.write_bytes(thin())
        self.exe = self.root / "darling"
        self.exe.touch()
        self.pref = self.root / "prefix"
        self.pref.mkdir()
        self.status = dict(schema=1, darling=dict(setuid=False),
                           mode=dict(selected="rootless", privilege="unprivileged"),
                           prefix=dict(state="initialized", owned_by_user=True, path=str(self.pref)),
                           image=dict(exists=True, slices=["x86_64", "arm64"]),
                           container=dict(running=False), host=dict(userns_allowed=True))
        for target, val in (("platform.machine", "x86_64"),
                            ("platform.system", "Darwin"),
                            ("platform.mac_ver", ("14.1", ("", "", ""), "x86_64")),
                            ("os.access", True),
                            ("shutil.which", str(self.exe))):
            m = patch("chimera.macho_backend." + target, return_value=val)
            m.start()
            self.addCleanup(m.stop)
        if hasattr(os, "geteuid"):
            m = patch("chimera.macho_backend.os.geteuid", return_value=1000)
            m.start()
            self.addCleanup(m.stop)
        m = patch("chimera.macho_backend.subprocess.run", side_effect=self.fake_process)
        self.proc = m.start()
        self.addCleanup(m.stop)
        self.calls = []

    def fake_process(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        self.assertFalse(kwargs["shell"])
        if cmd[1:3] == ["status", "--json"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps(self.status), "")
        return subprocess.CompletedProcess(cmd, 42)

    def test_macho_thin_and_universal(self):
        result = inspect_macho(self.src)
        self.assertEqual(result[0]["minimum_os"], (11, 0, 0))
        self.assertTrue(result[0]["generic_cpu"])
        self.src.write_bytes(universal(thin(), thin(0x0100000C, 0)))
        result = inspect_macho(self.src)
        self.assertEqual([s["architecture"] for s in result], ["x86_64", "aarch64"])
        with patch("chimera.macho_backend.platform.machine", return_value="arm64"):
            self.assertEqual(make_macho_plan(self.src, "mac-native")["guest_arch"], "aarch64")
        self.proc.assert_not_called()

    def test_plan_static(self):
        result = make_macho_plan(self.src, "mac-native", guest_args=("hello world", "-x"))
        self.assertTrue(result["admitted"])
        self.assertEqual(result["command"], [str(self.src), "hello world", "-x"])
        self.assertFalse(result["executes_guest"])
        self.assertFalse(result["translation"])
        self.proc.assert_not_called()

    def test_reject_foreign_unsupported_slices(self):
        for blob in (thin(platform_id=2), thin(platform_id=6), thin(kind=6),
                     thin(subtype=8), thin(cpu=0x0100000C, subtype=0),
                     thin(minver=0x00100000), b"not Mach-O",
                     struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0)):
            self.src.write_bytes(blob)
            self.assertFalse(make_macho_plan(self.src, "mac-native")["admitted"])
        self.proc.assert_not_called()

    def test_native_wrong_host(self):
        with patch("chimera.macho_backend.platform.system", return_value="Windows"):
            self.assertFalse(make_macho_plan(self.src, "mac-native")["admitted"])
        self.proc.assert_not_called()

    def test_native_trust_and_exact_exit(self):
        with self.assertRaises(ValueError):
            execute_macho(self.src, "mac-native")
        self.proc.assert_not_called()
        self.assertEqual(execute_macho(self.src, "mac-native", trust_input=True,
                                      guest_args=("literal",)), 42)
        self.assertEqual(self.calls[0][0], [str(self.src), "literal"])

    def test_darling_plan_static_and_explicit(self):
        with patch("chimera.macho_backend.platform.system", return_value="Linux"):
            self.assertFalse(make_macho_plan(self.src, "darling")["admitted"])
            valid = make_macho_plan(self.src, "darling", darling_prefix=self.pref)
            self.assertTrue(valid["admitted"], valid)
            self.assertFalse(valid["runtime_verified"])
            self.assertEqual(valid["status_command"], [str(self.exe), "status", "--json"])
            with patch("chimera.macho_backend.shutil.which", return_value=None):
                self.assertFalse(make_macho_plan(self.src, "darling", darling_prefix=self.pref)["admitted"])
        self.proc.assert_not_called()

    def test_darling_status_gates(self):
        with patch("chimera.macho_backend.platform.system", return_value="Linux"):
            cases = [
                ("mode", "selected", "root"),
                ("darling", "setuid", True),
                ("image", "slices", ["arm64"]),
                ("prefix", "state", "missing"),
                ("prefix", "path", str(self.root)),
                ("container", "running", True),
                ("host", "userns_allowed", False),
            ]
            for section, key, value in cases:
                old = self.status[section][key]
                self.status[section][key] = value
                self.calls.clear()
                with self.assertRaises(RuntimeError):
                    execute_macho(self.src, "darling", trust_input=True, darling_prefix=self.pref)
                self.assertEqual(len(self.calls), 1)
                self.status[section][key] = old

    def test_darling_execution_sanitizes_env(self):
        with patch("chimera.macho_backend.platform.system", return_value="Linux"), \
             patch.dict(os.environ, dict(SECRET_TOKEN="test", DARLING_ROOTLESS="0",
                                        DPREFIX="other", LD_PRELOAD="host-library")):
            self.assertEqual(execute_macho(self.src, "darling", trust_input=True,
                                          darling_prefix=self.pref, guest_args=("arg",)), 42)
        self.assertEqual([call[0] for call in self.calls], [
            [str(self.exe), "status", "--json"],
            [str(self.exe), "exec", str(self.src), "arg"],
        ])
        for cmd, opts in self.calls:
            env = opts["env"]
            self.assertEqual(env["DPREFIX"], str(self.pref))
            self.assertEqual(env["DARLING_ROOTLESS"], "1")
            self.assertNotIn("SECRET_TOKEN", env)
            self.assertNotIn("LD_PRELOAD", env)

    def test_timeout_no_retry(self):
        self.proc.side_effect = subprocess.TimeoutExpired("guest", 1)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(execute_macho(self.src, "mac-native", trust_input=True), 124)
        self.assertIn("no retry", err.getvalue())
        self.proc.assert_called_once()

    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["plan", str(self.src), "--backend", "mac-native"]), 0)
        self.assertEqual(json.loads(out.getvalue())["format"], "Mach-O")
        self.proc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
