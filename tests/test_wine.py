"""Route tests use inert metadata only. No synthetic executable is launched."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from chimera.__main__ import main
from chimera.runner import execute, make_plan


class WineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.exe = Path(directory.name) / "console tool.exe"
        self.image()
        for name, value in (("chimera.runner.platform.system", "Linux"),
                            ("chimera.runner.host_architecture", "x86_64")):
            mock = patch(name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)
        tools = patch("chimera.wine._tool", side_effect=lambda first, *_: "/trusted/" + first)
        tools.start()
        self.addCleanup(tools.stop)

    def image(self, machine=0x8664, subsystem=3, flags=2):
        dos = bytearray(64)
        dos[:2] = b"MZ"
        struct.pack_into("<I", dos, 60, 64)
        coff = b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 112, flags)
        optional = bytearray(112)
        struct.pack_into("<H", optional, 0, 0x20b)
        struct.pack_into("<H", optional, 68, subsystem)
        self.exe.write_bytes(dos + coff + optional + bytes(40))

    @patch("chimera.wine.subprocess.run")
    def test_explain_and_trust(self, spawn):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["explain", str(self.exe), "--", "--help"]), 0)
        plan = json.loads(out.getvalue())
        self.assertEqual(plan["backend"], "wine")
        self.assertFalse(plan["executes_guest"])
        self.assertFalse(plan["cpu_translation"])
        self.assertTrue(plan["requires_trust"])
        self.assertEqual(plan["command"][-1], "--help")
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["run", str(self.exe)]), 1)
        self.assertIn("--trust-input", err.getvalue())
        spawn.assert_not_called()

    @patch("chimera.wine.subprocess.run")
    def test_rejections(self, spawn):
        for options in (dict(guest_entry=True), dict(sysroot=Path(".")), dict(stdin=b""),
                        dict(shared_engine=True), dict(allow_vector=True), dict(allow_linux_runtime=True)):
            with self.subTest(options=options):
                self.assertFalse(make_plan(self.exe, "wine", **options)["admitted"])
        for key, value in (("host_architecture", "aarch64"), ("platform.system", "Windows")):
            with patch("chimera.runner." + key, return_value=value):
                self.assertFalse(make_plan(self.exe, "wine")["admitted"])
        with patch("chimera.wine._tool", return_value=None):
            with self.assertRaisesRegex(ValueError, "wineserver"):
                execute(self.exe, "wine", trust_input=True)
        for kw in (dict(machine=0xaa64), dict(subsystem=2), dict(flags=0x2002)):
            self.image(**kw)
            self.assertFalse(make_plan(self.exe, "wine")["admitted"])
        self.exe.write_bytes(b"MZ")
        self.assertFalse(make_plan(self.exe, "wine")["admitted"])
        spawn.assert_not_called()

    @patch("chimera.wine.subprocess.run")
    def test_cli_argv_cwd_and_private_prefix(self, spawn):
        args = ["x", "space here", "--backend", "native", "$(literal)", ""]
        spawn.side_effect = [subprocess.CompletedProcess([], code) for code in (0, 7, 0, 0)]
        with patch.dict(os.environ, WINEPREFIX="unrelated", WINEPATH="other"):
            self.assertEqual(main(["run", str(self.exe), "--trust-input", "--", *args]), 7)
        setup, guest, stop, wait = spawn.call_args_list
        self.assertEqual(guest.args[0], ["/trusted/wine64", str(self.exe.resolve()), *args])
        self.assertEqual(guest.kwargs["cwd"], os.getcwd())
        self.assertFalse(guest.kwargs.get("shell"))
        prefix = setup.kwargs["env"]["WINEPREFIX"]
        self.assertNotEqual(prefix, "unrelated")
        self.assertFalse(Path(prefix).exists())
        for call in (setup, guest, stop, wait):
            self.assertEqual(call.kwargs["env"]["WINEPREFIX"], prefix)
            self.assertNotIn("WINEPATH", call.kwargs["env"])
        self.assertEqual(stop.args[0], ["/trusted/wineserver64", "-k"])
        self.assertEqual(wait.args[0], ["/trusted/wineserver64", "-w"])

    @patch("chimera.wine.subprocess.run")
    def test_timeout_and_failed_setup_never_retry(self, spawn):
        ok = subprocess.CompletedProcess([], 0)
        spawn.side_effect = [ok, subprocess.TimeoutExpired([], 1), ok, ok]
        with redirect_stderr(io.StringIO()):
            self.assertEqual(execute(self.exe, "wine", trust_input=True), 124)
        self.assertEqual(spawn.call_count, 4)
        spawn.reset_mock()
        spawn.side_effect = [subprocess.CompletedProcess([], 1), ok, ok]
        with self.assertRaisesRegex(RuntimeError, "initialization failed"):
            execute(self.exe, "wine", trust_input=True)
        self.assertEqual(spawn.call_count, 3)
        for call in spawn.call_args_list:
            self.assertNotIn(str(self.exe.resolve()), call.args[0])
