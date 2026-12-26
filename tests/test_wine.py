"""Route tests use inert metadata only. No synthetic executable is launched."""
from contextlib import contextmanager, nullcontext, redirect_stdout, redirect_stderr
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
from chimera.wine_prefix import Prefix, app_identity


@contextmanager
def _nonposix_prefix_session(plan, deadline, *, fresh=False):
    """Non-POSIX unit double for flock/uid/mode gates; keeps identity verification.

    Only used when os.name != 'posix' (NTFS cannot represent POSIX uid/mode bits
    and Python on Windows lacks fcntl). On POSIX the real prefix_session with
    fcntl.flock and owner/mode checks runs unmodified.
    """
    identity = app_identity(plan)
    with tempfile.TemporaryDirectory(prefix="w4-unit-prefix-") as tmp:
        root = Path(tmp)
        prefix_dir = root / "prefix"
        prefix_dir.mkdir()
        session = Prefix(prefix_dir, identity, root / "state.json", True)

        def mark_ready():
            session.state.write_text(json.dumps({
                "identity": session.identity, "status": "ready",
                "winearch": session.identity.get("winearch", "win64")}), encoding="utf-8")
            session.cold = False

        def invalidate():
            session.state.write_text(json.dumps({
                "identity": session.identity, "status": "needs_recovery"}), encoding="utf-8")

        session.mark_ready = mark_ready
        session.invalidate = invalidate
        yield session


class WineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.exe = Path(directory.name) / "console tool.exe"
        self.image()
        self.home = Path(directory.name) / 'home'
        self.home.mkdir()
        home = patch('pathlib.Path.home', return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        self.tool_dir = Path(directory.name) / 'tools'
        self.tool_dir.mkdir()
        for name in ('wine64','wineserver64'):
            (self.tool_dir / name).write_bytes(name.encode())
        for name, value in (("chimera.runner.platform.system", "Linux"),
                            ("chimera.runner.host_architecture", "x86_64"),
                            ("chimera.host_capabilities.platform.machine", "x86_64")):
            mock = patch(name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)
        tools = patch("chimera.wine._tool", side_effect=lambda first, *_: str(self.tool_dir / first))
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
        for kw in (dict(machine=0xaa64), dict(flags=0x2002)):
            self.image(**kw)
            self.assertFalse(make_plan(self.exe, "wine")["admitted"])
        self.image(subsystem=2)
        # GUI admission is gated by a real local display, not rejected solely
        # by its PE subsystem. Keep this negative test host-independent.
        gpu = {"preflight": {"selection": "undetermined", "reason": "mock",
                             "child_env_overrides": {}}}
        with patch("chimera.d3d_bridge.local_display", return_value={}), \
             patch("chimera.gpu_capabilities.automatic_preflight", return_value=gpu):
            rejected = make_plan(self.exe, "wine")
        self.assertFalse(rejected["admitted"])
        self.assertIn("display", rejected["reason"].lower())
        self.exe.write_bytes(b"MZ")
        self.assertFalse(make_plan(self.exe, "wine")["admitted"])
        spawn.assert_not_called()

    @patch("chimera.wine.subprocess.run")
    def test_gui_hint_is_diagnostic_only_with_verified_display(self, spawn):
        self.image(subsystem=2)
        gpu = {"preflight": {"selection": "undetermined", "reason": "mock",
                             "child_env_overrides": {"VK_DRIVER_FILES": "/mock/icd.json"}}}
        with patch("chimera.d3d_bridge.local_display", return_value={"DISPLAY": ":0"}), \
             patch("chimera.gpu_capabilities.automatic_preflight", return_value=gpu):
            planned = make_plan(self.exe, "wine")
        self.assertTrue(planned["admitted"], planned.get("reason"))
        self.assertEqual(planned["display_environment"], {"DISPLAY": ":0"})
        self.assertFalse(planned.get("d3d_bridge"))
        self.assertEqual(planned["graphics_preflight"]["preflight"]["child_env_overrides"], {})
        self.assertFalse(planned["executes_guest"])
        spawn.assert_not_called()

    @patch("chimera.wine.subprocess.run")
    def test_cli_argv_cwd_and_private_prefix(self, spawn):
        args = ["x", "space here", "--backend", "native", "$(literal)", ""]
        codes = iter((0, 7, 0, 0))
        def simulated(cmd, **kw):
            if any('wineboot.exe' in arg for arg in cmd):
                prefix = Path(kw['env']['WINEPREFIX'])
                (prefix/'system.reg').write_text('mock')
                (prefix/'user.reg').write_text('mock')
            return subprocess.CompletedProcess([], next(codes))
        spawn.side_effect = simulated
        session_guard = (patch("chimera.wine.prefix_session", new=_nonposix_prefix_session)
                         if os.name != "posix" else nullcontext())
        with session_guard, patch.dict(os.environ, WINEPREFIX="unrelated", WINEPATH="other",
                                       CHIMERA_TEST_SECRET="sensitive", LD_PRELOAD="untrusted",
                                       LD_LIBRARY_PATH="untrusted", WSL_INTEROP="untrusted",
                                       VK_DRIVER_FILES="untrusted", DXVK_CONFIG_FILE="untrusted",
                                       DISPLAY=":99"):
            self.assertEqual(main(["run", str(self.exe), "--trust-input", "--fresh-prefix", "--", *args]), 7)
        setup, guest, stop, wait = spawn.call_args_list
        self.assertEqual(guest.args[0], [str(self.tool_dir / "wine64"), str(self.exe.resolve()), *args])
        self.assertEqual(guest.kwargs["cwd"], os.getcwd())
        self.assertFalse(guest.kwargs.get("shell"))
        prefix = setup.kwargs["env"]["WINEPREFIX"]
        self.assertNotEqual(prefix, "unrelated")
        self.assertFalse(Path(prefix).exists())
        for call in (setup, guest, stop, wait):
            self.assertEqual(call.kwargs["env"]["WINEPREFIX"], prefix)
            self.assertNotIn("WINEPATH", call.kwargs["env"])
            for key in ("CHIMERA_TEST_SECRET", "LD_PRELOAD", "LD_LIBRARY_PATH",
                        "WSL_INTEROP", "VK_DRIVER_FILES", "DXVK_CONFIG_FILE", "HOME"):
                self.assertNotIn(key, call.kwargs["env"])
            self.assertEqual(call.kwargs["env"]["DISPLAY"], ":99")
        self.assertEqual(stop.args[0], [str(self.tool_dir / "wineserver64"), "-k"])
        self.assertEqual(wait.args[0], [str(self.tool_dir / "wineserver64"), "-w"])

    @patch("chimera.wine.subprocess.run")
    def test_timeout_and_failed_setup_never_retry(self, spawn):
        ok = subprocess.CompletedProcess([], 0)
        codes = iter((ok, subprocess.TimeoutExpired([], 1), ok, ok))
        def simulated(cmd, **kw):
            if any('wineboot.exe' in arg for arg in cmd):
                prefix = Path(kw['env']['WINEPREFIX'])
                (prefix/'system.reg').write_text('mock')
                (prefix/'user.reg').write_text('mock')
            result = next(codes)
            if isinstance(result, BaseException): raise result
            return result
        spawn.side_effect = simulated
        session_guard = (patch("chimera.wine.prefix_session", new=_nonposix_prefix_session)
                         if os.name != "posix" else nullcontext())
        with session_guard:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(execute(self.exe, "wine", trust_input=True, fresh_prefix=True), 124)
            self.assertEqual(spawn.call_count, 4)
            spawn.reset_mock()
            spawn.side_effect = [subprocess.CompletedProcess([], 1), ok, ok]
            with self.assertRaisesRegex(RuntimeError, "initialization failed"):
                execute(self.exe, "wine", trust_input=True, fresh_prefix=True)
            self.assertEqual(spawn.call_count, 3)
        for call in spawn.call_args_list:
            self.assertNotIn(str(self.exe.resolve()), call.args[0])
