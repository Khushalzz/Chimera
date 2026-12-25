"""Regression guards: requesting Bubblewrap must never silently downgrade."""
import contextlib
import io
from pathlib import Path
import platform
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chimera import mcp_server, router, runner


class SandboxPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name).resolve() / "approved.elf"
        self.target.write_bytes(b"harmless test marker")
        self.args = {"path": str(self.target), "execute": True, "trust_input": True}

    def test_mcp_requires_bwrap_on_linux_by_default(self):
        tools = mcp_server.LocalTools([self.tmp.name], [str(self.target)], False, None)
        with patch("chimera.sandbox.bwrap_available", return_value=None), \
             patch("chimera.mcp_server.platform.system", return_value="Linux"), \
             patch("chimera.mcp_server.capture") as capture:
            with self.assertRaises((ValueError, RuntimeError)):
                tools.call("run", self.args)
            capture.assert_not_called()

    def test_mcp_requires_explicit_opt_out_off_linux(self):
        tools = mcp_server.LocalTools([self.tmp.name], [str(self.target)], False, None)
        with patch("chimera.sandbox.bwrap_available", return_value=None), \
             patch("chimera.mcp_server.platform.system", return_value="Windows"), \
             patch("chimera.mcp_server.capture") as capture:
            with self.assertRaises((ValueError, RuntimeError)):
                tools.call("run", self.args)
            capture.assert_not_called()

    def test_mcp_explicit_opt_out_keeps_run_available(self):
        tools = mcp_server.LocalTools([self.tmp.name], [str(self.target)], False, None, unsandboxed=True)
        with patch("chimera.sandbox.bwrap_available", return_value=None), \
             patch("chimera.mcp_server.capture", return_value={
                "exit_status": 0, "complete_capture": True,
                "stdout": "mock", "stderr": "",
             }) as capture:
            result, failed = tools.call("run", self.args)
            self.assertFalse(failed)
            self.assertEqual(result["sandbox"], "none")
            self.assertNotIn("--sandbox", capture.call_args.args[1])

    def test_router_rejects_unsupported_adapters_before_dispatch(self):
        for backend, field, function in (
            ("wine", "wine", "chimera.wine.run_wine"),
            ("waydroid", "android", "chimera.android_local.run_android"),
            ("darling", "platform_adapter", "chimera.macho_backend.run_router_macho"),
            ("muvm", "platform_adapter", "chimera.microvm_backend.run_microvm"),
            ("box64", "cpu", "chimera.accelerated.run_accelerated"),
        ):
            with self.subTest(backend=backend):
                kwargs = dict(wine=None, android=None, cpu=None, platform_adapter=None)
                kwargs[field] = {"command": [str(self.target)]}
                fake = SimpleNamespace(
                    backend=backend, target=SimpleNamespace(path=str(self.target), format="ELF"),
                    host=SimpleNamespace(os="Linux"), command=(str(self.target),),
                    reason="fake test route", gpu=None, sysroot=None, **kwargs,
                )
                with patch("chimera.router.plan_execution", return_value=fake), \
                     patch("chimera.sandbox.bwrap_available", return_value="/usr/bin/bwrap"), \
                     patch(function) as dispatch, \
                     patch("chimera.router._child_status") as child, \
                     contextlib.redirect_stderr(io.StringIO()) as err:
                    result = router.main(["run", str(self.target), "--trust-input", "--sandbox", "bwrap"])
                    self.assertNotEqual(result, 0)
                    self.assertIn("sandbox", err.getvalue().lower())
                    dispatch.assert_not_called()
                    child.assert_not_called()

    def test_router_rejects_graphics_and_non_linux_routes_before_dispatch(self):
        for host, backend, gpu in (
            ("Linux", "native", {"target_fingerprint": "graphics"}),
            ("Windows", "wsl2", None),
            ("Windows", "wsl2+qemu", None),
            ("Windows", "native", None),
        ):
            with self.subTest(host=host, backend=backend):
                fake = SimpleNamespace(
                    backend=backend, host=SimpleNamespace(os=host),
                    command=(str(self.target),), target=SimpleNamespace(path=str(self.target)),
                    reason="fake test route", gpu=gpu, sysroot=None, wine=None, android=None,
                    cpu=None, platform_adapter=None,
                )
                with patch("chimera.router.plan_execution", return_value=fake), \
                     patch("chimera.router._child_status") as child, \
                     contextlib.redirect_stderr(io.StringIO()) as err:
                    result = router.main(["run", str(self.target), "--trust-input", "--sandbox", "bwrap"])
                    self.assertNotEqual(result, 0)
                    self.assertIn("sandbox", err.getvalue().lower())
                    child.assert_not_called()

    def test_explicit_runner_forwards_sandbox_choice(self):
        with patch("chimera.runner.execute", return_value=0) as execute:
            result = runner.main(["run", str(self.target), "--backend", "native", "--trust-input", "--sandbox", "bwrap"])
            self.assertEqual(result, 0)
            self.assertEqual(execute.call_args.kwargs.get("sandbox"), "bwrap")

    def test_explicit_runner_rejects_unsupported_sandbox_backend(self):
        for backend in ("wine", "aot", "dbt"):
            with self.subTest(backend=backend):
                with patch("chimera.runner.make_plan", return_value={"admitted": True}), \
                     patch("chimera.sandbox.bwrap_available", return_value="/usr/bin/bwrap"):
                    with self.assertRaises((RuntimeError, ValueError)):
                        runner.execute(str(self.target), backend, trust_input=True, sandbox="bwrap")


if __name__ == "__main__":
    unittest.main()
