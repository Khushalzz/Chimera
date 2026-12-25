"""End-to-end stdio tests for chimera.mcp_server."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest


def _start_mcp(*extra_args: str) -> subprocess.Popen[str]:
    cmd = [sys.executable, "-B", "-m", "chimera", "mcp", *extra_args]
    return subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _rpc(proc: subprocess.Popen[str], obj: dict) -> dict | None:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()
    if "id" in obj:
        line = proc.stdout.readline()
        assert line, "MCP server closed stdout unexpectedly"
        return json.loads(line)
    return None


def _init(proc: subprocess.Popen[str], version: str = "2025-11-25") -> dict:
    resp = _rpc(proc, {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "chimera-test", "version": "1.6.0"},
        },
    })
    assert resp is not None and "result" in resp
    _rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
    return resp


@unittest.skipUnless(platform.system() == "Linux", "Linux stdio MCP integration tests")
class McpServerTests(unittest.TestCase):
    def setUp(self):
        self.echo = str(Path(shutil.which("echo") or "/bin/echo").resolve())
        self.sleep = str(Path(shutil.which("sleep") or "/bin/sleep").resolve())
        self.ls = str(Path(shutil.which("ls") or "/bin/ls").resolve())
        self.bin_root = str(Path(self.echo).parent)

    def test_full_stdio_lifecycle_and_all_four_tools(self):
        proc = _start_mcp("--allow-root", self.bin_root, "--allow-executable", self.echo)
        try:
            init = _init(proc)
            self.assertEqual(init["result"]["serverInfo"]["version"], "1.6.0")
            self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")

            ping = _rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
            self.assertEqual(ping["result"], {})

            tools_resp = _rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            tools = tools_resp["result"]["tools"]
            names = [t["name"] for t in tools]
            self.assertEqual(names, ["inspect", "explain", "run", "setup"])
            for tool in tools:
                self.assertIn("outputSchema", tool)

            # 1. inspect
            r_inspect = _rpc(proc, {
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "inspect", "arguments": {"path": self.ls}},
            })["result"]
            self.assertFalse(r_inspect["isError"], r_inspect)
            self.assertEqual(r_inspect["structuredContent"]["report"]["format"], "ELF")

            # 2. explain
            r_explain = _rpc(proc, {
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "explain", "arguments": {"path": self.ls, "args": ["--version"]}},
            })["result"]
            self.assertFalse(r_explain["isError"], r_explain)
            self.assertEqual(r_explain["structuredContent"]["report"]["backend"], "native")

            # 3a. run (dry-run default)
            r_dry = _rpc(proc, {
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "run", "arguments": {"path": self.echo, "args": ["dry"]}},
            })["result"]
            self.assertFalse(r_dry["isError"], r_dry)
            self.assertFalse(r_dry["structuredContent"]["guest_executed"])

            # 3b. run (actual execution)
            r_exec = _rpc(proc, {
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {
                    "name": "run",
                    "arguments": {"path": self.echo, "args": ["hello-mcp"], "execute": True, "trust_input": True},
                    "extraClientField": "ignored-gracefully",
                },
            })["result"]
            self.assertFalse(r_exec["isError"], r_exec)
            self.assertEqual(r_exec["structuredContent"]["exit_status"], 0)
            self.assertEqual(r_exec["structuredContent"]["stdout"].strip(), "hello-mcp")

            # 4. setup with arguments: null
            r_setup = _rpc(proc, {
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": {"name": "setup", "arguments": None},
            })["result"]
            self.assertFalse(r_setup["isError"], r_setup)
            self.assertEqual(r_setup["structuredContent"]["mode"], "setup-plan")
            self.assertFalse(r_setup["structuredContent"]["guest_executed"])
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)

    def test_path_traversal_and_outside_root_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            proc = _start_mcp("--allow-root", td)
            try:
                _init(proc)
                for bad in (f"{td}/../etc/passwd", "/etc/passwd", "relative/path"):
                    res = _rpc(proc, {
                        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                        "params": {"name": "inspect", "arguments": {"path": bad}},
                    })["result"]
                    self.assertTrue(res["isError"], f"expected error for {bad}")
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)

    def test_hash_mismatch_rejected_after_modification(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "demo_bin"
            shutil.copy2(self.echo, target)
            target.chmod(0o755)
            proc = _start_mcp("--allow-root", td, "--allow-executable", str(target))
            try:
                _init(proc)
                # Mutate the binary after server startup
                with target.open("ab") as f:
                    f.write(b"\x00")
                res = _rpc(proc, {
                    "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                    "params": {
                        "name": "run",
                        "arguments": {"path": str(target), "args": ["hi"], "execute": True, "trust_input": True},
                    },
                })["result"]
                self.assertTrue(res["isError"])
                self.assertIn("unchanged", res["structuredContent"]["error"])
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)

    def test_timeout_kills_slow_process(self):
        proc = _start_mcp("--allow-root", str(Path(self.sleep).parent), "--allow-executable", self.sleep)
        try:
            _init(proc)
            res = _rpc(proc, {
                "jsonrpc": "2.0", "id": 12, "method": "tools/call",
                "params": {
                    "name": "run",
                    "arguments": {
                        "path": self.sleep,
                        "args": ["10"],
                        "execute": True,
                        "trust_input": True,
                        "timeout_seconds": 1,
                    },
                },
            })["result"]
            self.assertTrue(res["isError"])
            sc = res["structuredContent"]
            self.assertTrue(sc["timed_out"] or sc["exit_status"] == 124, sc)
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=10)


    def test_bwrap_sandbox_blocks_home_and_scrubs_env(self):
        from chimera.sandbox import bwrap_available, sanitized_env
        if not bwrap_available():
            self.skipTest("bwrap not installed")
        cat = str(Path(shutil.which("cat") or "/bin/cat").resolve())
        fd, secret_name = tempfile.mkstemp(prefix=".chimera_sandbox_audit_secret-", dir=Path.home())
        os.close(fd)
        secret_file = Path(secret_name)
        secret_file.write_text("TOP_SECRET_HOME_TOKEN", encoding="utf-8")
        try:
            proc = _start_mcp("--allow-root", str(Path(cat).parent), "--allow-executable", cat)
            try:
                _init(proc)
                res = _rpc(proc, {
                    "jsonrpc": "2.0", "id": 13, "method": "tools/call",
                    "params": {
                        "name": "run",
                        "arguments": {
                            "path": cat,
                            "args": [str(secret_file)],
                            "execute": True,
                            "trust_input": True,
                        },
                    },
                })["result"]
                sc = res["structuredContent"]
                self.assertEqual(sc["sandbox_requested"], "bwrap")
                self.assertEqual(sc["sandbox"], "unconfirmed")
                self.assertIn("No such file or directory", sc["stderr"])
                self.assertTrue(res["isError"])
                self.assertNotEqual(sc["exit_status"], 0)
                self.assertNotIn("TOP_SECRET_HOME_TOKEN", sc["stdout"])
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)
        finally:
            secret_file.unlink(missing_ok=True)

        # Verify sensitive env vars are stripped by default
        dirty = {
            "HOME": "/home/victim",
            "WSL_INTEROP": "/run/WSL/1_interop",
            "WSLENV": "PATH/l",
            "DISPLAY": ":0",
            "WAYLAND_DISPLAY": "wayland-0",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "APPDATA": "C:\\Users\\victim\\AppData",
            "LOCALAPPDATA": "C:\\Users\\victim\\AppData\\Local",
            "OPENAI_API_KEY": "sk-secret",
            "PATH": "/usr/bin:/bin",
        }
        old = {k: os.environ.get(k) for k in dirty}
        os.environ.update(dirty)
        try:
            clean = sanitized_env()
            for blocked in ("HOME", "WSL_INTEROP", "WSLENV", "DISPLAY", "WAYLAND_DISPLAY",
                            "XDG_RUNTIME_DIR", "APPDATA", "LOCALAPPDATA", "OPENAI_API_KEY"):
                self.assertNotIn(blocked, clean)
            self.assertEqual(clean.get("PATH"), "/usr/bin:/bin")
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
