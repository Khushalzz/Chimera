"""Bounded local stdio MCP adapter; no shell or external server authority."""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
import threading
import time

from . import __version__

SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
INFO = {"name": "chimera", "version": __version__}
CAPABILITIES = {"tools": {"listChanged": False}}
INSTRUCTIONS = (
    "Inspect or explain first. A plan is not execution evidence. Run requires an exact "
    "launch-time allowlisted executable, execute=true, trust_input=true, and the user's "
    "approval of the actual arguments. Execution defaults to required Bubblewrap on supported Linux routes; "
    "other routes require explicit --unsandboxed at server startup. Setup defaults to a plan; apply is offline only "
    "and needs launch-time permission and trust_sources=true."
)
MAX_LINE = 256 * 1024
MAX_OUTPUT = 64 * 1024
MAX_FILE = 1024 * 1024 * 1024
PACKAGE_ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = (
    "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
    "runpy.run_module(sys.argv.pop(1),run_name='__main__',alter_sys=True)"
)

PATH_SCHEMA = {"type": "string", "description": "Absolute local path in the server's approved roots", "minLength": 1, "maxLength": 4096}
ARGS_SCHEMA = {"type": "array", "items": {"type": "string", "maxLength": 4096}, "maxItems": 64, "default": []}
TIME_SCHEMA = {"type": "number", "minimum": 1, "maximum": 120, "default": 30}
BOOL = {"type": "boolean", "default": False}


def schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


REPORT_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "mode": {"type": "string"},
        "guest_executed": {"type": "boolean"},
        "exit_status": {"type": ["integer", "null"]},
        "report": {"type": "object"},
        "stderr": {"type": "string"},
        "error": {"type": "string"},
    },
    "additionalProperties": True,
}

RUN_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "mode": {"type": "string"},
        "target": {"type": "string"},
        "run_requested": {"type": "boolean"},
        "exit_status": {"type": ["integer", "null"]},
        "timed_out": {"type": "boolean"},
        "output_limited": {"type": "boolean"},
        "complete_capture": {"type": "boolean"},
        "sandbox_requested": {"type": "string"},
        "sandbox": {"type": "string", "description": "Selected sandbox on success; unconfirmed on unsuccessful capture"},
        "stdout": {"type": "string"},
        "stderr": {"type": "string"},
        "stdout_base64": {"type": "string"},
        "stderr_base64": {"type": "string"},
        "error": {"type": "string"},
    },
    "additionalProperties": True,
}

COMMON = {"path": PATH_SCHEMA, "args": ARGS_SCHEMA, "sysroot": PATH_SCHEMA}
TOOL_DEFS = [
    {
        "name": "inspect",
        "description": "Read bounded executable metadata (format, ISA, dependencies). No guest execution.",
        "inputSchema": schema({"path": PATH_SCHEMA}, ("path",)),
        "outputSchema": REPORT_OUTPUT_SCHEMA,
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "explain",
        "description": "Select one existing Chimera route with literal args; no guest execution. Trusted host preflight may run.",
        "inputSchema": schema(COMMON, ("path",)),
        "outputSchema": REPORT_OUTPUT_SCHEMA,
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "run",
        "description": "Plan by default. To run, user must approve exact args, executable must be launch-time allowlisted with matching hash, and execute and trust_input must both be true. No shell, retry or fallback.",
        "inputSchema": schema({**COMMON, "execute": BOOL, "trust_input": BOOL, "timeout_seconds": TIME_SCHEMA}, ("path",)),
        "outputSchema": RUN_OUTPUT_SCHEMA,
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "setup",
        "description": "Show pinned user-local Ubuntu setup plan by default. Applying requires server --allow-setup, execute=true and trust_sources=true. Offline signed caches only; never network, sudo or system installation.",
        "inputSchema": schema({
            "guest_arches": {"type": "array", "items": {"enum": ["aarch64", "riscv64"]}, "minItems": 1, "maxItems": 2, "uniqueItems": True},
            "metadata_dirs": {"type": "array", "items": PATH_SCHEMA, "maxItems": 8},
            "package_caches": {"type": "array", "items": PATH_SCHEMA, "maxItems": 8},
            "execute": BOOL,
            "trust_sources": BOOL,
        }),
        "outputSchema": REPORT_OUTPUT_SCHEMA,
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
]


class RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code = code
        self.data = data


def strict_json(raw):
    def unique(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate JSON key")
            out[key] = value
        return out

    def reject(value):
        raise ValueError("non-finite JSON number")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject)


def clean_string(value, limit=4096):
    if not isinstance(value, str) or len(value) > limit or "\0" in value:
        raise ValueError("expected bounded string without NUL")
    value.encode("utf-8")
    return value


def local_path(value, *, directory=False):
    p = Path(clean_string(value))
    if not p.is_absolute() or p.drive.startswith("\\\\") or ".." in p.parts:
        raise ValueError("absolute local path required; network/UNC and traversal paths refused")
    p = p.resolve(strict=True)
    if p.drive.startswith("\\\\"):
        raise ValueError("resolved network/UNC path refused")
    st = p.stat()
    if directory:
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("expected local directory")
    elif not stat.S_ISREG(st.st_mode):
        raise ValueError("expected a regular input file")
    elif st.st_size > MAX_FILE:
        raise ValueError("input file exceeds size budget")
    return p


def hash_file(p):
    h = hashlib.sha256()
    with p.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest()


def keys(args, allowed, required=()):
    if type(args) is not dict or set(args) - set(allowed) or not set(required) <= set(args):
        raise ValueError("invalid tool arguments: unknown or missing fields")


def boolean(args, name):
    value = args.get(name, False)
    if type(value) is not bool:
        raise ValueError(f"{name} must be boolean")
    return value


def strings(value, maxitems=64):
    if type(value) is not list or len(value) > maxitems:
        raise ValueError("expected bounded string array")
    out = [clean_string(x) for x in value]
    if sum(len(x.encode("utf-8")) for x in out) > MAX_OUTPUT:
        raise ValueError("argument array exceeds byte budget")
    return out


def child_environment():
    # Strict allowlist: never forward HOME, WSL_INTEROP, WSLENV, DISPLAY, WAYLAND_DISPLAY,
    # XDG_RUNTIME_DIR, APPDATA, LOCALAPPDATA, PYTHONPATH, LD_PRELOAD, or agent secrets.
    from .sandbox import sanitized_env
    return sanitized_env()


def capture(module, argv, *, timeout, cwd):
    """Fixed child entry point, separate bounded pipes, no shell or MCP stdin."""
    # Isolate startup from working directory, PYTHON* settings and user site startup hooks.
    # BOOTSTRAP adds the exact already-loaded Chimera package root after Python startup,
    # including user-site and editable installs; no ambient import path is required.
    command = [sys.executable, "-I", "-B", "-c", BOOTSTRAP, str(PACKAGE_ROOT), module, *argv]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=child_environment(),
        shell=False,
        start_new_session=os.name == "posix",
    )
    buffers = [bytearray(), bytearray()]
    over = threading.Event()
    done = [threading.Event(), threading.Event()]

    def drain(index, pipe):
        try:
            fd = pipe.fileno()
            while True:
                chunk = os.read(fd, min(4096, MAX_OUTPUT + 1 - len(buffers[index])))
                if not chunk:
                    break
                buffers[index].extend(chunk)
                if len(buffers[index]) > MAX_OUTPUT:
                    over.set()
                    break
        except OSError:
            pass
        finally:
            done[index].set()

    threads = [threading.Thread(target=drain, args=(i, p), daemon=True) for i, p in enumerate((proc.stdout, proc.stderr))]
    for t in threads:
        t.start()

    def terminate():
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            elif proc.poll() is None:
                proc.kill()
        except OSError:
            pass

    deadline = time.monotonic() + timeout
    timed_out = False
    while proc.poll() is None or not all(x.is_set() for x in done):
        if over.is_set():
            terminate()
            break
        if time.monotonic() >= deadline:
            timed_out = True
            terminate()
            break
        time.sleep(0.01)
    try:
        code = proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        timed_out = True
        terminate()
        code = None
    for flag in done:
        flag.wait(0.25)
    limited = over.is_set() or not all(x.is_set() for x in done)
    for flag, pipe in zip(done, (proc.stdout, proc.stderr)):
        if flag.is_set():
            pipe.close()
    result = {
        "exit_status": code if code is None or code >= 0 else 128 - code,
        "timed_out": timed_out,
        "output_limited": limited,
        "complete_capture": not timed_out and not limited,
    }
    for name, data in zip(("stdout", "stderr"), buffers):
        raw = bytes(data[:MAX_OUTPUT])
        result[name] = raw.decode("utf-8", errors="replace")
        result[name + "_base64"] = base64.b64encode(raw).decode("ascii")
    return result


class LocalTools:
    def __init__(self, roots, executables, allow_setup, workdir, *, unsandboxed=False):
        self.roots = tuple(local_path(r, directory=True) for r in roots)
        if any(r == r.parent for r in self.roots):
            raise ValueError("filesystem root is not an approval scope")
        self.approved = {}
        self.allow_setup = allow_setup
        self.unsandboxed = unsandboxed
        self.workdir = str(local_path(workdir, directory=True)) if workdir is not None else str(PACKAGE_ROOT)
        forbidden = {
            "sh", "bash", "dash", "zsh", "fish", "ksh", "cmd", "powershell", "pwsh",
            "env", "sudo", "su", "busybox", "python", "python3", "node", "perl", "ruby",
        }
        for raw in executables:
            p = self.path(raw)
            name = p.stem.lower() if p.suffix.lower() == ".exe" else p.name.lower()
            if name in forbidden or name.startswith(("python3.", "qemu-")):
                raise ValueError("do not allowlist general shell/interpreter/runtime launchers")
            self.approved[p] = hash_file(p)

    def path(self, raw, *, directory=False):
        p = local_path(raw, directory=directory)
        if not any(p.is_relative_to(root) for root in self.roots):
            raise ValueError("path is outside explicitly approved local roots")
        return p

    def call(self, name, args):
        if name == "inspect":
            keys(args, ("path",), ("path",))
            p = self.path(args["path"])
            out = capture("chimera.mcp_server", ["--inspect-worker", str(p)], timeout=20, cwd=self.workdir)
            return self.json_report("inspect", out)
        if name in ("explain", "run"):
            common = ("path", "args", "sysroot")
            keys(args, common if name == "explain" else (*common, "execute", "trust_input", "timeout_seconds"), ("path",))
            p = self.path(args["path"])
            guest = strings(args.get("args", []))
            sysroot = self.path(args["sysroot"], directory=True) if "sysroot" in args else None
            execute = boolean(args, "execute") if name == "run" else False
            trust = boolean(args, "trust_input") if name == "run" else False
            timeout = args.get("timeout_seconds", 30)
            if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 1 <= timeout <= 120:
                raise ValueError("timeout_seconds must be a finite number from 1 to 120")
            cmd = ["run" if execute else "explain", str(p)]
            if sysroot is not None:
                cmd += ["--sysroot", str(sysroot)]
            if execute:
                if not trust:
                    raise ValueError("actual run requires trust_input=true and user approval")
                if p not in self.approved or hash_file(p) != self.approved[p]:
                    raise ValueError("actual run requires unchanged launch-time --allow-executable")
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    raise ValueError("root MCP execution refused")
                from .sandbox import bwrap_available
                use_bwrap = not self.unsandboxed
                if use_bwrap and not bwrap_available():
                    raise ValueError("default MCP execution requires Linux Bubblewrap; install bwrap or explicitly restart with --unsandboxed")
                cmd += ["--trust-input", "--timeout", str(timeout)]
                if use_bwrap:
                    cmd += ["--sandbox", "bwrap"]
            else:
                use_bwrap = False
            cmd += ["--", *guest]
            out = capture("chimera", cmd, timeout=(timeout + 15 if execute else 30), cwd=self.workdir)
            if not execute:
                return self.json_report("explain", out)
            return {
                "mode": "run",
                "target": str(p),
                "run_requested": True,
                "sandbox_requested": "bwrap" if use_bwrap else "none",
                "sandbox": ("bwrap" if out["exit_status"] == 0 and out["complete_capture"] else "unconfirmed") if use_bwrap else "none",
                "evidence": "observed local CLI result",
                **out,
            }, bool(out["exit_status"] != 0 or not out["complete_capture"])
        if name == "setup":
            keys(args, ("guest_arches", "metadata_dirs", "package_caches", "execute", "trust_sources"))
            arches = strings(args.get("guest_arches", ["aarch64", "riscv64"]), 2)
            if not arches or len(set(arches)) != len(arches) or any(a not in ("aarch64", "riscv64") for a in arches):
                raise ValueError("guest_arches must be unique aarch64/riscv64 entries")
            metadata = [self.path(x, directory=True) for x in strings(args.get("metadata_dirs", []), 8)]
            cache = [self.path(x, directory=True) for x in strings(args.get("package_caches", []), 8)]
            execute = boolean(args, "execute")
            trust = boolean(args, "trust_sources")
            cmd = ["setup", "--offline"]
            for arch in arches:
                cmd += ["--arch", arch]
            if execute:
                if not (self.allow_setup and trust):
                    raise ValueError("actual setup requires launch --allow-setup and trust_sources=true")
                if platform.system() != "Linux" or os.geteuid() == 0:
                    raise ValueError("setup only on unprivileged local Linux/WSL2")
                for x in metadata:
                    cmd += ["--metadata-dir", str(x)]
                for x in cache:
                    cmd += ["--package-cache", str(x)]
                cmd += ["--trust-sources"]
            else:
                cmd += ["--plan"]
            out = capture("chimera", cmd, timeout=120 if execute else 20, cwd=self.workdir)
            if not execute:
                return self.json_report("setup-plan", out)
            return {
                "mode": "setup-offline",
                "install_requested": True,
                "network_allowed": False,
                **out,
            }, bool(out["exit_status"] != 0 or not out["complete_capture"])
        raise ValueError("unknown tool")

    @staticmethod
    def json_report(mode, out):
        if out["complete_capture"]:
            try:
                obj = strict_json(out["stdout"])
                if type(obj) is dict:
                    return {
                        "mode": mode,
                        "guest_executed": False,
                        "exit_status": out["exit_status"],
                        "report": obj,
                        "stderr": out["stderr"],
                    }, bool(out["exit_status"] != 0)
            except (ValueError, UnicodeError):
                pass
        return {"mode": mode, "guest_executed": False, **out}, True


def tool_result(obj, error, structured):
    text = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
    result = {"content": [{"type": "text", "text": text}], "isError": bool(error)}
    if structured:
        result["structuredContent"] = obj
    return result


class Server:
    def __init__(self, tools):
        self.tools = tools
        self.version = None
        self.ready = False

    def dispatch(self, request):
        ident = None
        if type(request) is not dict:
            return self.error(None, -32600, "Invalid Request")
        method = request.get("method")
        notification = "id" not in request
        if not notification:
            ident = request["id"]
            if type(ident) not in (int, str) or (isinstance(ident, str) and len(ident) > 256):
                return self.error(None, -32600, "Invalid request ID")
        if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return self.error(ident, -32600, "Invalid Request")
        params = request.get("params")
        if params is None:
            params = {}
        if type(params) is not dict:
            return None if notification else self.error(ident, -32602, "Invalid params")
        if notification:
            if method == "notifications/initialized" and self.version is not None:
                self.ready = True
            return None
        try:
            if method == "initialize":
                proposed = params.get("protocolVersion")
                client = params.get("clientInfo")
                if self.version is not None:
                    raise RpcError(-32600, "Already initialized")
                if (
                    not isinstance(proposed, str)
                    or type(params.get("capabilities")) is not dict
                    or type(client) is not dict
                    or not isinstance(client.get("name"), str)
                    or not isinstance(client.get("version"), str)
                ):
                    raise RpcError(-32602, "Invalid initialize params")
                self.version = proposed if proposed in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
                result = {
                    "protocolVersion": self.version,
                    "capabilities": CAPABILITIES,
                    "serverInfo": INFO,
                    "instructions": INSTRUCTIONS,
                }
            elif method == "ping":
                result = {}
            elif method in ("tools/list", "tools/call"):
                if not self.ready:
                    raise RpcError(-32600, "Initialize and send notifications/initialized first")
                if method == "tools/list":
                    if params.get("cursor") is not None:
                        raise RpcError(-32602, "No pagination cursor")
                    result = {"tools": TOOL_DEFS}
                else:
                    result = self.call(params, self.version != "2025-03-26")
            else:
                raise RpcError(-32601, "Method not found")
            return {"jsonrpc": "2.0", "id": ident, "result": result}
        except RpcError as exc:
            return self.error(ident, exc.code, str(exc), exc.data)
        except Exception as exc:
            print(f"chimera MCP internal error: {type(exc).__name__}", file=sys.stderr)
            return self.error(ident, -32603, "Internal error")

    def call(self, params, structured):
        name = params.get("name")
        if not isinstance(name, str) or name not in {d["name"] for d in TOOL_DEFS}:
            raise RpcError(-32602, "Unknown tool")
        raw_args = params.get("arguments")
        args = {} if raw_args is None else raw_args
        if type(args) is not dict:
            raise RpcError(-32602, "Tool arguments must be an object or null")
        try:
            obj, error = self.tools.call(name, args)
        except (ValueError, OSError, RuntimeError, TypeError, UnicodeError) as exc:
            obj, error = {"error": str(exc)[:4096], "guest_executed": False}, True
        return tool_result(obj, error, structured)

    @staticmethod
    def error(ident, code, message, data=None):
        err = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": ident, "error": err}


def serve(tools):
    server = Server(tools)
    inp = sys.stdin.buffer
    out = sys.stdout.buffer

    def write(message):
        if message is not None:
            out.write(json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("utf-8") + b"\n")
            out.flush()

    while True:
        line = inp.readline(MAX_LINE + 1)
        if not line:
            return 0
        if len(line) > MAX_LINE:
            while line and not line.endswith(b"\n"):
                line = inp.readline(MAX_LINE + 1)
            write(server.error(None, -32600, "Request exceeds size limit"))
            continue
        try:
            request = strict_json(line.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            write(server.error(None, -32700, "Parse error"))
            continue
        write(server.dispatch(request))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Internal fixed subprocess entry; never exposed as a tool. No guest starts.
    if len(argv) == 2 and argv[0] == "--inspect-worker":
        try:
            from .inspector import inspect_target
            print(json.dumps(asdict(inspect_target(local_path(argv[1]))), ensure_ascii=True))
            return 0
        except (OSError, ValueError, RuntimeError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
    p = argparse.ArgumentParser(prog="chimera mcp", description=__doc__)
    p.add_argument("--allow-root", action="append", default=[], metavar="ABSOLUTE_DIR")
    p.add_argument(
        "--allow-executable",
        action="append",
        default=[],
        metavar="ABSOLUTE_FILE",
        help="approve this exact executable and its SHA-256 at server startup",
    )
    p.add_argument("--allow-setup", action="store_true", help="permit explicitly authorized offline user-local setup")
    p.add_argument("--workdir", help="fixed local working directory for trusted CLI children")
    p.add_argument("--unsandboxed", action="store_true", help="explicitly permit unsandboxed execution (required on non-Linux or without bwrap)")
    o = p.parse_args(argv)
    try:
        return serve(LocalTools(o.allow_root, o.allow_executable, o.allow_setup, o.workdir, unsandboxed=o.unsandboxed))
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        print(f"chimera MCP: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
