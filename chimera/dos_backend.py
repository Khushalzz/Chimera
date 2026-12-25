"""DOS external runtime adapter (W9) — DOSBox / DOSBox-X.

Verified DOSBox CLI behaviour (dosbox.com/wiki/Usage, 2026-12-25): a positional program
name mounts its parent directory as guest ``C:`` **and executes it**. ``-c`` runs
*before* the positional program, so ``-c EXIT`` cannot be appended; ``-exit`` is the
documented switch that terminates DOSBox when the program finishes. This adapter
therefore emits **no ``-c`` guest-shell string at all** and never builds a host shell
string. Extra guest arguments are refused rather than interpolated into a guest shell.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

from .sandbox import sanitized_env

MAX_COM_BYTES = 65280
MAX_MZ_HEADER = 1024 * 1024
MAX_SHA_BYTES = 512 * 1024 * 1024
PROGRAM_83_RE = re.compile(r"^[A-Za-z0-9_~-]{1,8}(\.[A-Za-z0-9_~-]{1,3})?$")
FORBIDDEN_CHARS = set(' &|><^%!"\'\\/:;`')
ROUTE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,120}$")
MAX_GUEST_ARGS = 0  # DOSBox -c is a guest shell; no safe argument channel exists

MINIMAL_CONFIG = """\
[dosbox]
memsize=16

[sdl]
output=surface
autolock=false
waitonerror=false

[render]
scaler=normal2x

[midi]
mpu401=none
mididevice=none

[serial]
serial1=disabled
serial2=disabled
serial3=disabled
serial4=disabled

[ipx]
ipx=false

[dos]
xms=false
ems=false
umb=false
keyboardlayout=us
"""


def _sha256(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_SHA_BYTES:
        raise ValueError("DOS artifact exceeds bounded digest limit")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _program_name(path: Path) -> str:
    name = path.name.upper()
    if not PROGRAM_83_RE.fullmatch(name) or any(ch in FORBIDDEN_CHARS for ch in name):
        raise ValueError(
            "DOS program name must be a strict 8.3 filename (letters, digits, _ ~ - and one "
            "optional 1-3 char extension); spaces, quotes, shell metacharacters and paths are refused")
    return name


def inspect_dos(path) -> dict:
    """Read-only bounded DOS artifact inspection; never executes or mounts."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"DOS artifact not found: {target}")
    size = target.stat().st_size
    if size < 1 or size > MAX_SHA_BYTES:
        raise ValueError("DOS artifact has invalid size")
    with target.open("rb") as handle:
        head = handle.read(min(size, MAX_MZ_HEADER))
    if head.startswith(b"MZ"):
        if len(head) >= 0x40:
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            if 0 < e_lfanew <= len(head) - 4 and head[e_lfanew:e_lfanew + 4] == b"PE\0\0":
                raise ValueError(
                    "Windows PE executable refused by the DOS adapter; use the Wine/W4 route")
        fmt = "DOS_MZ"
    else:
        if size > MAX_COM_BYTES:
            raise ValueError(f"DOS .COM exceeds the {MAX_COM_BYTES}-byte limit")
        fmt = "COM"
    return {
        "format": fmt,
        "program_name": _program_name(target),
        "size_bytes": size,
        "artifact_sha256": _sha256(target),
        "warnings": [
            "DOSBox mounts the artifact's parent directory as guest C:; sibling files are visible to the guest",
            "headless SDL dummy drivers are used; interactive DOS games and graphics are not claimed",
        ],
    }


def _base_plan(path, host) -> dict:
    return {
        "schema": 1,
        "input": str(path),
        "format": None,
        "guest_os": "dos",
        "guest_arch": ["x86"],
        "host_os": getattr(host, "os", None) or platform.system(),
        "host_arch": getattr(host, "isa", None) or platform.machine(),
        "backend": None,
        "runtime": None,
        "route_id": None,
        "command": None,
        "admitted": False,
        "executes_guest": False,
        "sandbox": "none",
        "trust_input_required": True,
        "requires_trust": True,
        "software_emulation": True,
        "runtime_version": None,
        "child_env_overrides": {},
        "config_text": None,
        "config_sha256": None,
        "artifact_summary": None,
        "reason": None,
        "limitations": [],
    }


def _route_id(host_os: str, host_isa: str) -> str:
    slug = f"{host_os.lower()}-{host_isa.lower()}-to-dos-dosbox"
    return slug if ROUTE_ID_RE.fullmatch(slug) else "any-host-to-dos-dosbox"


def _runtime_version(exe: str) -> str:
    try:
        proc = subprocess.run([exe, "--version"], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=5, check=False, shell=False)
        text = (proc.stdout or proc.stderr).strip().splitlines()
        return text[0][:120] if text else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def plan_dos(path, host, *, guest_args=()) -> dict:
    """Build a deterministic DOSBox plan. Never launches, mounts or writes a config."""
    report = _base_plan(path, host)
    try:
        if guest_args:
            raise ValueError("DOSBox guest arguments are refused: the only argument channel is "
                             "the guest-side '-c' shell, which Chimera does not interpolate into")
        summary = inspect_dos(path)
        report["artifact_summary"] = summary
        report["format"] = summary["format"]
        exe = shutil.which("dosbox") or shutil.which("dosbox-x")
        if not exe:
            raise ValueError("missing runtime: install dosbox from your OS package manager "
                             "(Chimera never installs runtimes)")
        program = summary["program_name"]
        # Official DOSBox usage: dosbox [name] [-exit] ... — positional <program> MUST
        # come first; it mounts its parent dir as C: and runs it, and -exit closes
        # DOSBox when that program ends. No -c guest-shell string is ever emitted.
        command = [exe, program, "-exit", "-noautoexec"]
        report.update({
            "backend": "dosbox",
            "runtime": Path(exe).name,
            "runtime_version": _runtime_version(exe),
            "route_id": _route_id(report["host_os"], report["host_arch"]),
            "command": command,
            "config_text": MINIMAL_CONFIG,
            "config_sha256": hashlib.sha256(MINIMAL_CONFIG.encode("utf-8")).hexdigest(),
            "child_env_overrides": {
                "SDL_VIDEODRIVER": "dummy",
                "SDL_AUDIODRIVER": "dummy",
            },
            "admitted": True,
            "reason": (f"DOSBox positional mount+execute for 8.3 program {program}; "
                       "minimal run-scoped config with -noautoexec -exit"),
            "limitations": [
                "Experimental: no DOSBox execution receipt exists yet",
                "guest C: is the artifact's parent directory; sibling files are visible to the guest",
                "no guest CLI arguments (DOSBox -c is a guest shell and is never interpolated)",
                "no networking, no serial/printer/sound passthrough, headless SDL dummy drivers",
                "minimal config is materialized into a fresh temp dir at run time and passed via -conf",
                "plan-time --version probe launches no guest; no live execution evidence",
            ],
        })
        return report
    except (OSError, ValueError) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
        return report


def run_dos(plan, timeout, *, trust_input=False) -> int:
    """Execute one admitted DOSBox plan; no retry, no fallback, timeout -> 124."""
    if trust_input is not True:
        raise ValueError("run requires --trust-input; DOSBox execution is unsandboxed")
    if not isinstance(plan, dict) or not plan.get("admitted"):
        raise ValueError((plan or {}).get("reason") if isinstance(plan, dict) else "invalid DOS plan")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    command = plan.get("command")
    if not isinstance(command, list) or len(command) < 2 or not all(isinstance(c, str) and c for c in command):
        raise ValueError("DOS plan has no valid argv")
    artifact = Path(plan["input"])
    if command[1] != _program_name(artifact):
        raise ValueError("DOS plan argv does not target the admitted 8.3 program")
    expected = plan.get("artifact_summary", {}).get("artifact_sha256")
    if not isinstance(expected, str) or _sha256(artifact) != expected:
        raise ValueError("DOS artifact sha256 changed since planning; refusing to execute")
    config_text = plan.get("config_text")
    config_sha = plan.get("config_sha256")
    if not isinstance(config_text, str) or hashlib.sha256(config_text.encode("utf-8")).hexdigest() != config_sha:
        raise ValueError("DOSBox config changed since planning; refusing to execute")
    env = sanitized_env(child_env_overrides=plan.get("child_env_overrides") or {})
    with tempfile.TemporaryDirectory(prefix="chimera-dosbox-") as work:
        config = Path(work) / "dosbox.conf"
        config.write_text(config_text, encoding="utf-8")
        argv = [command[0], command[1], "-conf", str(config), *command[2:]]
        try:
            # DOSBox resolves the positional program via stat() against its CWD; running in
            # the artifact's parent directory makes 8.3 name -> MOUNT C <parent> deterministic.
            proc = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, shell=False,
                                  cwd=str(artifact.resolve().parent),
                                  timeout=timeout, check=False)
            return proc.returncode if proc.returncode >= 0 else 128 - proc.returncode
        except subprocess.TimeoutExpired:
            return 124


def _route(route_id, *, host_os, host_arch, backend, base_status, limitations):
    return {
        "route_id": route_id,
        "track": 8,
        "host_os": host_os,
        "host_arch": list(host_arch),
        "guest_os": "dos",
        "guest_arch": ["x86"],
        "formats": ["COM"],
        "backend": backend,
        "runtime": backend,
        "base_status": base_status,
        "sandbox": "none",
        "requires_trust": True,
        "dependencies": ["dosbox or dosbox-x"],
        "graphics": "none (headless SDL dummy drivers)",
        "limitations": list(limitations),
        "module": "chimera.dos_backend",
        "plan_func": "plan_dos",
        "run_func": "run_dos",
    }


def get_mesh_routes() -> list[dict]:
    common = [
        "Experimental: no DOSBox execution receipt exists yet",
        "strict 8.3 program names only; no guest args, no -c guest shell string",
        "parent directory mounted as guest C:; no networking or device passthrough",
        "requires --trust-input; unsandboxed; no post-launch fallback",
    ]
    routes = [
        _route(_route_id(host_os, isa), host_os=host_os, host_arch=[isa],
               backend="dosbox", base_status="Experimental", limitations=common)
        for host_os in ("Linux", "Windows", "Darwin") for isa in ("x86_64", "aarch64")
    ]
    routes.append(_route("any-host-to-windows-pe-via-dosbox-unsupported", host_os="*",
                         host_arch=["x86_64", "aarch64"],
                         backend="unsupported-windows-pe-via-dosbox",
                         base_status="Unsupported",
                         limitations=[
                             "a Windows PE executable is not a DOS MZ program; use the Wine/W4 route",
                             "DOSBox -c shell strings are never interpolated by Chimera",
                         ]))
    return routes


UNSUPPORTED_ROUTE_IDS = ("any-host-to-windows-pe-via-dosbox-unsupported",)


def main(argv=None) -> int:
    """Read-only CLI: inspect or plan a DOS artifact. Never executes."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("inspect").add_argument("input", type=Path)
    sub.add_parser("plan").add_argument("input", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "inspect":
            print(json.dumps(inspect_dos(args.input), indent=2))
            return 0
        plan = plan_dos(args.input, None)
        print(json.dumps(plan, indent=2))
        return 0 if plan["admitted"] else 1
    except (OSError, ValueError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
