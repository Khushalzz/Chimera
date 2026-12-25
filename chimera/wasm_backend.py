"""WebAssembly / WASI external runtime adapter (W9).

Chimera orchestrates existing WASI runtimes only (``wasmtime``, ``wasmer``). It never
compiles, interprets or JITs WebAssembly itself. Discovery never launches a guest; the
bounded ``--version`` / ``--help`` probes at plan time only validate flags for the
detected runtime version and fail closed when a needed flag is undocumented.

Security posture (capability-based WASI):
* no network, no ambient environment, no filesystem by default;
* Wasmtime CLI cannot express read-only preopens (upstream issue #5974 / PR #13429:
  the CLI always sets ``FilePerms::all()``), so the only preopen by default is the
  artifact's own parent directory and the resulting read-write permission is recorded
  explicitly in ``limitations``;
* ``--dir``, ``-S`` and ``allow_env`` flags are emitted only when the detected runtime's
  own ``--help`` documents them.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

from .sandbox import sanitized_env

MAX_HEADER_BYTES = 4 * 1024 * 1024
MAX_SECTIONS = 4096
MAX_LABEL_BYTES = 4096
MAX_LEB_BYTES = 5
MAX_PAYLOAD_BYTES = 1024 * 1024
MAX_IMPORTS = 4096
MAX_EXPORTS = 4096
MAX_GUEST_ARGS = 64
MAX_SHA_BYTES = 512 * 1024 * 1024
PROBE_TIMEOUT = 5.0
PROBE_LIMIT = 8192

CORE_MAGIC = b"\x00asm"
CORE_VERSION = (1).to_bytes(4, "little")
COMPONENT_VERSION = (0x0001000D).to_bytes(4, "little")  # lower 16 = 0x0d, upper 16 = layer 1

WASI_P1_MODULES = frozenset({"wasi_snapshot_preview1", "wasi_unstable"})
WASI_P2_PREFIX = "wasi:"
CORE_SECTION_NAMES = {
    0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory",
    6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data",
    12: "datacount", 13: "tag",
}
COMPONENT_SECTION_NAMES = {
    0: "custom", 1: "core-module", 2: "core-instance", 3: "core-func",
    4: "core-value", 5: "core-table", 6: "core-memory", 7: "core-global",
    8: "core-tag", 9: "instance", 10: "import", 11: "export", 12: "value",
    13: "component", 14: "alias", 15: "type", 16: "canon", 17: "start",
}
IMPORT_KIND_SKIP = {0: "index", 1: "limits", 2: "limits", 3: "globaltype", 4: "tagtype"}
EXPORT_KINDS = frozenset({0, 1, 2, 3, 4})

SAFE_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ROUTE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,120}$")
VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")

_UNSUPPORTED_ROUTE_IDS = (
    "any-host-to-wasm32-non-wasi-module-unsupported",
    "any-host-to-wasm32-component-preview2-unsupported",
)


class _Reader:
    def __init__(self, handle, size: int):
        self.handle = handle
        self.size = int(size)
        self.pos = 0

    def read(self, count: int) -> bytes:
        if count < 0 or count > self.size - self.pos or count > MAX_HEADER_BYTES:
            raise ValueError("WebAssembly header read exceeds bounded window")
        self.handle.seek(self.pos)
        data = self.handle.read(count)
        if len(data) != count:
            raise ValueError("truncated WebAssembly header")
        self.pos += count
        return data

    def u8(self) -> int:
        return self.read(1)[0]

    def leb_u32(self) -> int:
        value = 0
        shift = 0
        for index in range(MAX_LEB_BYTES):
            byte = self.u8()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                if index == MAX_LEB_BYTES - 1 and byte > 0x0F:
                    raise ValueError("oversized u32 LEB128")
                return value
            shift += 7
        raise ValueError("unterminated u32 LEB128")

    def label(self) -> str:
        length = self.leb_u32()
        if length > MAX_LABEL_BYTES:
            raise ValueError("WebAssembly name exceeds bounded length")
        raw = self.read(length)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid UTF-8 in WebAssembly name") from exc

    def skip(self, count: int) -> None:
        if count < 0 or count > self.size - self.pos:
            raise ValueError("WebAssembly section exceeds file bounds")
        self.pos += count

    def limits(self) -> tuple[int, int | None]:
        flags = self.u8()
        minimum = self.leb_u32()
        maximum = self.leb_u32() if flags & 0x01 else None
        if flags & ~0x07:
            raise ValueError("unsupported WebAssembly memory limits flags")
        return minimum, maximum

    def globaltype(self) -> None:
        self.read(2)  # valtype + mutability

    def tagtype(self) -> None:
        self.u8()  # attribute
        self.leb_u32()  # type index


def _file_sha256(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_SHA_BYTES:
        raise ValueError("artifact exceeds bounded digest limit")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_core_imports(payload: bytes) -> tuple[list[str], list[str], bool]:
    reader = _Reader(io.BytesIO(payload), len(payload))
    count = reader.leb_u32()
    if count > MAX_IMPORTS:
        raise ValueError("import section exceeds bounded entry count")
    imports: list[str] = []
    wasi = False
    for _ in range(count):
        module = reader.label()
        field = reader.label()
        kind = reader.u8()
        if kind not in IMPORT_KIND_SKIP:
            raise ValueError(f"unknown WebAssembly import kind {kind}")
        what = IMPORT_KIND_SKIP[kind]
        if what == "index":
            reader.leb_u32()
        elif what == "limits":
            reader.limits()
        elif what == "globaltype":
            reader.globaltype()
        else:
            reader.tagtype()
        imports.append(f"{module}.{field}")
        if module in WASI_P1_MODULES or module.startswith(WASI_P2_PREFIX):
            wasi = True
    return imports, [], wasi


def _parse_core_exports(payload: bytes) -> list[str]:
    reader = _Reader(io.BytesIO(payload), len(payload))
    count = reader.leb_u32()
    if count > MAX_EXPORTS:
        raise ValueError("export section exceeds bounded entry count")
    exports: list[str] = []
    for _ in range(count):
        name = reader.label()
        kind = reader.u8()
        if kind not in EXPORT_KINDS:
            raise ValueError(f"unknown WebAssembly export kind {kind}")
        reader.leb_u32()
        exports.append(name)
    return exports


def inspect_wasm(path) -> dict:
    """Read-only, bounded WebAssembly header/section inspection. Never executes."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"WebAssembly artifact not found: {target}")
    size = target.stat().st_size
    if size > MAX_SHA_BYTES:
        raise ValueError("WebAssembly artifact exceeds bounded digest limit")
    with target.open("rb") as handle:
        magic = handle.read(8)
        if len(magic) < 8 or magic[:4] != CORE_MAGIC:
            raise ValueError("not a WebAssembly module (missing \\0asm magic)")
        version = magic[4:8]
        if version == CORE_VERSION:
            container = "wasm-core-module"
        elif version == COMPONENT_VERSION:
            container = "wasm-component"
        else:
            raise ValueError(f"unsupported WebAssembly version {int.from_bytes(version, 'little')}")
        reader = _Reader(handle, min(size, MAX_HEADER_BYTES))
        reader.pos = 8
        imports: list[str] = []
        exports: list[str] = []
        sections: list[str] = []
        has_memory = False
        memory_min_pages: int | None = None
        memory_max_pages: int | None = None
        wasi_hint = False
        warnings: list[str] = []
        names = CORE_SECTION_NAMES if container == "wasm-core-module" else COMPONENT_SECTION_NAMES
        while reader.pos < reader.size:
            section_id = reader.u8()
            length = reader.leb_u32()
            name = names.get(section_id, f"section-{section_id}")
            sections.append(name)
            if len(sections) > MAX_SECTIONS:
                raise ValueError("WebAssembly section count exceeds bound")
            if length > MAX_PAYLOAD_BYTES:
                raise ValueError(f"WebAssembly {name} section exceeds bounded payload size")
            payload = reader.read(length)
            if container == "wasm-core-module" and section_id == 2:
                imports, _, wasi_hint = _parse_core_imports(payload)
            elif container == "wasm-core-module" and section_id == 7:
                exports = _parse_core_exports(payload)
            elif container == "wasm-core-module" and section_id == 5:
                sub = _Reader(io.BytesIO(payload), len(payload))
                count = sub.leb_u32()
                if count > 16:
                    raise ValueError("too many declared WebAssembly memories")
                if count:
                    has_memory = True
                    memory_min_pages, memory_max_pages = sub.limits()
            elif container == "wasm-component" and section_id in (10, 11):
                # Component-model import/export sections carry WASI interface names as
                # UTF-8 strings; detect WASI references without claiming full decoding.
                if b"wasi" in payload.lower():
                    wasi_hint = True
        if reader.pos < size:
            warnings.append("header inspection stopped at the bounded 4 MiB window")
    if container == "wasm-component":
        wasi_kind = "preview2-component" if wasi_hint else "none"
    elif wasi_hint and any(i.startswith(tuple(WASI_P1_MODULES)) or ".wasi_snapshot_preview1." in i
                           for i in imports):
        wasi_kind = "preview1"
    elif wasi_hint:
        wasi_kind = "unknown"
    else:
        wasi_kind = "none"
    if wasi_kind == "none":
        warnings.append("no WASI imports detected; only WASI modules have an external runtime route")
    return {
        "format": "WASM",
        "container": container,
        "wasm_version": 13 if container == "wasm-component" else 1,
        "wasi_kind": wasi_kind,
        "imports": imports,
        "exports": exports,
        "sections": sections,
        "has_memory": has_memory,
        "memory_min_pages": memory_min_pages,
        "memory_max_pages": memory_max_pages,
        "size_bytes": size,
        "artifact_sha256": _file_sha256(target),
        "warnings": warnings,
    }


def _probe(argv: list[str]) -> str:
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=PROBE_TIMEOUT, check=False, shell=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (proc.stdout or proc.stderr)[:PROBE_LIMIT]


def _runtime_version(exe: str) -> str:
    text = _probe([exe, "--version"])
    match = VERSION_RE.search(text)
    return match.group(1) if match else "unknown"


def _runtime_help(exe: str) -> str:
    return _probe([exe, "run", "--help"])


def _reject_dir(path: Path) -> str | None:
    try:
        resolved = path.resolve(strict=False)
    except OSError as exc:
        return f"cannot canonicalize preopen directory: {exc}"
    if resolved == Path(resolved.anchor):
        return "filesystem root cannot be preopened"
    home = Path.home().resolve()
    if resolved == home:
        return "home directory cannot be preopened"
    if os.name == "nt":
        for part in resolved.parts:
            if part.lower() in ("system32", "syswow64", "windows",
                                "program files", "program files (x86)"):
                return "system directory cannot be preopened"
    else:
        for forbidden in ("/etc", "/usr", "/bin", "/sbin", "/lib", "/System", "/Library"):
            if str(resolved) == forbidden or str(resolved).startswith(forbidden + "/"):
                return "system directory cannot be preopened"
    return None


def _base_plan(path, host) -> dict:
    return {
        "schema": 1,
        "input": str(path),
        "format": "WASM",
        "guest_os": "wasi",
        "guest_arch": "wasm32",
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
        "software_emulation": False,
        "runtime_version": None,
        "child_env_overrides": {},
        "filesystem_permissions": "none",
        "artifact_summary": None,
        "reason": None,
        "limitations": [],
    }


def _route_id(host_os: str, host_isa: str, runtime: str) -> str:
    slug = f"{host_os.lower()}-{host_isa.lower()}-to-wasm32-wasi-{runtime}"
    return slug if ROUTE_ID_RE.fullmatch(slug) else f"any-host-to-wasm32-wasi-{runtime}"


def plan_wasm(path, host, *, guest_args=(), runtime="auto", preopen_dirs=(),
              allow_env=(), allow_network=False) -> dict:
    """Build a deterministic, JSON-serializable WASI plan. Never launches a guest."""
    report = _base_plan(path, host)
    try:
        args = [str(a) for a in (guest_args or ())]
        if len(args) > MAX_GUEST_ARGS or any("\x00" in a or len(a) > 4096 for a in args):
            raise ValueError("invalid guest arguments")
        summary = inspect_wasm(path)
        report["artifact_summary"] = summary
        if summary["wasi_kind"] == "none":
            raise ValueError("not a WASI module; no external WASI runtime route is admissible")
        if summary["container"] == "wasm-component":
            raise ValueError("component-model WASI preview2 is Experimental and requires an explicit "
                             "wasmtime component-capable build; not admitted by the stable WASI plan")
        if summary["wasi_kind"] not in ("preview1",):
            raise ValueError(f"unrecognized WASI target kind {summary['wasi_kind']!r}")
        if runtime not in ("auto", "wasmtime", "wasmer"):
            raise ValueError("runtime must be 'auto', 'wasmtime' or 'wasmer'")
        candidates = ("wasmtime", "wasmer") if runtime == "auto" else (runtime,)
        exe = None
        chosen = None
        for name in candidates:
            found = shutil.which(name)
            if found:
                exe = found
                chosen = name
                break
        if exe is None:
            raise ValueError("missing runtime: install " + " or ".join(candidates)
                             + " from the official release; Chimera never installs runtimes")
        version = _runtime_version(exe)
        help_text = _runtime_help(exe)
        if not help_text:
            raise ValueError(f"{chosen} --help unavailable; refusing to guess CLI flags")
        report["runtime_version"] = version
        report["runtime"] = chosen
        report["backend"] = chosen
        report["route_id"] = _route_id(report["host_os"], report["host_arch"], chosen)

        if chosen == "wasmtime":
            if "--dir" not in help_text:
                raise ValueError("detected wasmtime does not document --dir; refusing to guess preopen flags")
            parent = Path(path).resolve().parent
            preopens = [parent] + [Path(p) for p in (preopen_dirs or ())]
            canonical: list[Path] = []
            for directory in preopens:
                why = _reject_dir(directory)
                if why:
                    raise ValueError(f"preopen directory refused: {why} ({directory})")
                resolved = directory.resolve()
                if resolved not in canonical:
                    canonical.append(resolved)
            command = [exe, "run"]
            for directory in canonical:
                command += ["--dir", str(directory)]
            env_names = [str(name) for name in (allow_env or ())]
            for name in env_names:
                if not SAFE_ENV_NAME.fullmatch(name):
                    raise ValueError(f"unsafe allow_env name: {name!r}")
            clean = sanitized_env()
            overrides = {name: clean[name] for name in env_names if name in clean}
            if overrides:
                if "-S" not in help_text or "env=" not in help_text:
                    raise ValueError("detected wasmtime does not document -S env=; refusing to forward environment")
                for name, value in overrides.items():
                    command += ["-S", f"env={name}={value}"]
            if allow_network:
                if "-S" not in help_text or "inherit-network" not in help_text:
                    raise ValueError("detected wasmtime does not document -S inherit-network; refusing network")
                command += ["-S", "inherit-network=true"]
                report["limitations"].append("network access explicitly enabled by caller")
            command.append(str(Path(path).resolve()))
            command.extend(args)
            report["child_env_overrides"] = overrides
            report["filesystem_permissions"] = (
                "read-write (wasmtime CLI cannot restrict preopens; issue #5974)")
            report["limitations"].extend([
                "WASI capability model: no network, no ambient env, no preopen by default except the artifact's parent directory",
                "wasmtime CLI always grants read-write preopens (issue #5974 / PR #13429); do not run untrusted modules with sensitive sibling files",
                "plan-time --version/--help probes launch no guest; no live execution evidence",
            ])
        else:  # wasmer
            if "run" not in help_text:
                raise ValueError("detected wasmer does not document the 'run' subcommand")
            if args or preopen_dirs or allow_env or allow_network:
                raise ValueError("wasmer adapter refuses guest args, preopens, env and network "
                                 "until its flags are verified against the installed --help")
            command = [exe, "run", str(Path(path).resolve())]
            report["filesystem_permissions"] = "none"
            report["limitations"].extend([
                "wasmer adapter is limited to a bare 'wasmer run <module>' with no guest args, preopens, env or network",
                "plan-time --version/--help probes launch no guest; no live execution evidence",
            ])
        report.update({
            "command": command,
            "admitted": True,
            "reason": f"{chosen} {version}: admitted bounded WASI preview1 module",
        })
        return report
    except (OSError, ValueError) as exc:
        report.update(admitted=False, command=None, reason=str(exc))
        return report


def run_wasm(plan, timeout, *, trust_input=False) -> int:
    """Execute one admitted WASI plan; no retry, no fallback, timeout -> 124."""
    if trust_input is not True:
        raise ValueError("run requires --trust-input; WASI execution is unsandboxed")
    if not isinstance(plan, dict) or not plan.get("admitted"):
        raise ValueError((plan or {}).get("reason") if isinstance(plan, dict) else "invalid WASI plan")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    command = plan.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(c, str) and c for c in command):
        raise ValueError("WASI plan has no valid argv")
    artifact = Path(plan["input"])
    expected = plan.get("artifact_summary", {}).get("artifact_sha256")
    if not isinstance(expected, str) or _file_sha256(artifact) != expected:
        raise ValueError("WASI artifact sha256 changed since planning; refusing to execute")
    env = sanitized_env(child_env_overrides=plan.get("child_env_overrides") or {})
    try:
        proc = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, shell=False,
                              timeout=timeout, check=False)
        return int(_child_status(proc.returncode))
    except subprocess.TimeoutExpired:
        return 124


def _child_status(code: int) -> int:
    return code if code >= 0 else 128 - code


def _route(route_id, *, host_os, host_arch, backend, base_status, limitations):
    return {
        "route_id": route_id,
        "track": 8,
        "host_os": host_os,
        "host_arch": list(host_arch),
        "guest_os": "wasi",
        "guest_arch": ["wasm32"],
        "formats": ["WASM"],
        "backend": backend,
        "runtime": backend,
        "base_status": base_status,
        "sandbox": "none",
        "requires_trust": True,
        "dependencies": [backend],
        "graphics": "none",
        "limitations": list(limitations),
        "module": "chimera.wasm_backend",
        "plan_func": "plan_wasm",
        "run_func": "run_wasm",
    }


def get_mesh_routes() -> list[dict]:
    """Static route descriptors; never claims Verified statically."""
    common = [
        "WASI preview1 core modules only; component-model preview2 is not admitted",
        "Wasmtime CLI cannot restrict preopens to read-only (issue #5974 / PR #13429)",
        "no network or ambient env by default; requires --trust-input; unsandboxed",
        "no post-launch fallback or retry",
    ]
    routes = []
    for host_os in ("Linux", "Windows", "Darwin"):
        for host_arch in ("x86_64", "aarch64"):
            for runtime in ("wasmtime", "wasmer"):
                routes.append(_route(_route_id(host_os, host_arch, runtime),
                                     host_os=host_os, host_arch=[host_arch], backend=runtime,
                                     base_status="Implemented but unverified",
                                     limitations=common + (["wasmer adapter refuses guest args and preopens"]
                                                           if runtime == "wasmer" else [])))
    routes.extend([
        _route("any-host-to-wasm32-non-wasi-module-unsupported", host_os="*",
               host_arch=["x86_64", "aarch64"], backend="unsupported-wasm-non-wasi",
               base_status="Unsupported",
               limitations=["a WebAssembly core module without WASI imports has no host OS/ABI "
                            "contract Chimera can broker; embed it in a WASI command or a host application"]),
        _route("any-host-to-wasm32-component-preview2-unsupported", host_os="*",
               host_arch=["x86_64", "aarch64"], backend="unsupported-wasm-component-preview2",
               base_status="Unsupported",
               limitations=["component-model WASI preview2 requires a component-capable runtime "
                            "and component-specific capability negotiation; not admitted by this adapter"]),
    ])
    return routes


UNSUPPORTED_ROUTE_IDS = _UNSUPPORTED_ROUTE_IDS


def main(argv=None) -> int:
    """Read-only CLI: inspect or plan a WebAssembly module. Never executes."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("inspect").add_argument("input", type=Path)
    plan_parser = sub.add_parser("plan")
    plan_parser.add_argument("input", type=Path)
    plan_parser.add_argument("--runtime", default="auto", choices=("auto", "wasmtime", "wasmer"))
    args = parser.parse_args(argv)
    try:
        if args.action == "inspect":
            print(json.dumps(inspect_wasm(args.input), indent=2))
            return 0
        plan = plan_wasm(args.input, None, runtime=args.runtime)
        print(json.dumps(plan, indent=2))
        return 0 if plan["admitted"] else 1
    except (OSError, ValueError) as exc:
        print(f"chimera: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
