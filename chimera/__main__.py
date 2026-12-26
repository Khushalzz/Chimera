"""Chimera CLI entrypoint with explicit subcommands."""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

from . import __version__

MACHINES = {"x86_64": 62, "aarch64": 183, "riscv64": 243}


def compiler_for(target: str) -> list[str]:
    host = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    cross = shutil.which(f"{target}-linux-gnu-gcc")
    if cross:
        return [cross]
    if host == target:
        cc = shutil.which("gcc") or shutil.which("clang")
        if cc:
            return [cc]
    zig = shutil.which("zig")
    if zig:
        return [zig, "cc", "-target", f"{target}-linux-musl"]
    if importlib.util.find_spec("ziglang") is not None:
        return [sys.executable, "-m", "ziglang", "cc", "-target", f"{target}-linux-musl"]
    clang = shutil.which("clang")
    if clang:
        return [clang, f"--target={target}-linux-gnu"]
    raise RuntimeError(f"No compiler for {target}; install matching GNU cross compiler or Zig.")


def verify_target(path: Path, target: str) -> None:
    """Verify little-endian ELF64 executable machine and no dynamic interpreter."""
    with path.open("rb") as f:
        header = f.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError("Compiler output is not little-endian ELF64")
        e_type, machine = struct.unpack_from("<HH", header, 16)
        if e_type not in (2, 3) or machine != MACHINES[target]:
            raise ValueError(f"Expected {target} executable, got ELF type {e_type}, machine {machine}")
        phoff = struct.unpack_from("<Q", header, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", header, 54)
        if phentsize != 56 or phnum == 0 or phoff + phnum * phentsize > path.stat().st_size:
            raise ValueError("Invalid program header table")
        entry = struct.unpack_from("<Q", header, 24)[0]
        executable_entry = False
        f.seek(phoff)
        for _ in range(phnum):
            ph = f.read(phentsize)
            kind, flags = struct.unpack_from("<II", ph)
            if kind == 3:
                raise ValueError("Unexpected dynamic interpreter in static output")
            if kind == 1 and flags & 1:
                vaddr = struct.unpack_from("<Q", ph, 16)[0]
                memsz = struct.unpack_from("<Q", ph, 40)[0]
                executable_entry |= vaddr <= entry < vaddr + memsz
        if not executable_entry:
            raise ValueError("Target entry point is outside executable segments")


def translate(
    source: Path,
    output: Path,
    target: str,
    *,
    opt_verify: bool = False,
    freestanding: bool = False,
    dynamic_calls: bool = False,
    guest_argv: tuple[bytes, ...] | None = None,
    allow_vector: bool = False,
    allow_linux_runtime: bool = False,
) -> None:
    try:
        from .elf import load_supported_elf
        from .lift import emit_c
    except ImportError as exc:
        raise RuntimeError(
            "Legacy AOT translator is archived in archive/lifter-research/ and requires optional research dependencies."
        ) from exc
    if source.resolve() == output.resolve() or (output.exists() and source.samefile(output)):
        raise ValueError("Input and output must be different files")
    if output.exists():
        raise ValueError("Output exists; choose a new output path")
    image = (
        load_supported_elf(source, allow_tls_metadata=True)
        if allow_linux_runtime and guest_argv is not None
        else load_supported_elf(source)
    )
    if allow_linux_runtime and (freestanding or dynamic_calls or opt_verify):
        raise ValueError("virtual Linux runtime AOT opt-in does not support freestanding, dynamic calls or optimizer proof yet")
    if allow_vector and (freestanding or dynamic_calls or opt_verify):
        raise ValueError("vector AOT opt-in does not support freestanding, dynamic calls or optimization proof yet")
    if freestanding and target != "aarch64":
        raise ValueError("freestanding output bridge requires AArch64 target")
    if guest_argv is None:
        c_source = emit_c(
            image,
            opt_verify=opt_verify,
            freestanding=freestanding,
            dynamic_calls=dynamic_calls,
            allow_vector=allow_vector,
            allow_linux_runtime=allow_linux_runtime,
        )
    else:
        if opt_verify or freestanding or dynamic_calls:
            raise ValueError("guest entry cannot be combined with those translation options yet")
        from .linux_guest_abi import lift_x86_process
        from .c_lowerer import emit_c as emit_ir_c
        c_source = emit_ir_c(
            lift_x86_process(image, guest_argv, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)
        )
    compiler = compiler_for(target)
    if not output.parent.is_dir():
        raise ValueError(f"Output directory does not exist: {output.parent}")
    with tempfile.TemporaryDirectory(prefix=".chimera-", dir=output.parent) as td:
        work = Path(td)
        cfile, elf = work / "translated.c", work / "translated.elf"
        cfile.write_text(c_source, encoding="utf-8")
        env = os.environ.copy()
        env.setdefault("ZIG_LOCAL_CACHE_DIR", str(work / "zig-local"))
        env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(work / "zig-global"))
        cmd = compiler + ["-std=c11", "-O2", "-static"]
        if freestanding:
            cmd += [
                "-ffreestanding", "-fno-builtin", "-fno-pie", "-no-pie", "-nostdlib",
                "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-Wl,-e,_start", "-Wl,--build-id=none", "-s",
            ]
        cmd += [str(cfile), "-o", str(elf)]
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True, env=env, timeout=180)
        if proc.returncode:
            raise RuntimeError(f"C compilation failed ({proc.returncode}):\n{proc.stderr.strip()}")
        verify_target(elf, target)
        elf.chmod(0o755)
        if output.exists():
            raise ValueError("Output already exists")
        os.link(elf, output)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chimera",
        description=f"Chimera v{__version__} — Deterministic cross-platform execution orchestration engine and stdio MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"chimera {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.add_parser("inspect", aliases=["probe"], add_help=False, help="Inspect binary format and architecture metadata")
    sub.add_parser("explain", add_help=False, help="Plan and explain deterministic execution routing without launching")
    sub.add_parser("run", add_help=False, help="Execute a trusted local binary through one selected backend")
    sub.add_parser("plan", add_help=False, help="Plan execution for an explicit --backend without launching")
    sub.add_parser("setup", add_help=False, help="Plan or install optional Ubuntu Noble QEMU-user runtime")
    sub.add_parser("mcp", add_help=False, help="Start the local stdio Model Context Protocol (MCP) server")
    sub.add_parser("register-binfmt", add_help=False, help="Dry-run or inspect Linux binfmt_misc registration policy")
    sub.add_parser("capabilities", add_help=False, help="Show the unified runtime compatibility matrix (--matrix)")
    sub.add_parser("compile", add_help=False, help="Translate an x86-64 ELF or PE32+ executable to native ARM64/Android")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    if argv == ["--version"]:
        parser.parse_args(argv)
    if not argv or argv[0] in ("-h", "--help"):
        parser.print_help()
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd in ("inspect", "probe"):
        from .metadata import main as metadata_main
        return metadata_main(rest)
    if cmd == "mcp":
        from .mcp_server import main as mcp_main
        return mcp_main(rest)
    if cmd == "setup":
        from .setup_runtime import main as setup_main
        return setup_main(rest)
    if cmd == "register-binfmt":
        from .binfmt import main as binfmt_main
        return binfmt_main(rest)
    if cmd == "capabilities":
        from .mesh_registry import main as mesh_main
        return mesh_main(rest)
    if cmd == "compile":
        compile_script = Path(__file__).resolve().parents[1] / "tools" / "v2" / "chimera_compile.py"
        return subprocess.run([sys.executable, str(compile_script), *rest], check=False).returncode
    if cmd in ("run", "explain", "plan"):
        options = argv[:argv.index("--")] if "--" in argv else argv
        explicit = any(a == "--backend" or a.startswith("--backend=") for a in options)
        if cmd in ("run", "explain") and not explicit:
            from .router import main as route_main
            return route_main(argv)
        from .runner import main as runner_main
        return runner_main(argv)
    parser.error(f"unknown command: {cmd!r} (choose from inspect, probe, explain, run, plan, setup, mcp, register-binfmt, capabilities)")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
