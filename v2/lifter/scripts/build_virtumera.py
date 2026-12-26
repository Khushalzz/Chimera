#!/usr/bin/env python3
"""Build and verify only the repository's original VirtuMera game demo."""
import argparse
import hashlib
import inspect
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GAME = ROOT / "examples" / "virtumera"
TARGETS = ("x86_64", "aarch64", "riscv64")
FLAGS = [
    "-ffreestanding", "-fno-builtin", "-fno-pie", "-fno-pic",
    "-fno-stack-protector", "-fno-tree-vectorize",
    "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
    "-fno-optimize-sibling-calls", "-fno-if-conversion",
    "-fno-if-conversion2", "-fno-jump-tables", "-fno-tree-switch-conversion",
    "-mno-red-zone",
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, *, checked=False):
    result = subprocess.run([str(a) for a in args], timeout=240,
                            capture_output=True)
    if checked and result.returncode != 0:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): "
                           + result.stderr.decode("utf-8", errors="replace"))
    return result


def require_tools():
    if (platform.system() != "Linux" or
            platform.machine().lower() not in ("x86_64", "amd64")):
        raise RuntimeError("Build and reference execution require x86-64 Linux.")
    names = ("gcc", "as", "ld", "qemu-aarch64", "qemu-riscv64")
    tools = {name: shutil.which(name) for name in names}
    missing = [name for name, path in tools.items() if not path]
    if missing:
        raise RuntimeError("Missing required tools: " + ", ".join(missing))
    return tools


def version_probe(command):
    # Version probing is recorded evidence, not a build/translation admission gate.
    # Use a short timeout and record an explicit failure rather than invent a version.
    try:
        result = subprocess.run([str(a) for a in command], timeout=10,
                                capture_output=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "unavailable", "error": type(exc).__name__}
    if result.returncode != 0:
        return {"status": "unavailable", "exit_status": result.returncode}
    lines = (result.stdout or result.stderr).decode("utf-8", errors="replace").splitlines()
    first = next((line.strip() for line in lines if line.strip()), "")
    return ({"status": "ok", "version": first} if first else
            {"status": "unavailable", "error": "empty version output"})


def compiler_version(command):
    # Zig's compiler compatibility mode reports Clang's version; record Zig
    # itself as well, since both inform reproducibility.
    result = {"compiler": version_probe([*command, "--version"])}
    if len(command) >= 4 and command[1:4] == ["-m", "ziglang", "cc"]:
        result["zig"] = version_probe([*command[:3], "version"])
    elif len(command) >= 2 and command[1] == "cc" and Path(command[0]).name == "zig":
        result["zig"] = version_probe([command[0], "version"])
    return result


def capture(out, label, path, command, arch, emulator=None):
    result = run(command)
    stdout = out / (label + ".stdout")
    stderr = out / (label + ".stderr")
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    record = {
        "elf": path.name,
        "architecture": arch,
        "sha256": sha256(path),
        "size_bytes": path.stat().st_size,
        "execution": "native" if emulator is None else emulator + " (execution oracle)",
        "exit_status": result.returncode,
        "stdout": stdout.name,
        "stdout_sha256": sha256(stdout),
        "stderr": stderr.name,
        "stderr_sha256": sha256(stderr),
    }
    return record, (result.stdout, result.stderr, result.returncode)


def build(out, moves):
    if out.exists() or out.is_symlink():
        raise FileExistsError(f"Output already exists: {out}")
    tools = require_tools()
    # Permit launching this script directly from any working directory.
    sys.path.insert(0, str(ROOT))
    from chimera.__main__ import compiler_for, translate, verify_target
    if "guest_argv" not in inspect.signature(translate).parameters:
        raise RuntimeError("CHIMERA's guest_argv integration is required.")
    compilers = {target: compiler_for(target) for target in TARGETS}
    # mkdir is exclusive, and we never delete or replace an existing directory.
    # A failed build can be inspected, and retried using a new output path.
    out.mkdir(parents=False, exist_ok=False)
    original = out / "virtumera-source-x86"
    entry, game = out / "entry.o", out / "game.o"
    source_files = (GAME / "entry_argv.S", GAME / "virtumera.c")
    for cmd in (
        [tools["as"], "--64", "-o", entry, source_files[0]],
        [tools["gcc"], "-c", "-O1", *FLAGS, source_files[1], "-o", game],
        [tools["ld"], "-m", "elf_x86_64", "-s", "-static",
         "--build-id=none", "-o", original, entry, game],
    ):
        run(cmd, checked=True)
    verify_target(original, "x86_64")
    args = () if moves is None else (moves,)
    guest_argv = (os.fsencode(original), *(m.encode("ascii") for m in args))
    reference, expected = capture(out, "source", original,
                                  [original, *args], "x86_64")
    # A puzzle failure (status 1) is a legitimate game outcome, not a build failure.
    if expected[1] or expected[2] not in (0, 1):
        raise RuntimeError("Unexpected native game result; see source.stdout/stderr.")
    artifacts = {}
    for target in TARGETS:
        path = out / ("virtumera-chimera-" + target)
        translate(original, path, target, guest_argv=guest_argv)
        verify_target(path, target)
        emulator = None if target == "x86_64" else "qemu-" + target
        command = [path] if emulator is None else [tools[emulator], path]
        record, actual = capture(out, target, path, command, target, emulator)
        record["exact_parity"] = actual == expected
        artifacts[target] = record
    parity = all(record["exact_parity"] for record in artifacts.values())
    manifest = {
        "schema": 1,
        "game": "VirtuMera",
        "moves": moves,
        "guest_argv_hex": [arg.hex() for arg in guest_argv],
        "source_files_sha256": {p.name: sha256(p) for p in source_files},
        "compiler_commands": compilers,
        "tool_versions": {name: version_probe([path, "--version"])
                          for name, path in tools.items()},
        "compiler_versions": {target: compiler_version(command)
                              for target, command in compilers.items()},
        "source": reference,
        "translations": artifacts,
        "exact_parity": parity,
        "translation_backend": "CHIMERA AOT; no QEMU translation fallback",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                        encoding="utf-8")
    sys.stdout.write(expected[0].decode("ascii"))
    print(f"Exact stdout/stderr/exit parity: {parity}; manifest: {out / 'manifest.json'}",
          file=sys.stderr)
    return 0 if parity else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True,
                        help="a new directory (its parent must already exist)")
    parser.add_argument("--moves", help="0-8 uppercase R/L/U/D moves; omitted = default")
    options = parser.parse_args(argv)
    if options.moves is not None and (len(options.moves) > 8 or
                                    any(c not in "RLUD" for c in options.moves)):
        parser.error("--moves accepts only 0-8 uppercase R/L/U/D characters")
    try:
        return build(options.out.absolute(), options.moves)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError,
            ImportError) as exc:
        print(f"VirtuMera build failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
