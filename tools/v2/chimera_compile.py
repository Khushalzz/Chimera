"""Unified Chimera v2 compiler CLI (`chimera compile`).

Inspects an input x86-64 ELF or PE32+ executable, selects the matching frontend,
lifts into validated shared Chimera IR, invokes the Rust ARM64 native backend
(`chimera-native`), links for the selected target (`aarch64-linux-android` or
`aarch64-linux-musl`), and validates the generated executable.

Strict admission is the default. Unsupported-path traps require an explicit
experimental flag and emit a loud warning.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
LIFTER = ROOT / "v2" / "lifter"
TOOLS_V2 = ROOT / "tools" / "v2"


def _ensure_paths() -> None:
    for p in (str(LIFTER), str(TOOLS_V2)):
        if p not in sys.path:
            sys.path.insert(0, p)


class CompileError(RuntimeError):
    """Structured compiler failure with diagnostic category."""

    def __init__(self, category: str, message: str, *, hint: str | None = None,
                 detail: dict | None = None):
        super().__init__(message)
        self.category = category
        self.hint = hint
        self.detail = detail


def detect_binary_format(path: Path) -> str:
    """Detect whether *path* is a supported ELF64 or PE32+ executable."""
    if not path.exists():
        raise CompileError("input_missing", f"input file not found: {path}")
    if not path.is_file():
        raise CompileError("input_invalid", f"input path is not a regular file: {path}")
    data = path.read_bytes()
    if len(data) < 64:
        raise CompileError("format_error", f"{path}: file too small ({len(data)} bytes) to be ELF or PE")
    if data[:4] == b"\x7fELF":
        if data[:7] != b"\x7fELF\x02\x01\x01":
            raise CompileError("format_error", f"{path}: only 64-bit little-endian ELF is supported")
        e_machine = struct.unpack_from("<H", data, 18)[0]
        if e_machine != 62:
            raise CompileError("format_error", f"{path}: unsupported ELF e_machine={e_machine} (expected x86-64=62)")
        return "elf"
    if data[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
            raise CompileError("format_error", f"{path}: MZ header without valid PE signature")
        machine = struct.unpack_from("<H", data, pe_off + 4)[0]
        if machine != 0x8664:
            raise CompileError("format_error", f"{path}: unsupported PE machine=0x{machine:04x} (expected x86-64=0x8664)")
        return "pe"
    raise CompileError("format_error", f"{path}: unrecognized binary format (expected x86-64 ELF or PE32+)")


def find_chimera_native(explicit: Path | None = None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    env_bin = os.environ.get("CHIMERA_NATIVE")
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.extend([
        ROOT / "rust" / "target" / "release" / "chimera-native",
        ROOT / "rust" / "target" / "debug" / "chimera-native",
    ])
    which = shutil.which("chimera-native")
    if which:
        candidates.append(Path(which))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise CompileError(
        "toolchain_missing",
        "chimera-native Rust backend binary not found",
        hint="Build it with: (cd rust && cargo build --locked -p chimera-codegen)",
    )


def find_target_compiler(target: str, *, api_level: int = 28, explicit: str | None = None) -> str:
    if explicit:
        p = Path(explicit)
        if p.exists() or shutil.which(explicit):
            return explicit
        raise CompileError("toolchain_missing", f"specified --cc compiler not found: {explicit}")
    if target == "aarch64-linux-android":
        env_cc = os.environ.get("CHIMERA_ANDROID_CC")
        if env_cc and (Path(env_cc).exists() or shutil.which(env_cc)):
            return env_cc
        ndk_roots = [
            ROOT / "build" / "sprint2" / "android-ndk-r30",
            *(Path(p) for p in (os.environ.get("ANDROID_NDK_HOME"), os.environ.get("ANDROID_NDK_ROOT")) if p),
        ]
        for ndk in ndk_roots:
            cand = ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin" / f"aarch64-linux-android{api_level}-clang"
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        which = shutil.which(f"aarch64-linux-android{api_level}-clang")
        if which:
            return which
        raise CompileError(
            "toolchain_missing",
            f"Android NDK clang driver (aarch64-linux-android{api_level}-clang) not found",
            hint="Set ANDROID_NDK_HOME or --cc, or install NDK r30 under build/sprint2/android-ndk-r30/",
        )
    if target == "aarch64-linux-musl":
        env_cc = os.environ.get("CHIMERA_MUSL_CC")
        if env_cc and (Path(env_cc).exists() or shutil.which(env_cc)):
            return env_cc
        zig = shutil.which("zig")
        if zig:
            return zig
        venv_zig = Path(sys.prefix) / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages" / "ziglang" / "zig"
        if venv_zig.is_file() and os.access(venv_zig, os.X_OK):
            return str(venv_zig)
        if importlib.util.find_spec("ziglang") is not None:
            import ziglang
            pkg_zig = Path(ziglang.__file__).resolve().parent / "zig"
            if pkg_zig.is_file() and os.access(pkg_zig, os.X_OK):
                return str(pkg_zig)
        clang = shutil.which("aarch64-linux-gnu-clang") or shutil.which("clang")
        if clang:
            return clang
        raise CompileError(
            "toolchain_missing",
            "no AArch64 linker/compiler found (Zig or Clang)",
            hint="Install ziglang in the Python environment or pass --cc",
        )
    raise CompileError("invalid_target", f"unsupported target: {target}")


def validate_compiled_executable(path: Path, target: str) -> dict:
    """Validate ELF64 AArch64 headers, segments, entry point, and interpreter."""
    data = path.read_bytes()
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise CompileError("validation_error", f"{path}: output is not little-endian ELF64")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_machine != 183:
        raise CompileError("validation_error", f"{path}: expected AArch64 (183), got e_machine={e_machine}")
    e_entry, e_phoff = struct.unpack_from("<QQ", data, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize != 56 or e_phnum == 0 or e_phoff + e_phnum * e_phentsize > len(data):
        raise CompileError("validation_error", f"{path}: invalid ELF64 program header table")

    interp = None
    exec_entry = False
    load_aligns: list[int] = []
    for i in range(e_phnum):
        ph = data[e_phoff + i * e_phentsize: e_phoff + (i + 1) * e_phentsize]
        p_type, p_flags = struct.unpack_from("<II", ph, 0)
        p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<QQQQQQ", ph, 8)
        if p_type == 3:  # PT_INTERP
            if p_offset + p_filesz > len(data):
                raise CompileError("validation_error", f"{path}: PT_INTERP extends past EOF")
            interp = data[p_offset:p_offset + p_filesz].rstrip(b"\0").decode("ascii", "replace")
        elif p_type == 1:  # PT_LOAD
            load_aligns.append(p_align)
            if p_flags & 1:
                if p_vaddr <= e_entry < p_vaddr + p_memsz:
                    exec_entry = True

    if not exec_entry:
        raise CompileError("validation_error", f"{path}: entry point 0x{e_entry:x} outside executable PT_LOAD")
    if target == "aarch64-linux-android":
        if e_type != 3 or interp != "/system/bin/linker64":
            raise CompileError(
                "validation_error",
                f"{path}: Android executable must be ET_DYN PIE with /system/bin/linker64 (got type={e_type}, interp={interp!r})",
            )
    else:
        if interp is not None:
            raise CompileError("validation_error", f"{path}: unexpected dynamic interpreter {interp!r} in static musl build")

    return {
        "elf_type": "ET_DYN" if e_type == 3 else "ET_EXEC",
        "machine": "aarch64",
        "interpreter": interp,
        "load_alignments": sorted(set(load_aligns)),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def compile_binary(
    input_path: Path,
    output_path: Path,
    *,
    target: str = "aarch64-linux-android",
    cc: str | None = None,
    native_bin: Path | None = None,
    api_level: int = 28,
    specialize_argv: bool = False,
    guest_args: tuple[str, ...] = (),
    raw_entry: bool = False,
    allow_vector: bool = True,
    linux_runtime: bool = True,
    allow_unsupported_traps: bool = False,
    permitted_dirs: tuple[str, ...] = (),
    emit_ir: Path | None = None,
    emit_asm: Path | None = None,
    keep_temps: bool = False,
    force: bool = False,
) -> dict:
    _ensure_paths()
    from chimera.x86_lifter import Unimplemented, Unsupported
    from chimera.ir import schema as ir_schema
    from ir_export import export_program, lift_elf_to_program, lift_pe_to_program, runtime_payload

    if input_path.resolve() == output_path.resolve():
        raise CompileError("output_invalid", "input and output paths must differ")
    if output_path.exists() and not force:
        raise CompileError("output_exists", f"output already exists: {output_path} (pass --force to overwrite)")
    if not output_path.parent.is_dir():
        raise CompileError("output_invalid", f"output directory does not exist: {output_path.parent}")
    if permitted_dirs and not linux_runtime:
        raise CompileError("invalid_options", "--allow-dir requires the Linux runtime")

    fmt = detect_binary_format(input_path)
    if permitted_dirs and fmt != "elf":
        raise CompileError("invalid_options", "--allow-dir is only supported for ELF inputs")
    native = find_chimera_native(native_bin)
    compiler = find_target_compiler(target, api_level=api_level, explicit=cc)

    if allow_unsupported_traps:
        print(
            "WARNING: --allow-unsupported-traps is experimental; unimplemented instructions/services emit terminal traps (status 125) instead of strict rejection.",
            file=sys.stderr,
        )

    try:
        if fmt == "elf":
            guest_argv = None if raw_entry else (os.fsencode(str(input_path)), *(os.fsencode(a) for a in guest_args))
            program = lift_elf_to_program(
                str(input_path),
                allow_vector=allow_vector,
                allow_linux_runtime=linux_runtime,
                guest_argv=guest_argv,
                allow_unsupported_traps=allow_unsupported_traps,
            )
            # Read-only host directories are a translation-time capability of the output binary.
            program = dataclasses.replace(program, permitted_dirs=tuple(permitted_dirs))
            ir_schema.validate(program)
            if not raw_entry and linux_runtime and not specialize_argv:
                from chimera.elf import load_supported_elf
                payload = runtime_payload(program, load_supported_elf(str(input_path), allow_tls_metadata=True))
            else:
                payload = export_program(program)
        else:
            if allow_unsupported_traps:
                raise CompileError("invalid_options", "--allow-unsupported-traps is not supported for PE inputs")
            if guest_args or specialize_argv:
                raise CompileError("invalid_options", "PE runtime command-line specialization flags are not supported yet")
            program = lift_pe_to_program(str(input_path))
            ir_schema.validate(program)
            payload = export_program(program)
    except Unimplemented as exc:
        detail = {"pc": None if exc.pc is None else hex(exc.pc), "text": exc.text}
        raise CompileError(
            f"unimplemented_{exc.kind}",
            str(exc),
            hint="Strict mode rejected an unimplemented instruction/syscall (use --allow-unsupported-traps only for experimental trapping).",
            detail=detail,
        ) from exc
    except Unsupported as exc:
        raise CompileError("admission_error", str(exc)) from exc
    except (ValueError, ir_schema.InvalidIR) as exc:
        raise CompileError("admission_error", str(exc)) from exc

    trap_classes = {"guest_halt": [], "unimplemented_instruction": [], "unimplemented_service": []}
    for b in payload["blocks"]:
        op = b["terminator"].get("op")
        if op == "guest_trap":
            trap_classes["guest_halt"].append(hex(b["key"]["pc"]))
        elif op == "unimplemented_trap":
            trap_classes["unimplemented_" + b["terminator"]["kind"]].append(
                {"pc": hex(b["key"]["pc"]), "text": b["terminator"]["text"]}
            )
    trap_pcs = sorted(
        {pc for entries in trap_classes.values() for pc in
         (entries if entries and isinstance(entries[0], str) else [e["pc"] for e in entries])}
    )

    with tempfile.TemporaryDirectory(prefix=".chimera-compile-", dir=output_path.parent) as td:
        work = Path(td)
        ir_file = work / "program.ir.json"
        ir_file.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        if emit_ir is not None:
            emit_ir.parent.mkdir(parents=True, exist_ok=True)
            emit_ir.write_text(ir_file.read_text(encoding="utf-8"), encoding="utf-8")

        stage_out = work / output_path.name
        cmd = [str(native), str(ir_file), "--output", str(stage_out), "--target", target, "--cc", compiler]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            raise CompileError(
                "codegen_error",
                f"chimera-native failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
            )

        asm_stage = stage_out.with_suffix(".chimera.S")
        obj_stage = stage_out.with_suffix(".chimera.o")
        if emit_asm is not None and asm_stage.exists():
            emit_asm.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(asm_stage, emit_asm)
        if keep_temps:
            for src_tmp in (ir_file, asm_stage, obj_stage):
                if src_tmp.exists():
                    dest_tmp = output_path.with_name(f"{output_path.name}.{src_tmp.name}")
                    shutil.copy2(src_tmp, dest_tmp)

        validation = validate_compiled_executable(stage_out, target)
        stage_out.chmod(0o755)
        if output_path.exists() and force:
            output_path.unlink()
        os.replace(stage_out, output_path)

    return {
        "ok": True,
        "input": str(input_path),
        "input_format": fmt,
        "input_sha256": hashlib.sha256(input_path.read_bytes()).hexdigest(),
        "output": str(output_path),
        "target": target,
        "strict": not allow_unsupported_traps,
        "experimental_unsupported_traps": allow_unsupported_traps,
        "permitted_dirs": list(permitted_dirs),
        "blocks": len(payload["blocks"]),
        "effects": sum(len(b["effects"]) for b in payload["blocks"]),
        "guest_trap_pcs": trap_pcs,
        "trap_classes": trap_classes,
        "validation": validation,
        "toolchain": {"native_backend": str(native), "cc": compiler},
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chimera compile",
        description="Translate an x86-64 ELF or PE32+ executable into native ARM64 machine code.",
    )
    parser.add_argument("input", type=Path, help="Input x86-64 ELF or PE32+ executable")
    parser.add_argument(
        "--target",
        required=True,
        choices=("aarch64-linux-android", "aarch64-linux-musl"),
        help="Target ARM64 ABI/executable format",
    )
    parser.add_argument("--output", "-o", required=True, type=Path, help="Output executable path")
    parser.add_argument("--cc", help="Explicit target C/ASM linker driver (Zig, Clang, or NDK clang)")
    parser.add_argument("--native-bin", type=Path, help="Explicit path to chimera-native binary")
    parser.add_argument("--api-level", type=int, default=28, help="Android NDK API level (default: 28)")
    parser.add_argument("--specialize-argv", action="store_true", help="Embed fixed argv stack instead of runtime argv")
    parser.add_argument("--guest-arg", action="append", default=[], help="Guest argument for --specialize-argv")
    parser.add_argument("--raw-entry", action="store_true", help="Lift ELF from raw _start without Linux process stack")
    parser.add_argument("--no-vector", action="store_true", help="Disallow vector/NEON IR admission")
    parser.add_argument("--no-linux-runtime", action="store_true", help="Disable virtual Linux runtime services")
    parser.add_argument(
        "--allow-unsupported-traps",
        action="store_true",
        help="Experimental: emit terminal guest traps (exit 125) for unimplemented instructions/services",
    )
    parser.add_argument(
        "--allow-dir",
        action="append",
        default=[],
        metavar="DIR",
        help="Permit read-only guest file opens under absolute DIR (repeatable; fixed at translation time)",
    )
    parser.add_argument("--emit-ir", type=Path, help="Save intermediate Chimera IR JSON to path")
    parser.add_argument("--emit-asm", type=Path, help="Save generated ARM64 assembly to path")
    parser.add_argument("--keep-temps", action="store_true", help="Preserve intermediate IR/S/o artifacts beside output")
    parser.add_argument("--force", "-f", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary/error to stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        report = compile_binary(
            args.input,
            args.output,
            target=args.target,
            cc=args.cc,
            native_bin=args.native_bin,
            api_level=args.api_level,
            specialize_argv=args.specialize_argv,
            guest_args=tuple(args.guest_arg),
            raw_entry=args.raw_entry,
            allow_vector=not args.no_vector,
            linux_runtime=not args.no_linux_runtime,
            allow_unsupported_traps=args.allow_unsupported_traps,
            permitted_dirs=tuple(args.allow_dir),
            emit_ir=args.emit_ir,
            emit_asm=args.emit_asm,
            keep_temps=args.keep_temps,
            force=args.force,
        )
    except CompileError as exc:
        if args.json:
            payload = {"ok": False, "category": exc.category, "error": str(exc), "hint": exc.hint}
            if exc.detail:
                payload["detail"] = exc.detail
            print(json.dumps(payload, indent=2))
        else:
            print(f"chimera compile [{exc.category}]: {exc}", file=sys.stderr)
            if exc.hint:
                print(f"hint: {exc.hint}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        v = report["validation"]
        print(
            f"compiled {report['input_format'].upper()} ({report['blocks']} blocks, "
            f"strict={report['strict']}) -> {report['output']} "
            f"[{report['target']}, {v['elf_type']}, {v['size_bytes']} bytes, sha256={v['sha256'][:12]}...]"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
