"""Multi-architecture QEMU user-mode planning, ELF precheck and sysroot validation.

This module extends Track 1 beyond the legacy x86_64/aarch64/riscv64 ELF64
little-endian subset without weakening ``runner.elf_metadata`` for legacy
callers. Planning never launches a guest. Execution (``run_qemu_plan``) runs one
already-admitted command via ``runner._child_status`` with ``shell=False``, a
sanitized environment and optional bwrap sandbox; it never retries or falls
back to another backend after launch.

Host ISA / native policy:
- Same-ISA ELF (e.g. x86_64 guest on x86_64 host) is refused by
  ``plan_qemu_linux`` unless the caller explicitly passes
  ``allow_same_isa_qemu=True``; native execution belongs to ``native`` backend.
- 32-bit x86 (``x86``) on x86-64 Linux conservatively selects ``qemu-i386``
  by default because kernel IA32 emulation may be disabled. Explicit
  ``prefer_native_32=True`` opts into native IA32 execution (requires executable
  bit and host x86_64) and is never used as an automatic fallback.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path, PurePosixPath
import platform
import stat
import struct

from .runtime_registry import runtime_tool


@dataclass(frozen=True)
class ArchSpec:
    guest_arch: str
    family: str
    machine: int
    bits: int
    endian: str
    qemu_names: tuple[str, ...]
    triplets: tuple[str, ...]
    loaders: tuple[str, ...]
    notes: str = ""


ARCH_SPECS: dict[str, ArchSpec] = {
    spec.guest_arch: spec
    for spec in (
        ArchSpec("x86_64", "x86_64", 62, 64, "little", ("qemu-x86_64",),
                 ("x86_64-linux-gnu",), ("/lib64/ld-linux-x86-64.so.2",)),
        ArchSpec("x86", "x86", 3, 32, "little", ("qemu-i386",),
                 ("i386-linux-gnu", "i686-linux-gnu"), ("/lib/ld-linux.so.2",),
                 "32-bit i386/i686; canonical label 'x86' (aliases i386/i686)"),
        ArchSpec("aarch64", "aarch64", 183, 64, "little", ("qemu-aarch64",),
                 ("aarch64-linux-gnu",), ("/lib/ld-linux-aarch64.so.1",)),
        ArchSpec("arm", "arm", 40, 32, "little", ("qemu-arm",),
                 ("arm-linux-gnueabihf", "arm-linux-gnueabi"),
                 ("/lib/ld-linux-armhf.so.3", "/lib/ld-linux.so.3"),
                 "Hard-float uses ld-linux-armhf.so.3; soft-float uses ld-linux.so.3; exact PT_INTERP path matched in sysroot"),
        ArchSpec("riscv64", "riscv64", 243, 64, "little", ("qemu-riscv64",),
                 ("riscv64-linux-gnu",),
                 ("/lib/ld-linux-riscv64-lp64d.so.1", "/lib/ld-linux-riscv64-lp64.so.1")),
        ArchSpec("ppc64", "ppc64", 21, 64, "big", ("qemu-ppc64",),
                 ("ppc64-linux-gnu",), ("/lib/ld64.so.1", "/lib64/ld64.so.1"), "Big-endian 64-bit PowerPC"),
        ArchSpec("ppc64le", "ppc64", 21, 64, "little", ("qemu-ppc64el", "qemu-ppc64"),
                 ("powerpc64le-linux-gnu", "ppc64le-linux-gnu"),
                 ("/lib64/ld64.so.2", "/lib/ld64.so.2"),
                 "Little-endian 64-bit PowerPC; distro may ship qemu-ppc64el or dual-endian qemu-ppc64"),
        ArchSpec("ppc", "ppc", 20, 32, "big", ("qemu-ppc",),
                 ("powerpc-linux-gnu",), ("/lib/ld.so.1",), "32-bit big-endian PowerPC"),
        ArchSpec("mips64", "mips64", 8, 64, "big", ("qemu-mips64",),
                 ("mips64-linux-gnuabi64",), ("/lib64/ld.so.1",), "Big-endian MIPS64 n64 ABI"),
        ArchSpec("mips64el", "mips64", 8, 64, "little", ("qemu-mips64el",),
                 ("mips64el-linux-gnuabi64",), ("/lib64/ld.so.1",), "Little-endian MIPS64 n64 ABI"),
        ArchSpec("mips", "mips", 8, 32, "big", ("qemu-mips",),
                 ("mips-linux-gnu",), ("/lib/ld.so.1",), "Big-endian MIPS o32 ABI; n32 (/lib32/ld.so.1) refused"),
        ArchSpec("mipsel", "mips", 8, 32, "little", ("qemu-mipsel",),
                 ("mipsel-linux-gnu",), ("/lib/ld.so.1",), "Little-endian MIPS o32 ABI; n32 (/lib32/ld.so.1) refused"),
        ArchSpec("s390x", "s390x", 22, 64, "big", ("qemu-s390x",),
                 ("s390x-linux-gnu",), ("/lib/ld64.so.1",), "64-bit big-endian IBM Z"),
        ArchSpec("loongarch64", "loongarch64", 258, 64, "little", ("qemu-loongarch64",),
                 ("loongarch64-linux-gnu",), ("/lib64/ld-linux-loongarch-lp64d.so.1",),
                 "64-bit little-endian LoongArch LP64D"),
    )
}

_BY_IDENT = {(s.machine, s.bits, s.endian): s for s in ARCH_SPECS.values()}

_ALL_QEMU_BASES = tuple(dict.fromkeys(
    name for spec in ARCH_SPECS.values() for name in spec.qemu_names
))
ALL_QEMU_USER_COMMANDS: tuple[str, ...] = tuple(
    base + suffix for base in _ALL_QEMU_BASES for suffix in ("", "-static")
)

UNSUPPORTED_ROUTE_IDS: list[str] = [
    "windows-native-to-linux-aarch64-qemu",
    "darwin-to-linux-multiarch-qemu",
    "linux-to-linux-armeb-qemu",
    "linux-to-linux-mips-n32-abi-qemu",
    "windows-wsl-to-linux-ppc64le-qemu",
    "windows-wsl-to-linux-s390x-qemu",
]

_ELF_HDR = {
    (32, "<"): struct.Struct("<16sHHIIIIIHHHHHH"),
    (64, "<"): struct.Struct("<16sHHIQQQIHHHHHH"),
    (32, ">"): struct.Struct(">16sHHIIIIIHHHHHH"),
    (64, ">"): struct.Struct(">16sHHIQQQIHHHHHH"),
}
def _phdr_struct(bits: int, p: str) -> struct.Struct:
    fmt = "IIIIIIII" if bits == 32 else "IIQQQQQQ"
    return struct.Struct(p + fmt)


def normalize_guest_arch(name: str) -> str:
    key = str(name).lower().strip()
    if key in ("amd64", "x86_64", "x64"):
        return "x86_64"
    if key in ("i386", "i486", "i586", "i686", "x86"):
        return "x86"
    if key in ("arm64", "aarch64"):
        return "aarch64"
    if key in ("armhf", "armel", "armv7", "armv7l"):
        return "arm"
    if key == "mips64le":
        return "mips64el"
    return key


def qemu_candidate_names(guest_arch: str) -> tuple[str, ...]:
    """Candidate QEMU user binary names (PATH or managed profile) for an ISA label."""
    arch = normalize_guest_arch(guest_arch)
    spec = ARCH_SPECS.get(arch)
    bases = spec.qemu_names if spec else (f"qemu-{arch}",)
    return tuple(base + suffix for base in bases for suffix in ("", "-static"))


def elf_precheck(path) -> dict:
    """Bounded ELF32/ELF64 little/big-endian precheck for QEMU-user routes.

    Returns ``{guest_arch, bits, endian, elf_type, interpreter, machine, entry}``.
    Rejects non-regular files, unsupported machine/class/endian tuples, invalid
    or unbounded program header tables, out-of-file segments, malformed or
    non-absolute ``PT_INTERP`` paths and entries outside executable PT_LOAD.
    Structural admission only; not proof of runtime compatibility.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("input must be a regular file")
        size = info.st_size
        ident = f.read(16)
        if len(ident) != 16 or ident[:4] != b"\x7fELF":
            raise ValueError("not an ELF binary")
        if ident[4] not in (1, 2) or ident[5] not in (1, 2) or ident[6] != 1 or ident[7] not in (0, 3):
            raise ValueError("unsupported ELF identification/OSABI (requires ELF32/ELF64 SysV or Linux v1)")
        bits = 32 if ident[4] == 1 else 64
        endian, p = ("little", "<") if ident[5] == 1 else ("big", ">")
        fmt = _ELF_HDR[(bits, p)]
        if size < fmt.size:
            raise ValueError("truncated ELF header")
        f.seek(0)
        header = fmt.unpack(f.read(fmt.size))
        _, typ, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum, _, _, _ = header
        if version != 1 or ehsize != fmt.size or typ not in (2, 3):
            raise ValueError("unsupported ELF type/version (requires ET_EXEC or ET_DYN)")
        phfmt = _phdr_struct(bits, p)
        if (phnum == 0 or phnum > 256 or phoff < ehsize or phentsize != phfmt.size
                or phoff > size or phnum * phentsize > size - phoff):
            raise ValueError("invalid ELF program header table")
        spec = _BY_IDENT.get((machine, bits, endian))
        if spec is None:
            raise ValueError(f"unsupported ELF machine/class/endian combination: machine={machine} ELF{bits} {endian}")
        f.seek(phoff)
        table = f.read(phnum * phentsize)
        if len(table) != phnum * phentsize:
            raise ValueError("truncated ELF program header table")
        interpreter = None
        executable_entry = False
        limit_va = 1 << bits
        for i in range(phnum):
            if bits == 32:
                kind, off, va, _pa, filesz, memsz, flags, _align = phfmt.unpack_from(table, i * phfmt.size)
            else:
                kind, flags, off, va, _pa, filesz, memsz, _align = phfmt.unpack_from(table, i * phfmt.size)
            if kind == 1:
                if off > size or filesz > size - off:
                    raise ValueError("PT_LOAD segment outside file")
                if filesz > memsz or va + memsz > limit_va:
                    raise ValueError("invalid PT_LOAD memory/file bounds")
                executable_entry |= bool(flags & 1) and va <= entry < va + filesz
            elif kind == 3:
                if interpreter is not None or not 2 <= filesz <= 4096:
                    raise ValueError("invalid or duplicate PT_INTERP")
                if off > size or filesz > size - off:
                    raise ValueError("PT_INTERP outside file")
                f.seek(off)
                raw = f.read(filesz)
                if len(raw) != filesz or raw[-1:] != b"\0" or b"\0" in raw[:-1]:
                    raise ValueError("invalid interpreter NUL termination")
                path_text = os.fsdecode(raw[:-1])
                guest_path = PurePosixPath(path_text)
                if (not guest_path.is_absolute() or ".." in guest_path.parts
                        or guest_path == PurePosixPath("/")):
                    raise ValueError("unsupported interpreter path")
                interpreter = path_text
        if not executable_entry:
            raise ValueError("entry outside file-backed executable PT_LOAD")
        if spec.family == "mips" and interpreter and interpreter.startswith(("/lib32/", "/lib64/")):
            raise ValueError(f"MIPS n32/n64 loader {interpreter} in ELF32 is unsupported; expected o32 /lib/ld.so.1")
        arm_abi = None
        if spec.guest_arch == "arm" and interpreter:
            arm_abi = "hard" if PurePosixPath(interpreter).name == "ld-linux-armhf.so.3" else "soft"
        return {
            "guest_arch": spec.guest_arch,
            "bits": bits,
            "endian": endian,
            "elf_type": "ET_EXEC" if typ == 2 else "ET_DYN",
            "entry": hex(entry),
            "interpreter": interpreter,
            "machine": machine,
            "arm_float_abi": arm_abi,
        }


def _host_fields(host):
    if host is None:
        return platform.system(), normalize_guest_arch(platform.machine()), None
    if isinstance(host, dict):
        os_name = host.get("os") or platform.system()
        isa = host.get("isa") or host.get("host_arch") or platform.machine()
        tools = host.get("tools")
    else:
        os_name = getattr(host, "os", None) or platform.system()
        isa = getattr(host, "isa", None) or getattr(host, "host_arch", None) or platform.machine()
        tools = getattr(host, "tools", None)
    return os_name, normalize_guest_arch(isa), tools


def _find_qemu(spec: ArchSpec) -> tuple[str | None, list[str]]:
    """Resolve first available non-static then -static QEMU binary.

    Managed profile entries are SHA-256 verified by ``runtime_tool``; a pin
    mismatch raises ``ValueError`` which fails closed (never falls back to PATH).
    """
    bases = list(spec.qemu_names)
    names = [b for b in bases] + [b + "-static" for b in bases]
    for name in names:
        found = runtime_tool(name)
        if found:
            return str(Path(found).resolve()), names
    return None, names


def plan_qemu_linux(
    target,
    host=None,
    *,
    guest_args=(),
    sysroot=None,
    allow_same_isa_qemu: bool = False,
    prefer_native_32: bool = False,
    registry=None,
) -> dict:
    """Plan one Linux QEMU-user launch (or explicitly requested native same/32-bit ISA).

    ``target`` may be a path, ``TargetSpec``-like object with ``.path`` or a dict
    with ``"path"``. ``host`` may be a ``HostSpec``, mapping with ``os``/``isa`` or
    ``None`` for the local host. Returns a JSON-serializable plan dict; refusals
    return ``admitted=False`` with ``command=None`` and a concrete ``reason``.
    """
    from .rootfs_discovery import discover_multiarch_sysroot

    args = tuple(str(a) for a in guest_args)
    plan = {
        "admitted": False,
        "backend": "qemu",
        "command": None,
        "sysroot": None,
        "guest_arch": None,
        "bits": None,
        "endian": None,
        "interpreter": None,
        "elf_type": None,
        "machine": None,
        "reason": None,
        "requires_trust": True,
        "sandbox": "bwrap",
        "software_emulation": True,
        "guest_args": list(args),
        "input": None,
        "target_path": None,
        "runtime": None,
    }
    try:
        if any("\0" in a for a in args):
            raise ValueError("guest argument contains NUL byte")
        host_os, host_isa, _tools = _host_fields(host)
        if host_os != "Linux":
            raise ValueError(f"plan_qemu_linux requires a Linux host (got {host_os}); Windows uses WSL2")
        raw_target = target.get("path") if isinstance(target, dict) else getattr(target, "path", target)
        src = Path(raw_target).resolve(strict=True)
        if not src.is_file():
            raise ValueError("input must be a regular file")
        plan["input"] = str(src)
        plan["target_path"] = str(src)
        info = elf_precheck(src)
        plan.update({k: info[k] for k in ("guest_arch", "bits", "endian", "interpreter", "elf_type", "machine")})
        spec = ARCH_SPECS[info["guest_arch"]]
        guest = spec.guest_arch

        if guest == host_isa:
            if not allow_same_isa_qemu:
                plan["backend"] = "native"
                plan["software_emulation"] = False
                raise ValueError(
                    f"guest ISA {guest} matches host {host_isa}; select native backend "
                    "(or explicitly pass allow_same_isa_qemu=True for QEMU)"
                )
        elif guest == "x86" and host_isa == "x86_64" and prefer_native_32:
            if not os.access(src, os.X_OK):
                raise ValueError("prefer_native_32 requires executable permission on input")
            plan.update(
                admitted=True, backend="native", command=[str(src), *args], software_emulation=False,
                reason="explicit prefer_native_32 admitted; relies on host kernel IA32 support; no fallback to QEMU",
            )
            return plan

        exe, tried = _find_qemu(spec)
        if not exe:
            raise ValueError(f"QEMU runtime unavailable: need one of {', '.join(tried)} on PATH or pinned in managed profile")
        plan["runtime"] = Path(exe).name
        root = discover_multiarch_sysroot(src, info=info, sysroot=sysroot, registry=registry)
        command = [exe]
        if root is not None:
            command += ["-L", str(root)]
            plan["sysroot"] = str(root)
        command += [str(src), *args]
        kind = "dynamic guest with validated -L sysroot" if info["interpreter"] else "static guest without -L"
        plan.update(
            admitted=True, command=command,
            reason=f"QEMU-user {spec.guest_arch} ({info['endian']}, ELF{info['bits']}) planned for {kind}; dependencies not executed",
        )
        return plan
    except (OSError, ValueError, RuntimeError) as exc:
        plan.update(admitted=False, command=None, reason=str(exc))
        return plan


def run_qemu_plan(plan, timeout, *, trust_input=False, sandbox="none", target_path=None) -> int:
    """Execute one admitted plan exactly once. Never retries or switches backend.

    ``sandbox='bwrap'`` uses ``sandbox.wrap_bwrap`` (read-only bind of target and
    ``plan['sysroot']`` at their real host paths, no ``$HOME``); ``wrap_bwrap``
    performs no binfmt assumptions and QEMU opens the guest ELF itself.
    """
    if not trust_input:
        raise ValueError("run requires trust_input=True")
    if not isinstance(plan, dict) or not plan.get("admitted"):
        raise ValueError("plan is not admitted")
    if plan.get("backend") not in ("qemu", "native"):
        raise ValueError(f"unsupported plan backend: {plan.get('backend')!r}")
    command = plan.get("command")
    if not isinstance(command, (list, tuple)) or not command or any(
            not isinstance(x, str) or not x or "\0" in x for x in command):
        raise ValueError("plan command must be a non-empty argv list of strings")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    if sandbox not in ("none", "bwrap"):
        raise ValueError(f"unsupported sandbox mode: {sandbox}")
    if sandbox == "bwrap" and platform.system() != "Linux":
        raise ValueError("bwrap sandbox requires Linux")

    from .runner import _child_status
    sysroot = Path(plan["sysroot"]) if plan.get("sysroot") else None
    tpath_raw = target_path or plan.get("target_path") or plan.get("input")
    tpath = Path(tpath_raw) if tpath_raw else Path(command[0])
    return _child_status(
        list(command), float(timeout), qemu=(plan.get("backend") == "qemu"),
        sandbox=sandbox, target_path=tpath, sysroot=sysroot,
    )


def _linux_qemu_routes() -> list[dict]:
    slugs = {
        "x86_64": "x86_64", "x86": "i386", "aarch64": "aarch64", "arm": "arm",
        "riscv64": "riscv64", "ppc64": "ppc64", "ppc64le": "ppc64le", "ppc": "ppc",
        "mips64": "mips64", "mips64el": "mips64el", "mips": "mips", "mipsel": "mipsel",
        "s390x": "s390x", "loongarch64": "loongarch64",
    }
    routes = []
    for key, slug in slugs.items():
        spec = ARCH_SPECS[key]
        guest_arch = ["x86", "i386"] if key == "x86" else [key]
        limitations = [
            f"Requires guest {spec.endian}-endian ELF{spec.bits} ({key}); refuses malformed headers and escaping loaders.",
            "Dynamic guests require an isolated sysroot with matching PT_INTERP loader verified by elf_precheck (arch, bits, endian).",
            "Same-ISA guests on a matching host are refused unless allow_same_isa_qemu=True; native backend remains preferred.",
        ]
        if spec.family == "mips":
            limitations.append("MIPS n32 ABI (ELF32 with /lib32/ld.so.1) is unsupported; o32 and n64 only.")
        if key == "x86":
            limitations.append("On x86_64 Linux, 32-bit x86 prefers qemu-i386 by default; native IA32 requires prefer_native_32=True and kernel support.")
        if key == "ppc64le":
            limitations.append("Distros shipping only qemu-ppc64 use its dual-endian ppc64 support when qemu-ppc64el is absent.")
        routes.append({
            "route_id": f"linux-to-linux-{slug}-qemu",
            "track": 1,
            "host_os": "Linux",
            "host_arch": ["x86_64", "aarch64", "riscv64"],
            "guest_os": "linux",
            "guest_arch": guest_arch,
            "formats": ["ELF"],
            "backend": "qemu",
            "runtime": spec.qemu_names[0],
            "base_status": "Implemented but unverified",
            "sandbox": "bwrap",
            "requires_trust": True,
            "dependencies": [
                f"{spec.qemu_names[0]} or {spec.qemu_names[-1]} (or -static variant) on PATH or pinned in ~/.chimera/runtimes/profile.json",
                "matching cross-libc/loader sysroot (PT_INTERP guests only)",
                "bubblewrap (bwrap) only when sandbox='bwrap' is selected",
            ],
            "graphics": "console-only",
            "limitations": limitations,
            "module": "chimera.qemu_multiarch",
            "plan_func": "plan_qemu_linux",
            "run_func": "run_qemu_plan",
        })
    return routes


def _unsupported_routes() -> list[dict]:
    rows = [
        ("windows-native-to-linux-aarch64-qemu", "Windows", ["x86_64"], ["aarch64"], "qemu", "qemu-aarch64",
         "Native Windows cannot run Linux ELF via QEMU linux-user; use the WSL2 route or a Linux VM."),
        ("darwin-to-linux-multiarch-qemu", "Darwin", ["x86_64", "aarch64"], ["ppc64le", "s390x", "loongarch64"], "qemu", "qemu-user",
         "QEMU linux-user requires a Linux host syscall ABI; on macOS run a Linux guest VM instead."),
        ("linux-to-linux-armeb-qemu", "Linux", ["x86_64", "aarch64"], ["armeb"], "qemu", "qemu-armeb",
         "Big-endian 32-bit ARM (EM_ARM big-endian) and armeb multiarch triplets are not enabled in Track 1 ArchSpec."),
        ("linux-to-linux-mips-n32-abi-qemu", "Linux", ["x86_64", "aarch64"], ["mips"], "qemu", "qemu-mips",
         "MIPS n32 ABI (ELFCLASS32 with 64-bit pointers and /lib32/ld.so.1) is explicitly rejected by elf_precheck; use o32 or n64."),
        ("windows-wsl-to-linux-ppc64le-qemu", "Windows", ["x86_64"], ["ppc64le"], "wsl2+qemu", "wsl2 qemu-ppc64",
         "Baseline wsl_chain.py maps only runner.QEMU (x86_64/aarch64/riscv64) and runner.elf_metadata (ELF64 LE subset); cross-arch WSL chain adapter is not admitted here."),
        ("windows-wsl-to-linux-s390x-qemu", "Windows", ["x86_64"], ["s390x"], "wsl2+qemu", "wsl2 qemu-s390x",
         "Baseline wsl_chain.py maps only runner.QEMU (x86_64/aarch64/riscv64); big-endian s390x via WSL2 UNC shares is not admitted in Track 1."),
    ]
    return [{
        "route_id": rid,
        "track": 1,
        "host_os": hos,
        "host_arch": harch,
        "guest_os": "linux",
        "guest_arch": garch,
        "formats": ["ELF"],
        "backend": backend,
        "runtime": runtime,
        "base_status": "Unsupported",
        "sandbox": "none",
        "requires_trust": True,
        "dependencies": [],
        "graphics": "none",
        "limitations": [reason],
        "module": "chimera.qemu_multiarch",
        "plan_func": None,
        "run_func": None,
    } for rid, hos, harch, garch, backend, runtime, reason in rows]


def get_mesh_routes() -> list[dict]:
    """Static Track 1 route descriptors (JSON-serializable, no callables)."""
    return _linux_qemu_routes() + _unsupported_routes()
