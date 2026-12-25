"""Validate a foreign ELF and QEMU in the same explicitly named WSL2 distribution."""
from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import subprocess

from .runner import elf_metadata, QEMU


def _metadata(prefix, tool, *args):
    # Windows cannot reliably follow Linux symlinks on WSL UNC shares.
    # Ask the selected distro's system utilities, never a guest-supplied program.
    try:
        proc = subprocess.run([*prefix, "/usr/bin/" + tool, *args], timeout=10,
                              stdin=subprocess.DEVNULL, capture_output=True)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("WSL2 metadata preflight timed out") from exc
    if proc.returncode or len(proc.stdout) > 16384:
        raise ValueError(f"WSL2 {tool} failed for {args[-1]}")
    return proc.stdout.decode("utf-8")


def _resolve(prefix, path):
    text = _metadata(prefix, "realpath", "-e", "-z", "--", str(path))
    if not text.endswith("\0") or "\\" in text or ":" in text or "\0" in text[:-1]:
        raise ValueError("invalid WSL2 canonical path")
    result = PurePosixPath(text[:-1])
    if not result.is_absolute() or ".." in result.parts:
        raise ValueError("invalid WSL2 absolute path")
    return result


def _profile_emulator(prefix, anchor, name, host_isa):
    """Use the selected WSL user's setup profile, never the Windows user's."""
    from .setup_runtime import unique_json

    uid = _metadata(prefix, "id", "-u").strip()
    if not uid.isdecimal():
        raise ValueError("invalid WSL2 user ID")
    fields = _metadata(prefix, "getent", "passwd", uid).strip().split(":")
    if len(fields) != 7 or fields[2] != uid or not fields[5].startswith("/"):
        raise ValueError("cannot determine selected WSL2 user's home")
    home = _resolve(prefix, fields[5])
    root = home / ".chimera" / "runtimes"
    profile = root / "profile.json"
    mapped = Path(anchor).joinpath(*profile.parts[1:])
    if not mapped.exists():
        return None
    if _resolve(prefix, profile) != profile or not mapped.is_file():
        raise ValueError("WSL2 runtime profile must be a local regular file")
    with mapped.open("rb") as stream:
        data = stream.read(1048577)
    if len(data) > 1048576:
        raise ValueError("oversized WSL2 runtime profile")
    obj = unique_json(data)
    if not isinstance(obj, dict) or obj.get("schema") != 1 or not isinstance(obj.get("tools"), dict):
        raise ValueError("invalid WSL2 runtime profile schema")
    if name not in obj["tools"]:
        return None
    row = obj["tools"][name]
    if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k]
                                            for k in ("path", "sha256", "version", "manifest")):
        raise ValueError("invalid WSL2 QEMU profile entry")
    for key in ("manifest", "path"):
        if not PurePosixPath(row[key]).is_absolute() or not _resolve(prefix, row[key]).is_relative_to(root):
            raise ValueError("WSL2 runtime path outside managed directory")
    exe = _resolve(prefix, row["path"])
    if not exe.is_relative_to(root) or elf_metadata(Path(anchor).joinpath(*exe.parts[1:]))["guest_arch"] != host_isa:
        raise ValueError("WSL2 QEMU executable outside runtime root or incompatible ISA")
    _metadata(prefix, "test", "-x", str(exe))
    digest = _metadata(prefix, "sha256sum", "--", str(exe)).split(" ", 1)[0]
    if len(digest) != 64 or digest != row["sha256"]:
        raise ValueError("WSL2 QEMU digest mismatch")
    return str(exe)


def _emulator(prefix, anchor, isa, host_isa):
    name = QEMU[isa]
    for command in (name, name + "-static"):
        candidate = Path(anchor) / "usr" / "bin" / command
        if candidate.is_file() and elf_metadata(candidate)["guest_arch"] == host_isa:
            return "/usr/bin/" + command
    managed = _profile_emulator(prefix, anchor, name, host_isa)
    if managed:
        return managed
    # Optional local installation outside /usr/bin. Check its digest *inside*
    # the requested distro. Do not select untrusted executables from guest PATH.
    registry = Path(__file__).resolve().parents[1] / "build" / "wsl-qemu.json"
    if registry.is_file():
        with registry.open("rb") as stream:
            data = stream.read(16385)
        if len(data) > 16384:
            raise ValueError("oversized WSL QEMU registry")
        tools = json.loads(data)
        entry = tools.get(name) if isinstance(tools, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"].startswith("/"):
            exe = _resolve(prefix, entry["path"])
            digest = _metadata(prefix, "sha256sum", "--", str(exe)).split(" ", 1)[0]
            if len(digest) == 64 and digest == entry.get("sha256"):
                return str(exe)
            raise ValueError("WSL2 QEMU digest mismatch")
    raise ValueError(f"need {name} in selected WSL2 distribution")


def plan_chain(prefix, target, info, host_isa, args):
    source = _resolve(prefix, target.guest_path)
    anchor = Path(target.path).anchor
    arch = info["guest_arch"]
    emulator = _emulator(prefix, anchor, arch, host_isa)
    command = [*prefix, emulator]
    root = None
    if info["interpreter"]:
        matches = {}
        for candidate in source.parents[:6]:
            if candidate == candidate.parent:
                break
            loader = candidate / info["interpreter"].lstrip("/")
            try:
                resolved = _resolve(prefix, loader)
            except ValueError:
                continue
            if not resolved.is_relative_to(candidate):
                raise ValueError("WSL2 interpreter escapes its guest root")
            mapped = Path(anchor).joinpath(*resolved.parts[1:])
            if elf_metadata(mapped)["guest_arch"] != arch:
                raise ValueError("WSL2 interpreter architecture mismatch")
            # In a merged /usr tree, root/usr/lib and root/lib resolve to
            # the same loader. Use the enclosing root for this one image.
            matches[resolved] = candidate
        if len(matches) != 1:
            raise ValueError(f"need one WSL2 {arch} guest root, try chimera setup --arch {arch}")
        root = str(next(iter(matches.values())))
        command.extend(("-L", root))
    command.extend((str(source), *args))
    return command, root


# --- Additive helpers for Track 4 WSL mesh chains (plan_chain above unchanged) ---

DISTRO_QEMU_NAMES = {
    "x86_64": "qemu-x86_64", "x86": "qemu-i386", "i386": "qemu-i386",
    "aarch64": "qemu-aarch64", "arm": "qemu-arm",
    "riscv64": "qemu-riscv64", "riscv": "qemu-riscv64",
}


def resolve_path(prefix, path) -> str:
    """Validated canonical POSIX path inside the selected WSL distribution."""
    return str(_resolve(prefix, path))


def metadata_call(prefix, tool, *args) -> str:
    """Bounded system-utility call (/usr/bin/<tool>, 10s timeout, <=16 KiB stdout)."""
    return _metadata(prefix, tool, *args)


def find_distro_tool(prefix, anchor, command_name, host_isa, *, static_suffix=True) -> str | None:
    """Locate a native-to-distro tool in /usr/bin or the digest-pinned profile.

    Never trusts host Windows binaries or unpinned guest PATH entries.
    """
    if "/" in command_name or "\\" in command_name or not command_name:
        raise ValueError("invalid WSL tool name")
    candidates = [command_name] + ([command_name + "-static"] if static_suffix else [])
    for candidate in candidates:
        posix = "/usr/bin/" + candidate
        mapped = Path(anchor) / "usr" / "bin" / candidate
        try:
            if mapped.is_file() and elf_metadata(mapped)["guest_arch"] == host_isa:
                resolved = str(_resolve(prefix, posix))
                if resolved == posix or resolved.startswith("/usr/bin/"):
                    return resolved
        except (OSError, ValueError):
            continue
    try:
        return _profile_emulator(prefix, anchor, command_name, host_isa)
    except (OSError, ValueError):
        return None
