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


def _emulator(prefix, anchor, isa, host_isa):
    name = QEMU[isa]
    for command in (name, name + "-static"):
        candidate = Path(anchor) / "usr" / "bin" / command
        if candidate.is_file() and elf_metadata(candidate)["guest_arch"] == host_isa:
            return "/usr/bin/" + command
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
