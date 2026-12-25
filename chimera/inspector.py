"""Offline inspection for automatic dispatch."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from .metadata import classify_binary
from .runner import elf_metadata


@dataclass(frozen=True)
class TargetSpec:
    path: str
    format: str
    guest_os: str
    architectures: tuple[str, ...]
    kind: str
    abi: str
    interpreter: str | None = None
    distro: str | None = None
    guest_path: str | None = None


def inspect_target(path: Path) -> TargetSpec:
    path = Path(path)
    distro = guest_path = None
    if path.drive.startswith("\\\\"):
        # Only local WSL shares. Keep the inspected filename identical to
        # the Linux path handed to --exec, with no shell interpretation.
        match = re.fullmatch(r"\\\\(?:wsl\.localhost|wsl\$)\\([\w.-]+)", path.drive, re.I)
        if not match or ".." in path.parts or len(path.parts) < 2:
            raise ValueError("use a local file or a local WSL distribution path")
        distro = match.group(1)
        guest_path = "/" + "/".join(path.parts[1:])
    else:
        path = path.resolve(strict=True)
    meta = classify_binary(path)
    guest_os = {"PE": "Windows", "Mach-O": "Darwin", "APK": "Android"}.get(meta.format)
    interpreter = None
    if meta.format == "ELF":
        interpreter = elf_metadata(path)["interpreter"]
        guest_os = "Linux"
    return TargetSpec(str(path), meta.format, guest_os, meta.architectures,
                      meta.kind, meta.abi, interpreter, distro, guest_path)
