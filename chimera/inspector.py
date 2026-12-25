"""Bind inspected metadata to an explicit local application location."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from .artifact_inspection import TargetSpec as ArtifactSpec, inspect_artifact


@dataclass(frozen=True, kw_only=True)
class TargetSpec(ArtifactSpec):
    path: str
    distro: str | None = None
    guest_path: str | None = None


def inspect_target(path: Path) -> TargetSpec:
    path = Path(path)
    distro = guest_path = None
    if path.drive.startswith("\\\\"):
        # Only local WSL shares. Keep the inspected filename identical to
        # the Linux path handed to --exec, with no shell interpretation.
        match = re.fullmatch(r"\\\\(?:wsl\.localhost|wsl\$)\\([\w.-]+)", path.drive, re.I)
        if (not match or ".." in path.parts or len(path.parts) < 2
                or match.group(1).startswith(("-", "."))):
            raise ValueError("use a local file or a local WSL distribution path")
        distro = match.group(1)
        guest_path = "/" + "/".join(path.parts[1:])
    else:
        path = path.resolve(strict=True)
    artifact = inspect_artifact(path)
    return TargetSpec(**artifact.to_dict(), path=str(path), distro=distro,
                      guest_path=guest_path)
