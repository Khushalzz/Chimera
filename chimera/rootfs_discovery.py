"""Bounded discovery of a guest loader prefix for nested Linux applications."""
from __future__ import annotations

from pathlib import Path
import json

from .runner import elf_metadata


def _configured(arch, registry):
    if not registry.is_file():
        return None
    if registry.is_symlink():
        raise ValueError("rootfs registry must be a regular local file")
    with registry.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("oversized rootfs registry")
    def unique(items):
        result = {}
        for name, value in items:
            if name in result:
                raise ValueError("ambiguous rootfs registry")
            result[name] = value
        return result
    roots = json.loads(data, object_pairs_hook=unique)
    if not isinstance(roots, dict):
        raise ValueError("rootfs registry must map guest ISAs to absolute paths")
    for isa, path in roots.items():
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError(f"rootfs for {isa} must be an absolute path")
    if arch not in roots:
        return None
    root = Path(roots[arch]).resolve(strict=True)
    if not root.is_dir() or root == root.parent:
        raise ValueError("configured rootfs must be an isolated directory")
    return root


def _matches(src, roots, arch, interp):
    matches = []
    for root in roots:
        if root == root.parent or not src.is_relative_to(root):
            raise ValueError(f"guest must be inside an isolated {arch} rootfs")
        loader = root / interp.lstrip("/")
        try:
            real = loader.resolve(strict=True)
        except FileNotFoundError:
            continue
        if not real.is_relative_to(root) or not real.is_file():
            raise ValueError("guest interpreter outside discovered rootfs")
        if elf_metadata(real)["guest_arch"] != arch:
            raise ValueError("guest interpreter architecture mismatch")
        matches.append(root)
    if len(matches) > 1:
        raise ValueError("ambiguous guest rootfs, specify --sysroot")
    return matches


def discover_sysroot(src: Path, *, registry=None):
    """Prefer a valid isolated ancestor root; otherwise use a configured root."""
    src = src.resolve(strict=True)
    info = elf_metadata(src)
    arch = info["guest_arch"]
    interp = info["interpreter"]
    if not interp:
        return None
    if registry is None:
        registry = Path.home() / ".chimera" / "runtimes" / "rootfs.json"
    # Reject malformed configured metadata even if an ancestor looks valid;
    # never let an unrelated valid profile hide a valid nested guest root.
    configured = _configured(arch, registry)
    ancestors = [p for p in src.parents[:6] if p.name in ("root", "sysroot", "rootfs")]
    matches = _matches(src, ancestors, arch, interp)
    if matches:
        return matches[0]
    if configured is not None:
        matches = _matches(src, [configured], arch, interp)
        if matches:
            return matches[0]
    raise FileNotFoundError(f"need {arch} rootfs containing guest and {interp}, "
                            f"configure {registry} or pass --sysroot")
