"""Bounded discovery of a guest loader prefix for nested Linux applications."""
from __future__ import annotations

from pathlib import Path
import json

from .runner import elf_metadata


def _configured(arch, registry, extra_keys=()):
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
    selected = arch if arch in roots else next((k for k in extra_keys if k in roots), None)
    if selected is None:
        return None
    try:
        root = Path(roots[selected]).resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"configured rootfs for {selected} is not an existing directory") from exc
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


def _multiarch_root_ok(root: Path, arch: str, bits: int, endian: str, interp: str) -> bool:
    """Check one candidate root's interpreter path, escape safety and ELF identity."""
    from .qemu_multiarch import elf_precheck
    root = Path(root).resolve()
    if root == root.parent or not root.is_dir():
        return False
    loader = root / interp.lstrip("/")
    try:
        real = loader.resolve(strict=True)
    except OSError:
        return False
    if not real.is_relative_to(root) or not real.is_file():
        raise ValueError(f"guest interpreter escapes candidate sysroot: {root}")
    try:
        meta = elf_precheck(real)
    except (OSError, ValueError):
        return False
    return (
        meta["guest_arch"] == arch
        and meta["bits"] == bits
        and meta["endian"] == endian
        and meta["interpreter"] is None
    )


def discover_multiarch_sysroot(
    src: Path,
    *,
    info: dict | None = None,
    sysroot=None,
    registry=None,
    standard: bool = True,
    usr_root: Path = Path("/usr"),
) -> Path | None:
    """Find an isolated sysroot matching guest arch, bit width, endianness and loader.

    Order: explicit ``sysroot`` -> configured ``rootfs.json`` -> ancestor
    ``root``/``sysroot``/``rootfs`` directories -> standard cross-libc prefixes
    ``/usr/<triplet>`` and ``/usr/<triplet>/usr``. Ambiguity inside any matching
    tier fails closed asking for an explicit ``--sysroot``. Unlike the legacy
    helper, the guest binary itself need not live inside a configured/standard
    cross sysroot (it is passed to QEMU with ``-L``).
    """
    from .qemu_multiarch import ARCH_SPECS, elf_precheck

    src = Path(src).resolve(strict=True)
    info = info or elf_precheck(src)
    arch, bits, endian, interp = info["guest_arch"], info["bits"], info["endian"], info["interpreter"]
    spec = ARCH_SPECS[arch]
    if sysroot is not None:
        root = Path(sysroot).resolve(strict=True)
        if not root.is_dir() or root == root.parent:
            raise ValueError("sysroot must be an isolated directory (not filesystem root)")
        if interp is not None and not _multiarch_root_ok(root, arch, bits, endian, interp):
            raise ValueError(f"explicit sysroot {root} lacks matching loader {interp} for {arch}/{endian}/{bits}")
        return root
    if interp is None:
        return None
    if registry is None:
        registry = Path.home() / ".chimera" / "runtimes" / "rootfs.json"
    extra_keys = ("i386", "i686") if arch == "x86" else ()
    configured = _configured(arch, registry, extra_keys=extra_keys)
    tiers = []
    if configured is not None:
        tiers.append([configured])
    ancestors = [p for p in src.parents[:6] if p.name in ("root", "sysroot", "rootfs")]
    if ancestors:
        tiers.append(ancestors)
    if standard:
        prefixes = []
        for triplet in spec.triplets:
            prefixes.extend((Path(usr_root) / triplet, Path(usr_root) / triplet / "usr"))
        if prefixes:
            tiers.append(prefixes)
    for candidates in tiers:
        matches = []
        seen = set()
        for candidate in candidates:
            try:
                root = candidate.resolve(strict=True)
            except OSError:
                continue
            if root in seen or root == root.parent:
                continue
            if _multiarch_root_ok(root, arch, bits, endian, interp):
                seen.add(root)
                matches.append(root)
        if len(matches) > 1:
            raise ValueError(f"ambiguous {arch} sysroot candidates {matches}; specify --sysroot")
        if matches:
            return matches[0]
    raise FileNotFoundError(
        f"need {arch} sysroot containing guest loader {interp} ({endian}-endian, ELF{bits}); "
        f"configure {registry} or pass --sysroot"
    )


def discover_sysroot(src: Path, *, registry=None, multiarch: bool = False, sysroot=None):
    """Prefer a valid isolated ancestor root; otherwise use a configured root.

    With ``multiarch=True`` (additive opt-in), supports ELF32/ELF64 and both
    endiannesses via :func:`discover_multiarch_sysroot`.
    """
    if multiarch:
        return discover_multiarch_sysroot(src, registry=registry, sysroot=sysroot)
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
