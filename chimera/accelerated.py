"""Conservative preflight for installed external Linux CPU translators.

No translator is launched while planning. Exact local installation provenance
is opt-in via a runtime registry; PATH presence alone is never admission.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from .metadata import classify_binary
from .runner import elf_metadata

SCHEMA = 1
RELEASES = {"fex": "FEX-2612.1", "box64": "v0.4.4", "felix86": "26.12"}
COMMANDS = {"fex": ("FEX", "FEXInterpreter"), "box64": ("box64",),
            "felix86": ("felix86",)}
SOURCES = {
    "fex": "https://github.com/FEX-Emu/FEX/releases/tag/FEX-2612.1",
    "box64": "https://github.com/ptitSeb/box64/releases/tag/v0.4.4",
    "felix86": "https://github.com/felix86-emu/felix86/releases/tag/26.12",
}
HOSTS = {"fex": {"aarch64"}, "box64": {"aarch64", "riscv64"},
         "felix86": {"riscv64"}}
ENV_PREFIXES = {"fex": "FEX_", "box64": "BOX64_", "felix86": "FELIX86_"}


@dataclass(frozen=True)
class Attempt:
    backend: str
    status: str
    reason: str
    command: tuple[str, ...] | None = None
    rootfs: str | None = None
    child_env_overrides: dict[str, str] | None = None
    version: str | None = None
    executable_sha256: str | None = None
    upstream: str | None = None
    cpu_features: tuple[str, ...] | None = None
    translation_origin: str = "external"
    executes_guest: bool = False

    def to_dict(self):
        return asdict(self)


def _registry(path: Path) -> dict:
    if not path.is_file():
        return {}
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("oversized accelerated runtime registry")
    def unique(items):
        result = {}
        for name, value in items:
            if name in result:
                raise ValueError("duplicate accelerated runtime key")
            result[name] = value
        return result
    obj = json.loads(data, object_pairs_hook=unique)
    if (not isinstance(obj, dict) or obj.get("schema") != SCHEMA
            or not isinstance(obj.get("backends"), dict)):
        raise ValueError("invalid accelerated registry schema")
    return obj["backends"]


def _cpu_features(isa: str) -> tuple[str, ...] | None:
    """Intersect Linux CPU feature lines; absence is not capability proof."""
    try:
        with open("/proc/cpuinfo", "r", encoding="ascii", errors="replace") as f:
            data = f.read(1048577)
        if len(data) > 1048576:
            return None
    except OSError:
        return None
    sets = []
    for line in data.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        if isa == "aarch64" and key.strip().lower() == "features":
            sets.append(set(value.lower().split()))
        elif isa == "riscv64" and key.strip().lower() == "isa":
            fields = value.lower().strip().split("_")
            if not fields or not fields[0].startswith("rv64"):
                continue
            base = fields[0][4:]
            # Kernel ISA strings normally omit the revision on base letters.
            # Expand a conventional 'g' shorthand and normalize multi-letter
            # extension version suffixes without confusing vendor vectors.
            if not re.fullmatch(r"[a-z]+", base):
                continue
            flags = set(base)
            if "g" in flags:
                flags.update("imafd")
            flags.update(re.sub(r"\d+p\d+$", "", s) for s in fields[1:] if s)
            sets.append(flags)
    return tuple(sorted(set.intersection(*sets))) if sets else None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("translator must be a regular file")
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("translator changed during inspection")
    return digest.hexdigest()


def _absolute(value, label):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError(f"{label} must be an explicit absolute path")
    return Path(value).resolve(strict=True)


def _root_file(root: Path, path: Path, *, arch: str) -> Path:
    actual = path.resolve(strict=True)
    if not actual.is_relative_to(root) or not actual.is_file():
        raise ValueError("guest loader/library escapes isolated rootfs")
    meta = classify_binary(actual)
    if meta.format != "ELF" or meta.architectures != (arch,) or meta.endian != "little":
        raise ValueError("guest loader/library architecture mismatch")
    return actual


def _guest_dirs(root):
    # A bounded Debian/Ubuntu/multilib layout. An unsupported layout should
    # fall back to QEMU rather than taking unverified search paths.
    dirs = []
    for rel in ("lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu",
                "lib64", "usr/lib64", "lib", "usr/lib"):
        try:
            path = (root / rel).resolve(strict=True)
        except FileNotFoundError:
            continue
        if not path.is_relative_to(root) or not path.is_dir():
            raise ValueError("guest library search directory escapes rootfs")
        if path not in dirs:
            dirs.append(path)
    return tuple(dirs)


def _rootfs(name, entry, target, source, explicit_sysroot, interpreter):
    value = entry.get("rootfs")
    if name == "box64" and value is None and interpreter is None and explicit_sysroot is None:
        # Box64 can directly load a static ELF. No implicit host rootfs claim.
        if target.dependencies != ():
            raise ValueError("static Box64 route needs confirmed no DT_NEEDED")
        return None, ()
    root = _absolute(value, "registered guest rootfs")
    if root == root.parent or not root.is_dir() or not source.is_relative_to(root):
        raise ValueError("guest must be inside the registered isolated rootfs")
    if explicit_sysroot is not None and Path(explicit_sysroot).resolve(strict=True) != root:
        raise ValueError("explicit sysroot differs from accelerator registration")
    # All registered roots must include a matching-ISA executable and its loader
    # (even static FEX/felix86 guests need an actual configured guest userspace).
    env = _root_file(root, root / "usr/bin/env", arch="x86_64")
    env_interp = elf_metadata(env)["interpreter"]
    for interp in (env_interp, interpreter):
        if interp:
            check = _root_file(root, root / interp.lstrip("/"), arch="x86_64")
            if elf_metadata(check)["guest_arch"] != "x86_64":
                raise ValueError("guest interpreter architecture mismatch")
    dirs = _guest_dirs(root)
    if target.dependencies is None:
        raise ValueError("direct guest dependencies unknown")
    for lib in target.dependencies:
        if not re.fullmatch(r"[A-Za-z0-9_+~.-]+", lib) or lib in (".", ".."):
            raise ValueError("unsupported direct dependency path")
        matches = [d / lib for d in dirs if (d / lib).is_file()]
        if not matches:
            raise ValueError(f"guest dependency absent from known rootfs directories: {lib}")
        for path in matches:
            _root_file(root, path, arch="x86_64")
    return root, dirs


def _admit(name, entry, host, target, source, sysroot, args, features):
    if not isinstance(entry, dict) or entry.get("version") != RELEASES[name]:
        raise ValueError(f"need exact registered reviewed release {RELEASES[name]}")
    digest = entry.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("need registered SHA-256 of translator executable")
    exe = _absolute(entry.get("path"), "registered translator")
    if not exe.is_file() or not os.access(exe, os.X_OK):
        raise ValueError("registered translator is not executable")
    if elf_metadata(exe)["guest_arch"] != host.isa:
        raise ValueError("translator executable is not native to observed host ISA")
    if digest != _sha256(exe):
        raise ValueError("registered translator executable digest changed")
    actual = elf_metadata(source)
    if actual["guest_arch"] != "x86_64" or not os.access(source, os.X_OK):
        raise ValueError("guest is not an executable x86-64 ELF")
    if actual["interpreter"] != target.interpreter:
        raise ValueError("guest interpreter metadata changed or is incomplete")
    root, library_dirs = _rootfs(name, entry, target, source, sysroot, actual["interpreter"])
    if name == "fex":
        env = {"FEX_ROOTFS": str(root)}
    elif name == "felix86":
        if entry.get("rvv_version") != "1.0" or type(entry.get("vlen_bits")) is not int:
            raise ValueError("need registered RVV 1.0/VLEN observation")
        vlen = entry["vlen_bits"]
        if vlen < 128 or vlen >= 2048 or vlen & (vlen-1):
            raise ValueError("unsupported registered RVV VLEN")
        env = {"FELIX86_ROOTFS": str(root), "FELIX86_NO_ROOTFS": "0",
               "FELIX86_NO_CONFIG_FILE": "1", "FELIX86_UNSAFE_FLAGS": "0"}
    else:
        if entry.get("dynarec") is not True:
            raise ValueError("need registered Box64 DynaRec-enabled build")
        env = {"BOX64_DYNAREC": "1", "BOX64_NORCFILES": "1"}
        if root:
            if not library_dirs:
                raise ValueError("no recognized guest library directories")
            env["BOX64_LD_LIBRARY_PATH"] = ":".join(map(str, library_dirs))
            env["BOX64_PATH"] = ":".join(str(root / rel) for rel in ("usr/bin", "bin"))
    reason = (f"External {name} {entry['version']} registered binary/hash, native host ISA, "
              "4 KiB pages and bounded guest preflight matched; transitive libraries, "
              "backend configuration and application compatibility remain unverified. "
              "Not Chimera AOT/JIT; no execution yet.")
    return Attempt(name, "available", reason, (str(exe), str(source), *args),
                   str(root) if root else None, env, entry["version"], digest,
                   SOURCES[name], features)


def preflight_translators(host, target, *, guest_args=(), sysroot=None, registry=None):
    """Ordered decisions until the first admitted route; no launch/version probe."""
    if target.format != "ELF":
        return ()
    order = ("felix86", "box64", "fex") if host.isa == "riscv64" else ("fex", "box64", "felix86")
    if registry is None:
        registry = Path.home() / ".chimera" / "runtimes" / "accelerated.json"
    entries = {}
    registry_error = None
    decisions = []
    supported_pair = (host.os == "Linux" and target.architectures == ("x86_64",)
                      and target.bits == 64 and target.endian == "little"
                      and host.isa in ("aarch64", "riscv64"))
    if supported_pair:
        try:
            entries = _registry(Path(registry))
        except (OSError, ValueError) as exc:
            registry_error = str(exc)
    features = _cpu_features(host.isa) if supported_pair else None
    for name in order:
        if (not supported_pair or host.isa not in HOSTS[name]
                or host.isa in target.architectures):
            decisions.append(Attempt(name, "incompatible",
                                     f"{name} unsupported for {host.os}/{host.isa} -> {'/'.join(target.architectures)}"))
            continue
        if host.page_size != 4096 or sys.byteorder != "little":
            decisions.append(Attempt(name, "incompatible", "requires reviewed 4 KiB little-endian host route"))
            continue
        required = ({"fp", "crc32"} if name == "fex" else
                    {"fp", "asimd"} if host.isa == "aarch64" else
                    set("imafdcv") | {"zba", "zbb", "zbs"} if name == "felix86" else
                    set("imafdc"))
        if features is None or not required <= set(features):
            missing = ", ".join(sorted(required - set(features or ())))
            decisions.append(Attempt(name, "unverified" if features is None else "incompatible",
                                     f"host CPU features not established: {missing}"))
            continue
        if registry_error:
            decisions.append(Attempt(name, "unverified", registry_error))
            continue
        entry = entries.get(name)
        if entry is None:
            found = next((n for n in COMMANDS[name] if n in host.tools), None)
            status = "unverified" if found else "missing"
            decisions.append(Attempt(name, status,
                                     f"{found or name}: need trusted registered release, binary digest and runtime"))
            continue
        try:
            source = Path(target.path).resolve(strict=True)
            decision = _admit(name, entry, host, target, source, sysroot, guest_args, features)
        except (OSError, ValueError, RuntimeError) as exc:
            decision = Attempt(name, "unverified", str(exc))
        decisions.append(decision)
        if decision.command:
            break
    return tuple(decisions)


def run_accelerated(plan: dict, timeout: float) -> int:
    """Execute exactly one already selected translator; no recovery replay."""
    prefix = ENV_PREFIXES[plan["backend"]]
    env = {k: v for k, v in os.environ.items()
           if not k.startswith((prefix, "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"))}
    env.update(plan["child_env_overrides"] or {})
    try:
        result = subprocess.run(list(plan["command"]), env=env, timeout=timeout,
                                check=False, shell=False)
    except subprocess.TimeoutExpired:
        print("chimera: selected external translator timed out; no retry or fallback",
              file=sys.stderr)
        return 124
    return result.returncode if result.returncode >= 0 else 128 - result.returncode
