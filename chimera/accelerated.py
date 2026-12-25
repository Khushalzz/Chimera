"""Conservative preflight for installed external Linux CPU translators.

No translator is launched while planning. Exact local installation provenance
is opt-in via a runtime registry; PATH presence alone is never admission.

Host/guest pairs follow upstream reality only:

* FEX-Emu      -> AArch64 Linux host, x86_64 Linux guest.
* Box64        -> AArch64 / RV64 / LoongArch64 Linux host, x86_64 Linux guest.
* felix86      -> RV64 Linux host, x86_64 Linux guest.
* Box86        -> 32-bit ARM Linux host (or AArch64 only with an explicitly
                  registered 32-bit ARM userspace), 32-bit x86 Linux guest.

Every other host ISA is reported ``incompatible`` with an upstream reason, and
``get_mesh_routes()`` publishes explicit ``Unsupported`` descriptors for the
notable combinations so the compatibility matrix can explain why.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import sys

from .metadata import classify_binary

SCHEMA = 1
RELEASES = {"fex": "FEX-2612.1", "box64": "v0.4.4", "box86": "v0.3.8",
            "felix86": "26.12"}
COMMANDS = {"fex": ("FEX", "FEXInterpreter"), "box64": ("box64",),
            "box86": ("box86",), "felix86": ("felix86",)}
SOURCES = {
    "fex": "https://github.com/FEX-Emu/FEX/releases/tag/FEX-2612.1",
    "box64": "https://github.com/ptitSeb/box64/releases/tag/v0.4.4",
    "box86": "https://github.com/ptitSeb/box86/releases/tag/v0.3.8",
    "felix86": "https://github.com/felix86-emu/felix86/releases/tag/26.12",
}
# Host ISAs with an upstream-supported build of each translator.
HOSTS = {"fex": {"aarch64"},
         "box64": {"aarch64", "riscv64", "loongarch64"},
         "box86": {"arm", "armv7", "aarch64"},
         "felix86": {"riscv64"}}
# Guest ABI each translator is admitted for. Box86 is the only 32-bit route.
GUEST_ARCH = {"fex": "x86_64", "box64": "x86_64", "felix86": "x86_64",
              "box86": "x86"}
GUEST_BITS = {"fex": 64, "box64": 64, "felix86": 64, "box86": 32}
ENV_PREFIXES = {"fex": "FEX_", "box64": "BOX64_", "box86": "BOX86_",
                "felix86": "FELIX86_"}

# Host CPU feature lines per ISA. LoongArch and ARM kernels both publish a
# "Features" line; RISC-V publishes a canonical "isa" string instead.
_FEATURE_LINE = {"aarch64": "features", "arm": "features", "armv7": "features",
                 "loongarch64": "features"}
_ISA_LINE = {"riscv64": "isa"}
# Feature sets upstream documents. ``None`` means no upstream minimum is
# published for that host ISA, so an operator-attested registry profile is
# required instead of silently skipping the CPU safety check.
_REQUIRED_FEATURES = {
    ("fex", "aarch64"): frozenset({"fp", "crc32"}),
    ("box64", "aarch64"): frozenset({"fp", "asimd"}),
    ("box64", "riscv64"): frozenset(set("imafdc")),
    ("felix86", "riscv64"): frozenset(set("imafdcv") | {"zba", "zbb", "zbs"}),
}

_EHDR = {32: struct.Struct("<16sHHIIIIIHHHHHH"),
         64: struct.Struct("<16sHHIQQQIHHHHHH")}
_PHDR = {32: struct.Struct("<IIIIIIII"), 64: struct.Struct("<IIQQQQQQ")}
_MACHINES = {3: ("x86", 32), 40: ("arm", 32), 62: ("x86_64", 64),
             183: ("aarch64", 64), 243: ("riscv", None),
             258: ("loongarch64", 64)}

_ISA_VERSION = re.compile(r"\d+p\d+$")
_ISA_HEAD = re.compile(r"(?:[a-z](?:\d+p\d+)?)+")
_ISA_HEAD_TOKEN = re.compile(r"[a-z](?:\d+p\d+)?")
_ISA_TOKEN = re.compile(r"[a-z][a-z0-9]*")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_BLOCKED_ENV = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG")
_STRIPPED_PREFIXES = ("FEX_", "BOX64_", "BOX86_", "FELIX86_", "QEMU_")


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


def _riscv_isa_flags(value: str) -> set[str] | None:
    """Parse one canonical Linux RISC-V ``isa`` string.

    Returns ``None`` when the line is not an rv64 hart line at all, and raises
    ``ValueError`` when it claims rv64 but cannot be parsed. Modern kernels
    (>= 6.9) separate *every* extension with ``_`` and version every single
    letter, e.g. ``rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zba1p0_zbb1p0``;
    older kernels emit ``rv64imafdcv`` or ``rv64imafdc_zba_zbb_zbs``.

    The ``g`` shorthand expands to ``imafd``; ``g`` itself is kept in the
    returned set as the canonical token the kernel reported, so subset checks
    against either ``g`` or its expansion behave consistently.
    """
    text = value.lower().strip()
    if not text.startswith("rv64"):
        return None
    tokens = text.split("_")
    head = tokens[0][4:]
    if not head or not _ISA_HEAD.fullmatch(head):
        raise ValueError(f"unparsable RISC-V base ISA string: {text}")
    # Split the head into single-letter extensions with their optional
    # ``<major>p<minor>`` version suffix before dropping the suffix, otherwise
    # the ``p`` of ``i2p1`` leaks in as a bogus extension.
    flags = {_ISA_VERSION.sub("", token) for token in _ISA_HEAD_TOKEN.findall(head)}
    for token in tokens[1:]:
        core = _ISA_VERSION.sub("", token)
        if not _ISA_TOKEN.fullmatch(core):
            raise ValueError(f"unparsable RISC-V ISA extension token: {token}")
        flags.add(core)
    if "g" in flags:
        flags.update("imafd")
    return flags


def _cpu_features(isa: str, *, cpuinfo: str = "/proc/cpuinfo") -> tuple[str, ...] | None:
    """Intersect Linux CPU feature lines; absence is not capability proof."""
    try:
        with open(cpuinfo, "r", encoding="ascii", errors="replace") as f:
            data = f.read(1048577)
        if len(data) > 1048576:
            return None
    except OSError:
        return None
    feature_key = _FEATURE_LINE.get(isa)
    isa_key = _ISA_LINE.get(isa)
    if feature_key is None and isa_key is None:
        return None
    sets = []
    malformed = False
    for line in data.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        name = key.strip().lower()
        if feature_key is not None and name == feature_key:
            tokens = set(value.lower().split())
            if tokens:
                sets.append(tokens)
        elif isa_key is not None and name == isa_key:
            try:
                flags = _riscv_isa_flags(value)
            except ValueError:
                # An rv64 line we cannot parse makes the whole observation
                # untrustworthy; never guess a feature set from it.
                malformed = True
                continue
            if flags:
                sets.append(flags)
    if malformed or not sets:
        return None
    return tuple(sorted(set.intersection(*sets)))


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


def _elf_header(path: Path) -> dict:
    """Bounded ELF32/ELF64 header + PT_INTERP reader.

    ``runner.elf_metadata`` accepts ELF64 only, so 32-bit Box86 guests, loaders
    and libraries are inspected here instead. This is a structural precheck,
    not proof that a binary is safe or runnable.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("input must be a regular file")
        ident = f.read(16)
        if len(ident) != 16 or ident[:4] != b"\x7fELF":
            raise ValueError("not an ELF image")
        if (ident[4] not in (1, 2) or ident[5] != 1 or ident[6] != 1
                or ident[7] not in (0, 3)):
            raise ValueError("requires little-endian SysV/Linux ABI ELF version 1")
        bits = 32 if ident[4] == 1 else 64
        ehdr, phdr = _EHDR[bits], _PHDR[bits]
        rest = f.read(ehdr.size - 16)
        if len(rest) != ehdr.size - 16:
            raise ValueError("truncated ELF header")
        fields = ehdr.unpack(ident + rest)
        typ, machine, version, entry, phoff = fields[1], fields[2], fields[3], fields[4], fields[5]
        ehsize, phentsize, phnum = fields[8], fields[9], fields[10]
        if version != 1 or typ not in (2, 3) or machine not in _MACHINES:
            raise ValueError("unsupported ELF type or machine")
        arch, expected_bits = _MACHINES[machine]
        if expected_bits is not None and expected_bits != bits:
            raise ValueError("ELF architecture/class mismatch")
        if arch == "riscv":
            arch = f"riscv{bits}"
        if (ehsize != ehdr.size or phoff < ehsize or phentsize != phdr.size
                or not 1 <= phnum <= 256
                or phoff + phnum * phentsize > info.st_size):
            raise ValueError("invalid program header table")
        f.seek(phoff)
        table = f.read(phnum * phentsize)
        if len(table) != phnum * phentsize:
            raise ValueError("truncated program header table")
        interpreter = None
        executable_entry = False
        for i in range(phnum):
            kind, *tail = phdr.unpack_from(table, i * phentsize)
            if kind not in (1, 3):
                continue
            if bits == 64:
                flags, off, va, _, filesz, memsz, _ = tail
            else:
                off, va, _, filesz, memsz, flags, _ = tail
            if off > info.st_size or filesz > info.st_size - off:
                raise ValueError("segment outside file")
            if kind == 1:
                if filesz > memsz or va + memsz > 1 << bits:
                    raise ValueError("invalid PT_LOAD bounds")
                executable_entry |= bool(flags & 1) and va <= entry < va + filesz
            else:
                if interpreter is not None or not 2 <= filesz <= 4096:
                    raise ValueError("invalid PT_INTERP")
                f.seek(off)
                raw = f.read(filesz)
                if len(raw) != filesz or raw[-1:] != b"\0" or b"\0" in raw[:-1]:
                    raise ValueError("invalid interpreter path")
                path_text = os.fsdecode(raw[:-1])
                guest = PurePosixPath(path_text)
                if not guest.is_absolute() or ".." in guest.parts or guest == PurePosixPath("/"):
                    raise ValueError("unsupported interpreter path")
                interpreter = path_text
        if not executable_entry:
            raise ValueError("entry outside file-backed executable PT_LOAD")
    return {"bits": bits, "machine": machine, "arch": arch,
            "elf_type": "ET_EXEC" if typ == 2 else "ET_DYN",
            "entry": hex(entry), "interpreter": interpreter}


def _absolute(value, label):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError(f"{label} must be an explicit absolute path")
    return Path(value).resolve(strict=True)


def _root_file(root: Path, path: Path, *, arch: str, bits: int = 64) -> Path:
    actual = path.resolve(strict=True)
    if not actual.is_relative_to(root) or not actual.is_file():
        raise ValueError("guest loader/library escapes isolated rootfs")
    meta = classify_binary(actual)
    if (meta.format != "ELF" or meta.architectures != (arch,)
            or meta.endian != "little" or meta.bits != bits):
        raise ValueError("guest loader/library architecture mismatch")
    return actual


def _guest_dirs(root, bits: int = 64):
    # A bounded Debian/Ubuntu/multilib layout, chosen per guest ABI. An
    # unsupported layout should fall back to QEMU rather than taking
    # unverified search paths.
    if bits == 32:
        relatives = ("lib/i386-linux-gnu", "usr/lib/i386-linux-gnu",
                     "lib32", "usr/lib32", "lib", "usr/lib")
    else:
        relatives = ("lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu",
                     "lib64", "usr/lib64", "lib", "usr/lib")
    dirs = []
    for rel in relatives:
        try:
            path = (root / rel).resolve(strict=True)
        except FileNotFoundError:
            continue
        if not path.is_relative_to(root) or not path.is_dir():
            raise ValueError("guest library search directory escapes rootfs")
        if path not in dirs:
            dirs.append(path)
    return tuple(dirs)


def _rootfs(name, entry, target, source, explicit_sysroot, interpreter, *,
            arch: str = "x86_64", bits: int = 64):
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
    env = _root_file(root, root / "usr/bin/env", arch=arch, bits=bits)
    env_interp = _elf_header(env)["interpreter"]
    for interp in (env_interp, interpreter):
        if interp:
            check = _root_file(root, root / interp.lstrip("/"), arch=arch, bits=bits)
            if _elf_header(check)["arch"] != arch:
                raise ValueError("guest interpreter architecture mismatch")
    dirs = _guest_dirs(root, bits)
    if target.dependencies is None:
        raise ValueError("direct guest dependencies unknown")
    for lib in target.dependencies:
        if not re.fullmatch(r"[A-Za-z0-9_+~.-]+", lib) or lib in (".", ".."):
            raise ValueError("unsupported direct dependency path")
        matches = [d / lib for d in dirs if (d / lib).is_file()]
        if not matches:
            raise ValueError(f"guest dependency absent from known rootfs directories: {lib}")
        for path in matches:
            _root_file(root, path, arch=arch, bits=bits)
    return root, dirs


def _translator_abi(name: str, host) -> tuple[str, int]:
    """ABI the translator executable itself must have on this host.

    Box86 is always a 32-bit ARM executable (upstream: "Box86 is useless on
    64-bit only systems"), even when the surrounding host kernel is AArch64.
    """
    if name == "box86":
        return "arm", 32
    return host.isa, 64


def _attested_features(entry, features) -> None:
    """Require an operator-attested host CPU profile where upstream is silent."""
    attested = entry.get("host_cpu_features")
    if (not isinstance(attested, list) or not attested
            or not all(isinstance(item, str) and _ISA_TOKEN.fullmatch(item)
                       for item in attested)):
        raise ValueError("need registered host_cpu_features attestation for this host ISA")
    if features is None or not set(attested) <= set(features):
        raise ValueError("registered host_cpu_features are not all observed in /proc/cpuinfo")


def _admit(name, entry, host, target, source, sysroot, args, features):
    if not isinstance(entry, dict) or entry.get("version") != RELEASES[name]:
        raise ValueError(f"need exact registered reviewed release {RELEASES[name]}")
    digest = entry.get("sha256")
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("need registered SHA-256 of translator executable")
    exe = _absolute(entry.get("path"), "registered translator")
    if not exe.is_file() or not os.access(exe, os.X_OK):
        raise ValueError("registered translator is not executable")
    want_arch, want_bits = _translator_abi(name, host)
    header = _elf_header(exe)
    if header["arch"] != want_arch or header["bits"] != want_bits:
        raise ValueError("translator executable is not native to the admitted host ABI")
    if digest != _sha256(exe):
        raise ValueError("registered translator executable digest changed")
    if name == "box86":
        if host.isa == "aarch64" and entry.get("host_armhf_userspace") is not True:
            raise ValueError("box86 on aarch64 needs a registered 32-bit ARM userspace/chroot attestation")
        if entry.get("dynarec") is not True:
            raise ValueError("need registered Box86 DynaRec-enabled build")
    if _REQUIRED_FEATURES.get((name, host.isa)) is None:
        _attested_features(entry, features)
    guest_arch, guest_bits = GUEST_ARCH[name], GUEST_BITS[name]
    actual = _elf_header(source)
    if (actual["arch"] != guest_arch or actual["bits"] != guest_bits
            or not os.access(source, os.X_OK)):
        raise ValueError(f"guest is not an executable {guest_arch} ELF")
    if actual["interpreter"] != target.interpreter:
        raise ValueError("guest interpreter metadata changed or is incomplete")
    root, library_dirs = _rootfs(name, entry, target, source, sysroot,
                                 actual["interpreter"], arch=guest_arch, bits=guest_bits)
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
        prefix = ENV_PREFIXES[name]
        if name == "box64" and entry.get("dynarec") is not True:
            raise ValueError("need registered Box64 DynaRec-enabled build")
        env = {prefix + "DYNAREC": "1", prefix + "NORCFILES": "1"}
        if root:
            if not library_dirs:
                raise ValueError("no recognized guest library directories")
            env[prefix + "LD_LIBRARY_PATH"] = ":".join(map(str, library_dirs))
            env[prefix + "PATH"] = ":".join(str(root / rel) for rel in ("usr/bin", "bin"))
    reason = (f"External {name} {entry['version']} registered binary/hash, native host ABI, "
              f"4 KiB pages and bounded {guest_bits}-bit {guest_arch} guest preflight matched; "
              "transitive libraries, backend configuration and application compatibility "
              "remain unverified. Not Chimera AOT/JIT; no execution yet.")
    return Attempt(name, "available", reason, (str(exe), str(source), *args),
                   str(root) if root else None, env, entry["version"], digest,
                   SOURCES[name], features)


def _pair_error(name: str, host, target) -> str | None:
    """Return why this translator is not applicable, or None when it is."""
    if host.os != "Linux":
        return f"{name} requires a Linux host (observed {host.os})"
    if host.isa not in HOSTS[name]:
        return (f"upstream {name} supports only {'/'.join(sorted(HOSTS[name]))} Linux hosts "
                f"(observed {host.os}/{host.isa})")
    if host.isa in target.architectures:
        return f"host ISA {host.isa} already matches the guest; no translation needed"
    if (target.architectures != (GUEST_ARCH[name],) or target.bits != GUEST_BITS[name]
            or target.endian != "little"):
        return (f"{name} handles {GUEST_BITS[name]}-bit little-endian {GUEST_ARCH[name]} "
                f"guests only (observed {'/'.join(target.architectures)} "
                f"{target.bits}-bit {target.endian})")
    return None


def _order(isa: str) -> tuple[str, ...]:
    base = ("felix86", "box64", "fex") if isa == "riscv64" else ("fex", "box64", "felix86")
    return base + ("box86",)


def preflight_translators(host, target, *, guest_args=(), sysroot=None, registry=None):
    """Ordered decisions until the first admitted route; no launch/version probe."""
    if target.format != "ELF":
        return ()
    if registry is None:
        registry = Path.home() / ".chimera" / "runtimes" / "accelerated.json"
    entries = None
    registry_error = None
    decisions = []
    for name in _order(host.isa):
        pair = _pair_error(name, host, target)
        if pair is not None:
            decisions.append(Attempt(name, "incompatible", pair))
            continue
        if host.page_size != 4096 or sys.byteorder != "little":
            decisions.append(Attempt(name, "incompatible",
                                     "requires reviewed 4 KiB little-endian host route"))
            continue
        features = _cpu_features(host.isa)
        required = _REQUIRED_FEATURES.get((name, host.isa))
        if required is not None and (features is None or not required <= set(features)):
            missing = ", ".join(sorted(required - set(features or ())))
            decisions.append(Attempt(name, "unverified" if features is None else "incompatible",
                                     f"host CPU features not established: {missing}"))
            continue
        if features is None and required is None:
            decisions.append(Attempt(name, "unverified",
                                     "host CPU features not established for this host ISA"))
            continue
        if entries is None and registry_error is None:
            try:
                entries = _registry(Path(registry))
            except (OSError, ValueError) as exc:
                registry_error = str(exc)
                entries = {}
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


def _child_env(backend: str, overrides: dict) -> dict[str, str]:
    """Rebuild a minimal child environment; the plan owns its own namespace."""
    from .sandbox import sanitized_env
    env = {k: v for k, v in sanitized_env().items()
           if k not in _BLOCKED_ENV and not k.startswith(_STRIPPED_PREFIXES)}
    prefix = ENV_PREFIXES[backend]
    for key, value in overrides.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("child environment overrides must be strings")
        if key.startswith("LD_") or not key.startswith(prefix):
            raise ValueError(f"refusing child environment override outside {prefix}: {key}")
        env[key] = value
    return env


def run_accelerated(plan: dict, timeout: float) -> int:
    """Execute exactly one already selected translator; no recovery replay."""
    if not isinstance(plan, dict):
        raise ValueError("accelerated plan must be a dict")
    backend = plan.get("backend")
    if backend not in ENV_PREFIXES:
        raise ValueError("unknown accelerated backend")
    command = plan.get("command")
    if (not isinstance(command, (list, tuple)) or not command
            or not all(isinstance(part, str) and part for part in command)):
        raise ValueError("accelerated plan needs a non-empty argv list")
    translator = Path(command[0])
    expected = plan.get("executable_sha256")
    if not translator.is_absolute():
        raise ValueError("accelerated plan translator path must be absolute")
    if not isinstance(expected, str) or not _DIGEST.fullmatch(expected):
        raise ValueError("accelerated plan needs the registered translator digest")
    if _sha256(translator) != expected:
        raise ValueError("registered translator executable digest changed since planning")
    overrides = plan.get("child_env_overrides") or {}
    if not isinstance(overrides, dict):
        raise ValueError("child environment overrides must be a mapping")
    env = _child_env(backend, overrides)
    try:
        result = subprocess.run(list(command), env=env, timeout=timeout,
                                check=False, shell=False)
    except subprocess.TimeoutExpired:
        print("chimera: selected external translator timed out; no retry or fallback",
              file=sys.stderr)
        return 124
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


# --------------------------------------------------------------------------- mesh

_MODULE = "chimera.accelerated"
_COMMON_LIMITATIONS = (
    "Preflight only inspects headers, a registered digest and direct DT_NEEDED names; "
    "transitive libraries, backend configuration and application behaviour stay unverified.",
    "Chimera never launches a translator while planning; a plan is not execution evidence.",
    "Requires a 4 KiB little-endian Linux host and an operator-reviewed isolated directory rootfs.",
)


def _route(route_id, *, host_os="Linux", host_arch, guest_arch, backend, runtime,
           base_status, dependencies, limitations, plan=True):
    return {
        "route_id": route_id,
        "track": 1,
        "host_os": host_os,
        "host_arch": list(host_arch),
        "guest_os": "linux",
        "guest_arch": list(guest_arch),
        "formats": ["ELF"],
        "backend": backend,
        "runtime": runtime,
        "base_status": base_status,
        "sandbox": "none",
        "requires_trust": True,
        "dependencies": list(dependencies),
        "graphics": "none",
        "limitations": list(limitations),
        "module": _MODULE,
        "plan_func": "preflight_translators" if plan else None,
        "run_func": "run_accelerated" if plan else None,
    }


def _unsupported(route_id, *, host_os="Linux", host_arch, guest_arch, backend, runtime, reason):
    return _route(route_id, host_os=host_os, host_arch=host_arch, guest_arch=guest_arch,
                  backend=backend, runtime=runtime, base_status="Unsupported",
                  dependencies=[], limitations=[reason], plan=False)


def get_mesh_routes() -> list[dict]:
    """Static, JSON-serializable route descriptors for the unified mesh registry."""
    return [
        _route("linux-aarch64-to-linux-x86_64-fex",
               host_arch=["aarch64"], guest_arch=["x86_64"], backend="fex",
               runtime="fex-emu", base_status="Implemented but unverified",
               dependencies=["FEX or FEXInterpreter", "x86-64 guest rootfs",
                             "~/.chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Upstream FEX targets ARM64 Linux only and needs ARMv8.0-a with FEAT_FP and FEAT_CRC32.",
                   "A registered x86-64 rootfs with a matching loader is mandatory.")),
        _route("linux-aarch64-to-linux-x86_64-box64",
               host_arch=["aarch64"], guest_arch=["x86_64"], backend="box64",
               runtime="box64", base_status="Implemented but unverified",
               dependencies=["box64 (DynaRec build)", "x86-64 guest rootfs (optional for static ELF)",
                             "~chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Requires a registered DynaRec-enabled build; interpreter-only builds are refused.",
                   "Box64 search paths are not a chroot and may use host API wrappers.")),
        _route("linux-riscv64-to-linux-x86_64-box64",
               host_arch=["riscv64"], guest_arch=["x86_64"], backend="box64",
               runtime="box64", base_status="Implemented but unverified",
               dependencies=["box64 (RV64 DynaRec build)", "x86-64 guest rootfs",
                             "~/.chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Requires a registered DynaRec-enabled RV64 build and observed imafdc host features.",
                   "Box64 search paths are not a chroot and may use host API wrappers.")),
        _route("linux-loongarch64-to-linux-x86_64-box64",
               host_arch=["loongarch64"], guest_arch=["x86_64"], backend="box64",
               runtime="box64", base_status="Implemented but unverified",
               dependencies=["box64 (LoongArch DynaRec build)", "x86-64 guest rootfs",
                             "~/.chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Upstream publishes no LoongArch CPU-feature minimum, so a registered "
                   "host_cpu_features attestation observed in /proc/cpuinfo is mandatory.",
                   "Requires a registered DynaRec-enabled LoongArch build.")),
        _route("linux-riscv64-to-linux-x86_64-felix86",
               host_arch=["riscv64"], guest_arch=["x86_64"], backend="felix86",
               runtime="felix86", base_status="Implemented but unverified",
               dependencies=["felix86", "x86-64 guest rootfs",
                             "~/.chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Requires RVV 1.0 with a registered power-of-two VLEN in [128, 2048) bits.",
                   "Requires observed imafdcv plus Zba/Zbb/Zbs host features.")),
        _route("linux-arm-to-linux-i386-box86",
               host_arch=["arm"], guest_arch=["i386"], backend="box86",
               runtime="box86", base_status="Implemented but unverified",
               dependencies=["box86 (32-bit ARM DynaRec build)", "i386 guest rootfs",
                             "~/.chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Only 32-bit x86 (ELF32, e_machine 3) guests are admitted; 64-bit guests use Box64.",
                   "Upstream publishes no ARM CPU-feature minimum, so a registered "
                   "host_cpu_features attestation observed in /proc/cpuinfo is mandatory.")),
        _route("linux-aarch64-to-linux-i386-box86",
               host_arch=["aarch64"], guest_arch=["i386"], backend="box86",
               runtime="box86", base_status="Experimental",
               dependencies=["box86 built for 32-bit ARM", "32-bit ARM userspace or chroot",
                             "i386 guest rootfs", "~/.chimera/runtimes/accelerated.json"],
               limitations=_COMMON_LIMITATIONS + (
                   "Upstream: Box86 needs a 32-bit ARM userspace/chroot and is useless on a "
                   "64-bit-only system; Chimera admits it only with an explicit registered "
                   "host_armhf_userspace attestation.",
                   "Chimera cannot probe kernel CONFIG_COMPAT from Python, so the attestation "
                   "is an operator claim, not a verified observation.")),
        _unsupported("linux-x86_64-to-linux-x86_64-fex",
                     host_arch=["x86_64"], guest_arch=["x86_64"], backend="fex",
                     runtime="fex-emu",
                     reason="Upstream FEX-Emu is an ARM64 Linux emulator; no x86_64 host build exists."),
        _unsupported("linux-riscv64-to-linux-x86_64-fex",
                     host_arch=["riscv64"], guest_arch=["x86_64"], backend="fex",
                     runtime="fex-emu",
                     reason="Upstream FEX-Emu targets ARM64 Linux only; no RISC-V host build exists."),
        _unsupported("linux-loongarch64-to-linux-x86_64-fex",
                     host_arch=["loongarch64"], guest_arch=["x86_64"], backend="fex",
                     runtime="fex-emu",
                     reason="Upstream FEX-Emu targets ARM64 Linux only; no LoongArch host build exists."),
        _unsupported("linux-x86_64-to-linux-x86_64-box64",
                     host_arch=["x86_64"], guest_arch=["x86_64"], backend="box64",
                     runtime="box64",
                     reason="Box64 has an x86_64 Linux build, but upstream ships no x86_64 DynaRec; "
                            "Chimera requires a registered DynaRec-enabled build."),
        _unsupported("linux-ppc64le-to-linux-x86_64-box64",
                     host_arch=["ppc64le"], guest_arch=["x86_64"], backend="box64",
                     runtime="box64",
                     reason="Box64 documents a PPC64LE build but no PPC64LE DynaRec; "
                            "Chimera requires a registered DynaRec-enabled build."),
        _unsupported("linux-x86_64-to-linux-x86_64-felix86",
                     host_arch=["x86_64"], guest_arch=["x86_64"], backend="felix86",
                     runtime="felix86",
                     reason="Upstream felix86 is a RISC-V userspace emulator; no x86_64 host build exists."),
        _unsupported("linux-aarch64-to-linux-x86_64-felix86",
                     host_arch=["aarch64"], guest_arch=["x86_64"], backend="felix86",
                     runtime="felix86",
                     reason="Upstream felix86 is a RISC-V userspace emulator; no AArch64 host build exists."),
        _unsupported("linux-x86_64-to-linux-i386-box86",
                     host_arch=["x86_64"], guest_arch=["i386"], backend="box86",
                     runtime="box86",
                     reason="Upstream Box86 requires a 32-bit little-endian non-x86 host; "
                            "a native x86_64 host runs 32-bit guests through multilib/Wine instead."),
        _unsupported("linux-riscv64-to-linux-i386-box86",
                     host_arch=["riscv64"], guest_arch=["i386"], backend="box86",
                     runtime="box86",
                     reason="Upstream Box86 targets 32-bit little-endian ARM hosts; "
                            "no RISC-V host build exists."),
        _unsupported("linux-x86_64-to-linux-x86_64-box86",
                     host_arch=["x86_64"], guest_arch=["x86_64"], backend="box86",
                     runtime="box86",
                     reason="Box86 is a 32-bit x86 emulator only; 64-bit guests need Box64, FEX or felix86."),
        _unsupported("windows-x86_64-to-linux-x86_64-box64",
                     host_os="Windows", host_arch=["x86_64"], guest_arch=["x86_64"],
                     backend="box64", runtime="box64",
                     reason="Chimera's accelerated adapters are direct Linux routes; a Windows host "
                            "uses the separate WSL2 mesh chain instead."),
    ]


UNSUPPORTED_ROUTE_IDS = frozenset(
    route["route_id"] for route in get_mesh_routes()
    if route["base_status"] == "Unsupported"
)
