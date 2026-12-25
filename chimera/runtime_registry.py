"""Lookup locally provisioned, integrity-pinned engine paths, then PATH."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

_QEMU_MANAGED_BASES = (
    "qemu-aarch64", "qemu-riscv64", "qemu-x86_64", "qemu-i386", "qemu-arm",
    "qemu-ppc", "qemu-ppc64", "qemu-ppc64el",
    "qemu-mips64", "qemu-mips64el", "qemu-mips", "qemu-mipsel",
    "qemu-s390x", "qemu-loongarch64",
)
NAMES = {base + suffix for base in _QEMU_MANAGED_BASES for suffix in ("", "-static")}


def runtime_tool(name):
    if name not in NAMES:
        return shutil.which(name)
    runtimes = Path.home() / ".chimera" / "runtimes"
    profile = runtimes / "profile.json"
    if not profile.exists():
        return shutil.which(name)
    if profile.is_symlink() or not profile.is_file() or profile.stat().st_size > 1024 * 1024:
        raise ValueError("invalid CHIMERA runtime profile")
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate runtime profile key")
            result[key] = value
        return result
    data = json.loads(profile.read_bytes(), object_pairs_hook=unique)
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("tools"), dict):
        raise ValueError("invalid CHIMERA runtime profile schema")
    row = data["tools"].get(name)
    if row is None:
        return shutil.which(name)
    if not isinstance(row, dict) or not isinstance(row.get("path"), str) or not isinstance(row.get("sha256"), str):
        raise ValueError("invalid CHIMERA runtime tool entry")
    root = runtimes.resolve(strict=True)
    path = Path(row["path"])
    if not path.is_absolute():
        raise ValueError("runtime tool path must be absolute")
    exe = path.resolve(strict=True)
    if not exe.is_relative_to(root) or not exe.is_file() or not os.access(exe, os.X_OK):
        raise ValueError("runtime tool is not an executable inside user-local runtimes")
    pin = row["sha256"]
    if not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ValueError("invalid runtime tool SHA256 pin")
    with exe.open("rb") as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    if h.hexdigest() != pin:
        raise ValueError("local runtime tool SHA256 mismatch")
    return str(exe)
