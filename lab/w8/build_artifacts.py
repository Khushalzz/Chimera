#!/usr/bin/env python3
"""Build tiny self-authored lab artifacts (ELF / PE / Mach-O) with locally available compilers.

Never downloads anything; missing toolchains are reported as skipped. Building is
separate from running (see run_artifacts.py) and never produces evidence receipts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

C_SOURCE = r'''
#include <stdio.h>
int main(int argc, char **argv) {
    unsigned long long h = 1469598103934665603ULL;
    for (int i = 1; i < argc; i++) {
        const unsigned char *p = (const unsigned char *)argv[i];
        while (*p) { h ^= (unsigned long long)*p++; h *= 1099511628211ULL; }
    }
    printf("CHIMERA_LAB_OK arch=%s args=%d hash=%016llx\n", ARCH_LABEL, argc - 1, h);
    fflush(stdout);
    return 0;
}
'''

# (guest_arch label, candidate compiler commands, extra flags)
# Debian/Ubuntu cross toolchains install triplet-prefixed binaries (aarch64-linux-gnu-gcc)
# even though the *packages* are named gcc-aarch64-linux-gnu. Both spellings are probed so
# the lab works on distros using either convention.
LINUX_ELF_TARGETS = [
    ("x86", [["i686-linux-gnu-gcc"], ["gcc-i686-linux-gnu"]], ["-static"]),
    ("aarch64", [["aarch64-linux-gnu-gcc"], ["gcc-aarch64-linux-gnu"]], ["-static"]),
    ("arm", [["arm-linux-gnueabihf-gcc"], ["gcc-arm-linux-gnueabihf"]], ["-static"]),
    ("riscv64", [["riscv64-linux-gnu-gcc"], ["gcc-riscv64-linux-gnu"]], ["-static"]),
    ("ppc64le", [["powerpc64le-linux-gnu-gcc"], ["gcc-powerpc64le-linux-gnu"]], ["-static"]),
    ("s390x", [["s390x-linux-gnu-gcc"], ["gcc-s390x-linux-gnu"]], ["-static"]),
    ("mips64", [["mips64-linux-gnuabi64-gcc"], ["gcc-mips64-linux-gnuabi64"]], ["-static"]),
    ("loongarch64", [["loongarch64-linux-gnu-gcc"], ["gcc-loongarch64-linux-gnu"]], ["-static"]),
    ("x86_64", [["x86_64-linux-gnu-gcc"], ["gcc-x86-64-linux-gnu"]], ["-static"]),  # cross x86_64 on non-x86_64 Linux hosts
]
PE_TARGETS = [
    ("x86_64", [["x86_64-w64-mingw32-gcc"]], ["-static"]),
    ("x86", [["i686-w64-mingw32-gcc"]], ["-static"]),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compile_one(out_dir: Path, src: Path, name: str, compilers: list[list[str]], extra: list[str],
                arch_label: str, fmt: str, guest_os: str, guest_arch: str, skipped: list[dict]) -> dict | None:
    """Try each candidate compiler command in order; report every failure reason.

    Building is not execution: no receipt is produced here and a failed build only
    records why the artifact could not be produced.
    """
    target = out_dir / name
    reasons: list[str] = []
    for compiler in compilers:
        exe = shutil.which(compiler[0])
        if not exe:
            reasons.append(f"compiler not found: {compiler[0]}")
            continue
        cmd = [exe, *compiler[1:], *extra, f'-DARCH_LABEL="{arch_label}"', str(src), "-o", str(target)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            reasons.append(f"{compiler[0]}: compile error: {exc}")
            continue
        if proc.returncode != 0 or not target.is_file():
            reasons.append(f"{compiler[0]}: compiler exited {proc.returncode}: {proc.stderr.strip()[:200]}")
            continue
        return {
            "name": name, "path": str(target.resolve()), "format": fmt, "guest_os": guest_os,
            "guest_arch": guest_arch, "arch_label": arch_label, "sha256": sha256_file(target),
            "compiler": " ".join(Path(exe).name if i == 0 else c for i, c in enumerate(compiler)),
        }
    skipped.append({"target": name, "reason": "; ".join(reasons) or "no compiler candidates"})
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="output directory for artifacts + manifest.json")
    args = parser.parse_args(argv)
    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    system = platform.system()
    host_arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())

    built: list[dict] = []
    skipped: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="w8-src-") as td:
        src = Path(td) / "lab_probe.c"
        src.write_text(C_SOURCE, encoding="utf-8")

        if system == "Linux":
            # Native host-arch ELF first.
            native_cc = ["gcc"] if shutil.which("gcc") else (["clang"] if shutil.which("clang") else [])
            if native_cc:
                entry = compile_one(out_dir, src, f"hello-linux-{host_arch}-native", [native_cc], ["-static"],
                                    host_arch, "ELF", "linux", host_arch, skipped)
                if entry:
                    built.append(entry)
            for arch, ccs, flags in LINUX_ELF_TARGETS:
                if arch == host_arch:
                    continue  # native build above covers the host arch
                entry = compile_one(out_dir, src, f"hello-linux-{arch}", ccs, flags, arch, "ELF", "linux", arch, skipped)
                if entry:
                    built.append(entry)
            for arch, ccs, flags in PE_TARGETS:
                entry = compile_one(out_dir, src, f"hello-windows-{arch}.exe", ccs, flags, arch, "PE", "windows", arch, skipped)
                if entry:
                    built.append(entry)
        elif system == "Darwin":
            clang = shutil.which("clang")
            if clang:
                for arch, label in (("arm64", "aarch64"), ("x86_64", "x86_64")):
                    entry = compile_one(out_dir, src, f"hello-macos-{label}", [["clang", "-arch", arch]], [],
                                        label, "Mach-O", "macos", label, skipped)
                    if entry:
                        built.append(entry)
            else:
                skipped.append({"target": "macho", "reason": "clang not found"})
        elif system == "Windows":
            skipped.append({"target": "windows-builds", "reason": "no mingw toolchain expected on Windows runners; run_artifacts --system-probes provides native PE receipts"})
        else:
            skipped.append({"target": "all", "reason": f"unsupported build host {system}"})

    manifest = {"schema": 1, "host_os": system, "host_arch": host_arch, "artifacts": built, "skipped": skipped}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"built": [b["name"] for b in built],
                      "skipped": [{"target": s["target"], "reason": s["reason"]} for s in skipped]},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
