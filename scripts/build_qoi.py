"""Build a trusted x86 QOI tile encoder and verify binary-only translation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

from chimera.__main__ import translate, verify_target
from chimera.elf import load_supported_elf
from chimera.ir.reference import ir_eval
from chimera.linux_guest_abi import lift_x86_process

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "qoi"
TARGETS = ("x86_64", "aarch64", "riscv64")
FLAGS = """
-O2 -finline-limit=10000 -ffunction-sections -Wl,--gc-sections
-fno-tree-loop-distribute-patterns -flto -fno-store-merging -mno-sse
-ffreestanding -fno-builtin -fno-pie -fno-pic -fno-stack-protector
-fno-tree-vectorize -fno-asynchronous-unwind-tables -fno-unwind-tables
-fno-optimize-sibling-calls -fno-if-conversion -fno-if-conversion2
-fno-jump-tables -fno-tree-switch-conversion -mno-red-zone
-nostdlib -static -no-pie -s -Wl,--build-id=none
""".split()


def sample():
    """A small RGBA test pattern with transparent corners and repeated colors."""
    palette = (bytes(4), bytes.fromhex("08213aff"), bytes.fromhex("37c0acff"),
               bytes.fromhex("fbd87fff"), bytes.fromhex("ffffffff"))
    rows = ("00111100", "01222210", "12222221", "12244221",
            "12244221", "12222331", "01223310", "00111100")
    return b"".join(palette[int(i)] for row in rows for i in row)


def decode_tile(blob):
    """Independent check of this encoder's single 8x8 RGBA sRGB output."""
    if (blob[:14] != b"qoif\0\0\0\x08\0\0\0\x08\x04\0" or
            blob[-8:] != bytes(7) + b"\x01"):
        raise ValueError("Invalid QOI tile header or trailer")
    data = iter(blob[14:-8])
    cache = [bytes(4)] * 64
    pixel = bytes((0, 0, 0, 255))
    output = bytearray()
    try:
        for tag in data:
            repeat = 1
            if tag == 255:
                pixel = bytes((next(data), next(data), next(data), next(data)))
            elif tag == 254:
                pixel = bytes((next(data), next(data), next(data), pixel[3]))
            elif tag < 64:
                pixel = cache[tag]
            elif tag < 192:
                if tag < 128:
                    delta = [((tag >> shift) & 3) - 2 for shift in (4, 2, 0)]
                else:
                    extra = next(data)
                    green = (tag & 63) - 32
                    delta = [green + (extra >> 4) - 8, green, green + (extra & 15) - 8]
                pixel = bytes((c + d) % 256 for c, d in zip(pixel, delta)) + pixel[3:]
            else:
                repeat = (tag & 63) + 1
            slot = sum(c * k for c, k in zip(pixel, (3, 5, 7, 11))) % 64
            cache[slot] = pixel
            output.extend(pixel * repeat)
            if len(output) > 256:
                raise ValueError("Too many pixels")
    except StopIteration as exc:
        raise ValueError("Truncated QOI chunk") from exc
    if len(output) != 256:
        raise ValueError("Missing pixels")
    return bytes(output)


def compile_guest(out):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise RuntimeError("Requires a Linux x86-64 host")
    out.mkdir()
    shutil.copyfile(DEMO / "upstream/LICENSE", out / "LICENSE-qoi.txt")
    guest = out / "tile.elf"
    subprocess.run(["gcc", *FLAGS, DEMO / "entry.S", DEMO / "tile.c", "-o", guest], check=True, timeout=60)
    verify_target(guest, "x86_64")
    return guest


def execute(command):
    return subprocess.run(command, cwd=ROOT, capture_output=True, timeout=90)


def reference(guest, arg):
    program = lift_x86_process(load_supported_elf(guest), (bytes(guest), os.fsencode(arg)))
    result = ir_eval(program)
    if result.fault is not None:
        raise RuntimeError(f"IR fault: {result.fault}")
    return result


def artifact(path, arch):
    verify_target(path, arch)
    return {"file": path.name, "architecture": arch,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "size": path.stat().st_size}


def build(out, rgba):
    if len(rgba) != 256:
        raise ValueError("Expected exactly 256 bytes of raw 8x8 RGBA data")
    arg = rgba.hex()
    out = out.absolute()
    guest = compile_guest(out)
    (out / "input.rgba").write_bytes(rgba)
    native = execute([guest, arg])
    expected = native.stdout
    if native.returncode or native.stderr or decode_tile(expected) != rgba:
        raise RuntimeError("Native QOI output failed the pixel check")
    checks = {}

    def check(label, result, status):
        (out / f"{label}.qoi").write_bytes(result.stdout)
        (out / f"{label}.stderr").write_bytes(result.stderr)
        if (status, result.stdout, result.stderr) != (0, expected, b""):
            raise RuntimeError(f"{label} mismatch (exit {status}), see {out}")
        checks[label] = {"exit": status, "bytes": len(expected), "stderr": ""}

    check("native", native, native.returncode)
    ref = reference(guest, arg)
    check("reference", ref, ref.status)
    dbt = execute([sys.executable, "-m", "chimera", "run", guest, "--backend", "dbt",
                   "--guest-entry", "--trust-input", "--", arg])
    check("dbt", dbt, dbt.returncode)
    artifacts = {"native": artifact(guest, "x86_64")}
    argv = (bytes(guest), os.fsencode(arg))
    for arch in TARGETS:
        target = out / f"translated-{arch}.elf"
        translate(guest, target, arch, guest_argv=argv)
        artifacts[arch] = artifact(target, arch)
        runner = [] if arch == "x86_64" else [f"qemu-{arch}"]
        result = execute([*runner, target])
        check(arch, result, result.returncode)
        artifacts[arch]["runner"] = runner[0] if runner else "native"

    report = {"argv": [str(guest), arg], "qoi_sha256": hashlib.sha256(expected).hexdigest(),
              "artifacts": artifacts, "checks": checks}
    (out / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--rgba", type=Path, help="8x8 raw RGBA file")
    args = parser.parse_args()
    try:
        pixels = sample()
        if args.rgba is not None:
            with args.rgba.open("rb") as stream:
                pixels = stream.read(257)
        report = build(args.out, pixels)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"QOI demo: {exc}\n")
    print("Exact parity across", ", ".join(report["checks"]))
    print("Recovered all 64 pixels from", report["checks"]["native"]["bytes"], "QOI bytes")
    print(args.out / "manifest.json")
