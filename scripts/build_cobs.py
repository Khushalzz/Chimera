"""Build a trusted x86 COBS utility and verify binary-only translation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

from chimera.__main__ import translate, verify_target
from chimera.elf import load_supported_elf
from chimera.ir.reference import ir_eval
from chimera.linux_guest_abi import lift_x86_process

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "cobs"
DEFAULT = "11220033ff"
TARGETS = ("x86_64", "aarch64", "riscv64")
FLAGS = """
-O1 -ffreestanding -fno-builtin -fno-pie -fno-pic -fno-stack-protector
-fno-tree-vectorize -fno-asynchronous-unwind-tables -fno-unwind-tables
-fno-optimize-sibling-calls -fno-if-conversion -fno-if-conversion2
-fno-jump-tables -fno-tree-switch-conversion -mno-red-zone
-nostdlib -static -no-pie -s -Wl,--build-id=none
""".split()


def oracle(payload):
    """Split at zeros, then divide each run into COBS blocks of at most 254 bytes."""
    frame = bytearray()
    runs = payload.split(b'\0')
    for index, run in enumerate(runs):
        while len(run) >= 254:
            frame.append(255)
            frame.extend(run[:254])
            run = run[254:]
            if not run and index == len(runs) - 1:
                return bytes(frame) + b'\0' + payload
        frame.append(len(run) + 1)
        frame.extend(run)
    return bytes(frame) + b'\0' + payload


def compile_guest(out):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise RuntimeError("Requires a Linux x86-64 host")
    out.mkdir()
    shutil.copyfile(DEMO / "upstream/LICENSE.txt", out / "LICENSE-cobs.txt")
    guest = out / "packet.elf"
    subprocess.run(["gcc", *FLAGS, DEMO / "entry.S", DEMO / "packet.c",
                    DEMO / "upstream/cobs.c", "-o", guest], check=True, timeout=60)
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


def build(out, arg):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,512}", arg):
        raise ValueError("Expected 0 to 512 bytes of contiguous hexadecimal pairs")
    expected = oracle(bytes.fromhex(arg))
    out = out.absolute()
    guest = compile_guest(out)
    checks = {}

    def check(label, result, status):
        (out / f"{label}.stdout").write_bytes(result.stdout)
        (out / f"{label}.stderr").write_bytes(result.stderr)
        if (status, result.stdout, result.stderr) != (0, expected, b""):
            raise RuntimeError(f"{label} mismatch (exit {status}), see {out}")
        checks[label] = {"exit": status, "stdout_hex": result.stdout.hex(), "stderr": ""}

    native = execute([guest, arg])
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

    report = {"argv": [str(guest), arg], "oracle_hex": expected.hex(),
              "artifacts": artifacts, "checks": checks}
    (out / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--hex", default=DEFAULT)
    args = parser.parse_args()
    try:
        report = build(args.out, args.hex)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"COBS demo: {exc}\n")
    print("Exact parity across", ", ".join(report["checks"]))
    print("Frame + delimiter + decoded payload:", report["oracle_hex"])
    print(args.out / "manifest.json")
