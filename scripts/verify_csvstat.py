#!/usr/bin/env python3
"""Build independently compiled owned C CSVStat and verify translated execution."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from chimera.__main__ import translate, verify_target
from chimera.elf import load_supported_elf
from chimera.linux_guest_abi import lift_x86_process
from chimera.ir.reference import ir_eval

FLAGS = ["-O1", "-ffreestanding", "-fno-builtin", "-fno-pie", "-fno-pic",
         "-fno-stack-protector", "-fno-tree-vectorize",
         "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
         "-fno-optimize-sibling-calls", "-fno-if-conversion", "-fno-if-conversion2",
         "-fno-jump-tables", "-fno-tree-switch-conversion", "-mno-red-zone"]

def run(args):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=180)
    return p.returncode, p.stdout, p.stderr

def check(cmd):
    result = run(cmd)
    if result[0]:
        raise RuntimeError((cmd, result))

def oracle(s):
    if not re.fullmatch(r"[0-9]{1,3}(?:,[0-9]{1,3}){0,7}", s):
        return 2, b"", b""
    nums = [int(n) for n in s.split(",")]
    n, total = len(nums), sum(nums)
    line = (f"count={n:04} min={min(nums):04} max={max(nums):04} "
            f"sum={total:04} avg={total//n:04}\n")
    return 0, line.encode("ascii"), b""

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new directory")
    args = parser.parse_args()
    out = args.out.absolute()
    out.mkdir()
    source = ROOT / "examples/csvstat"
    entry = out / "entry.o"
    app, lib = out / "csvstat.o", out / "minilib.o"
    elf = out / "csvstat-x86"
    check(["as", "--64", "-o", entry, ROOT / "examples/virtumera/entry_argv.S"])
    check(["gcc", "-c", *FLAGS, source / "csvstat.c", "-o", app])
    check(["gcc", "-c", *FLAGS, source / "minilib.c", "-o", lib])
    check(["ld", "-m", "elf_x86_64", "-s", "-static", "--build-id=none",
           "-o", elf, entry, app, lib])
    verify_target(elf, "x86_64")
    cases = ["7,12,5", "999,999,999,999,999,999,999,999", "0", "001,004,002",
             "5,6", "", "1,", "1000", "1,2,3,4,5,6,7,8,9", "9,x"]
    for i, value in enumerate(cases):
        expected = oracle(value)
        assert run([elf, value]) == expected, ("native", value)
        guest_argv = (os.fsencode(elf), value.encode("ascii"))
        p = lift_x86_process(load_supported_elf(elf), guest_argv)
        result = ir_eval(p)
        assert (result.status, result.stdout, result.stderr, result.fault) == (
            *expected, None), ("reference", value, result)
        for backend in ("aot", "dbt"):
            switches = ([], ["--shared-engine"]) if backend == "dbt" else ([],)
            for extra in switches:
                actual = run([sys.executable, "-m", "chimera", "run", elf,
                              "--backend", backend, "--guest-entry",
                              "--trust-input", *extra, "--", value])
                assert actual == expected, (backend, value, actual, expected)
        if i < 2:
            for target, qemu in (("x86_64", []), ("aarch64", ["qemu-aarch64"]),
                                 ("riscv64", ["qemu-riscv64"])):
                dest = out / f"csvstat-{i}-{target}"
                translate(elf, dest, target, guest_argv=guest_argv)
                verify_target(dest, target)
                assert run([*qemu, dest]) == expected, (target, value)
        print(f"case {i}: {value!r}, status {expected[0]}, parity")
    print("10 CSV inputs, native/reference/CLI AOT/both DBT modes, "
          "6 emitted target ELF runs: exact parity.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
