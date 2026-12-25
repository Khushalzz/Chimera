#!/usr/bin/env python3
"""Verify original ByteSort on native, reference, both DBT modes, and AOT."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from chimera.__main__ import translate, verify_target
from chimera.elf import load_supported_elf
from chimera.linux_guest_abi import lift_x86_process
from chimera.ir.reference import ir_eval

def run(args):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=180)
    return p.returncode, p.stdout, p.stderr

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True,
                        help="new directory")
    args = parser.parse_args()
    out = args.out.absolute()
    out.mkdir()
    source = ROOT / "examples/bytesort/bytesort.S"
    obj = out / "bytesort.o"
    elf = out / "bytesort-x86"
    for cmd in (["as", "--64", "-o", obj, source],
                ["ld", "-m", "elf_x86_64", "-s", "-static", "--build-id=none",
                 "-o", elf, obj]):
        status, stdout, stderr = run(cmd)
        if status:
            raise RuntimeError((cmd, status, stdout, stderr))
    verify_target(elf, "x86_64")
    # Distinct inputs, empty string, repeated chars, bound, and invalid input.
    cases = ["banana!", "", "zzzz", "ZYXWVU9876543210" * 4,
             "A" * 65, "not\nprintable"]
    for index, input_text in enumerate(cases):
        data = input_text.encode("ascii")
        valid = len(data) <= 64 and all(32 <= v <= 126 for v in data)
        expected = ((0, bytes(sorted(data)) + b"\n" + bytes(sorted(set(data))) +
                     b"\n", b"") if valid else (2, b"", b""))
        native = run([elf, input_text])
        assert native == expected, ("native", index, native, expected)
        guest_argv = (os.fsencode(elf), data)
        p = lift_x86_process(load_supported_elf(elf), guest_argv)
        r = ir_eval(p)
        assert (r.status, r.stdout, r.stderr, r.fault) == (*expected, None), (
            "reference", index, r)
        for backend in ("aot", "dbt"):
            switches = ([], ["--shared-engine"]) if backend == "dbt" else ([],)
            for extra in switches:
                actual = run([sys.executable, "-m", "chimera", "run", elf,
                              "--backend", backend, "--guest-entry",
                              "--trust-input", *extra, "--", input_text])
                assert actual == expected, (backend, index, actual, expected)
        # Emit all target ELFs for two distinct valid inputs, including empty.
        if index < 2:
            for target, oracle in (("x86_64", []), ("aarch64", ["qemu-aarch64"]),
                                   ("riscv64", ["qemu-riscv64"])):
                dest = out / f"bytesort-{index}-{target}"
                translate(elf, dest, target, guest_argv=guest_argv)
                verify_target(dest, target)
                assert run([*oracle, dest]) == expected, (target, index)
        print(f"case {index}: {len(data)} bytes, status {expected[0]}, parity")
    print("Six owned inputs; native, IR evaluator, actual CLI AOT and both DBT "
          "modes matched. Six emitted ELF executions matched across three targets.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
