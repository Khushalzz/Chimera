"""Explain the current bootstrap admission decision without executing an input binary."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from .elf import load_supported_elf, PF_R, PF_W, PF_X
from .lift import emit_c, Unsupported


def inspect_binary(path: Path) -> dict:
    report = {"input": path.name, "input_architecture": None, "entry": None,
              "segments": [], "admitted": False, "reason": None,
              "targets": [], "scope": "narrow-aot-bootstrap"}
    try:
        image = load_supported_elf(path)
    except (OSError, ValueError) as exc:
        report["reason"] = str(exc)
        return report
    report["input_architecture"] = ("x86_64" if image.machine==62 else "aarch64") + "-linux-elf64-et_exec"
    report["entry"] = hex(image.entry)
    report["segments"] = [{"guest_address": hex(s.vaddr), "file_bytes": len(s.data),
                            "memory_bytes": s.memsz,
                            "permissions": ''.join(c if s.flags & mask else '-' for mask,c in [(PF_R,'r'),(PF_W,'w'),(PF_X,'x')])}
                           for s in image.segments]
    try:
        source = emit_c(image)
    except (Unsupported, ValueError) as exc:
        report["reason"] = str(exc)
        return report
    report.update(admitted=True, reason="reachable-code static checks passed",
                  targets=["x86_64","aarch64","riscv64"], generated_c_bytes=len(source.encode('utf-8')))
    return report


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description="Inspect CHIMERA's static bootstrap admission without executing a binary")
    parser.add_argument("input", type=Path)
    args=parser.parse_args(argv)
    report=inspect_binary(args.input)
    print(json.dumps(report,indent=2))
    return 0 if report["admitted"] else 1

if __name__ == '__main__':
    raise SystemExit(main())
