"""Export lifted CHIMERA guest IR (Python dataclasses) to the Rust `chimera-ir` JSON schema.

Main-agent owned bridge tool. Usage:

    python tools/v2/ir_export.py --elf /path/to/program --out /tmp/program.ir.json
    python tools/v2/ir_export.py --elf /path/to/program --out /tmp/program.ir.json --evaluate

The exporter only serializes; it never changes translator semantics.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIFTER = ROOT / "v2" / "lifter"
if str(LIFTER) not in sys.path:
    sys.path.insert(0, str(LIFTER))


def _ty(ty):
    return "bool" if ty == "bool" else int(ty)


def _atom(a):
    from chimera.ir import schema as ir
    if type(a) is ir.Const:
        value = a.value if isinstance(a.value, bool) else int(a.value)
        return {"k": "const", "value": value, "ty": _ty(a.ty)}
    if type(a) is ir.Value:
        return {"k": "value", "id": int(a.id), "ty": _ty(a.ty)}
    raise TypeError(f"unsupported atom {type(a).__name__}")


def _val(v):
    return {"id": int(v.id), "ty": _ty(v.ty)}


def _vval(v):
    return {"id": int(v.id)}


def _key(k):
    return {"pc": int(k.pc), "context": [int(c) for c in k.context]}


def _effect(op):
    from chimera.ir import schema as ir
    name = type(op).__name__
    if name == "ReadReg":
        return {"op": "read_reg", "out": _val(op.out), "reg": op.reg, "lsb": int(op.lsb)}
    if name == "WriteReg":
        return {"op": "write_reg", "reg": op.reg, "src": _atom(op.src), "policy": op.policy, "lsb": int(op.lsb)}
    if name == "ReadFlag":
        return {"op": "read_flag", "out": _val(op.out), "name": op.name}
    if name == "WriteFlag":
        return {"op": "write_flag", "name": op.name, "src": None if op.src is None else _atom(op.src)}
    if name == "WriteFlagSelect":
        return {"op": "write_flag_select", "name": op.name, "cond": _atom(op.cond),
                "yes": None if op.yes is None else _atom(op.yes), "no": None if op.no is None else _atom(op.no)}
    if name == "MulHigh":
        return {"op": "mul_high", "out": _val(op.out), "lhs": _atom(op.lhs), "rhs": _atom(op.rhs)}
    if name == "Div":
        return {"op": "div", "out": _val(op.out), "lhs": _atom(op.lhs), "high": _atom(op.high), "rhs": _atom(op.rhs),
                "signed": op.signed, "remainder": op.remainder}
    if name == "Alu":
        return {
            "op": "alu",
            "out": _val(op.out),
            "alu": op.op,
            "lhs": _atom(op.lhs),
            "rhs": _atom(op.rhs),
            "flags": [[n, _val(v)] for n, v in op.flags],
        }
    if name == "Cast":
        return {"op": "cast", "out": _val(op.out), "src": _atom(op.src), "kind": op.kind}
    if name == "BoolNot":
        return {"op": "bool_not", "out": _val(op.out), "src": _atom(op.src)}
    if name == "Select":
        return {"op": "select", "out": _val(op.out), "cond": _atom(op.cond), "yes": _atom(op.yes), "no": _atom(op.no)}
    if name == "Load":
        return {"op": "load", "out": _val(op.out), "addr": _atom(op.addr)}
    if name == "CheckTarget":
        return {"op": "check_target", "src": _atom(op.src), "expected": int(op.expected)}
    if name == "FSLoad":
        return {"op": "fs_load", "out": _val(op.out), "disp": int(op.disp)}
    if name == "FSStore":
        return {"op": "fs_store", "disp": int(op.disp), "src": _atom(op.src)}
    if name == "Store":
        return {"op": "store", "addr": _atom(op.addr), "src": _atom(op.src)}
    if name == "Push64":
        return {"op": "push64", "stack_reg": op.stack_reg, "src": _atom(op.src)}
    if name == "Pop64":
        return {"op": "pop64", "out": _val(op.out), "stack_reg": op.stack_reg}
    if name == "VReadReg":
        return {"op": "v_read_reg", "out": _vval(op.out), "reg": op.reg}
    if name == "VWriteReg":
        return {"op": "v_write_reg", "reg": op.reg, "src": None if op.src is None else _vval(op.src)}
    if name == "VConst":
        return {"op": "v_const", "out": _vval(op.out), "data": list(op.data)}
    if name == "VMovD":
        return {"op": "v_mov_d", "out": _vval(op.out), "src": _atom(op.src)}
    if name in ("VMulUDQ", "VUnpackLo32", "VCmpGt32", "VPandN"):
        return {"op": "v_" + {"VMulUDQ":"mul_udq","VUnpackLo32":"unpack_lo32","VCmpGt32":"cmp_gt32","VPandN":"pandn"}[name],
                "out": _vval(op.out), "lhs": _vval(op.lhs), "rhs": _vval(op.rhs)}
    if name == "VExtractD":
        return {"op": "v_extract_d", "out": _val(op.out), "src": _vval(op.src)}
    if name in ("VXor", "VAnd", "VOr", "VUnpackLo8"):
        return {"op": "v_" + {"VXor": "xor", "VAnd": "and", "VOr": "or", "VUnpackLo8": "unpack_lo8"}[name],
                "out": _vval(op.out), "lhs": _vval(op.lhs), "rhs": _vval(op.rhs)}
    if name in ("VShuffleLo16", "VShuffle32"):
        return {"op": "v_shuffle_lo16" if name == "VShuffleLo16" else "v_shuffle32",
                "out": _vval(op.out), "src": _vval(op.src), "imm8": int(op.imm8)}
    if name == "VLoad":
        return {"op": "v_load", "out": _vval(op.out), "addr": _atom(op.addr), "alignment": int(op.alignment)}
    if name == "VLoadQ":
        return {"op": "v_load_q", "out": _vval(op.out), "addr": _atom(op.addr)}
    if name == "VStoreQ":
        return {"op": "v_store_q", "addr": _atom(op.addr), "src": _vval(op.src)}
    if name == "VStoreD":
        return {"op": "v_store_d", "addr": _atom(op.addr), "src": _vval(op.src)}
    if name == "VStore":
        return {"op": "v_store", "addr": _atom(op.addr), "src": _vval(op.src), "alignment": int(op.alignment)}
    if name == "F80":
        return {"op": "f80", "f80": op.op, "outs": [_val(v) for v in op.outs], "ins": [_atom(a) for a in op.ins]}
    raise TypeError(f"unsupported effect {name}")


def _term(t):
    name = type(t).__name__
    if name == "Goto":
        return {"op": "goto", "target": _key(t.target)}
    if name == "Branch":
        return {"op": "branch", "cond": _atom(t.cond), "yes": _key(t.yes), "no": _key(t.no)}
    if name == "Call":
        return {"op": "call", "target": _key(t.target), "return_pc": int(t.return_pc), "stack_reg": t.stack_reg}
    if name == "Ret":
        return {"op": "ret", "target": _key(t.target), "expected": int(t.expected), "stack_reg": t.stack_reg}
    if name == "LinkCall":
        return {"op": "link_call", "target": _key(t.target), "return_pc": int(t.return_pc), "link_reg": t.link_reg}
    if name == "LinkRet":
        return {"op": "link_ret", "target": _key(t.target), "expected": int(t.expected), "link_reg": t.link_reg}
    if name == "DynamicCall":
        return {"op": "dynamic_call", "target": _key(t.target), "continuation": _key(t.continuation), "stack_reg": t.stack_reg}
    if name == "DynamicRet":
        return {"op": "dynamic_ret", "allowed": [_key(k) for k in t.allowed], "stack_reg": t.stack_reg}
    if name == "Syscall":
        return {
            "op": "syscall",
            "service": t.service,
            "args": [_atom(a) for a in t.args],
            "result_reg": t.result_reg,
            "next": _key(t.next),
            "set_regs": [[n, _atom(c)] for n, c in t.set_regs],
            "undef_regs": list(t.undef_regs),
            "undef_flags": list(t.undef_flags),
        }
    if name == "Exit":
        return {"op": "exit", "status": _atom(t.status)}
    if name == "GuestTrap":
        return {"op": "guest_trap"}
    if name == "UnimplementedTrap":
        return {"op": "unimplemented_trap", "kind": t.kind, "pc": int(t.pc), "text": t.text}
    raise TypeError(f"unsupported terminator {name}")


def export_program(p) -> dict:
    stack = None
    if p.stack is not None:
        stack = {"base": int(p.stack.base), "size": int(p.stack.size), "initial": list(p.stack.initial)}
    return {
        "registers": [{"name": r.name, "width": int(r.width)} for r in p.registers],
        "initial_regs": [[n, int(v), int(d)] for n, v, d in p.initial_regs],
        "initial_flags": [[n, (None if v is None else bool(v))] for n, v in p.initial_flags],
        "segments": [
            {"vaddr": int(s.vaddr), "data": list(s.data), "memsz": int(s.memsz), "flags": int(s.flags)}
            for s in p.segments
        ],
        "stack": stack,
        "entry": _key(p.entry),
        "blocks": [
            {"key": _key(b.key), "effects": [_effect(op) for op in b.effects], "terminator": _term(b.terminator)}
            for b in p.blocks
        ],
        "vector_registers": [{"name": r.name} for r in getattr(p, "vector_registers", ())],
        "initial_vectors": [
            [n, None if data is None else list(data)] for n, data in getattr(p, "initial_vectors", ())
        ],
        "linux_runtime": bool(getattr(p, "linux_runtime", False)),
        "permitted_dirs": [d for d in getattr(p, "permitted_dirs", ())],
    }


def runtime_payload(program, image):
    """Remove all fixture entry bytes. Only ELF metadata survives compilation."""
    if not program.linux_runtime or program.stack is None or program.entry.pc != image.entry:
        raise ValueError("runtime arguments require Linux process entry")
    payload = export_program(program)
    payload["stack"]["initial"] = []
    payload["initial_regs"] = [r for r in payload["initial_regs"] if r[0] != "rsp"]
    payload["process_entry"] = {"phdr": image.phdr}
    return payload


def lift_elf_to_program(elf_path, *, allow_vector=False, allow_linux_runtime=False, guest_argv=None, allow_unsupported_traps=False):
    from chimera.elf import load_supported_elf
    from chimera.lift import lift_image
    image = load_supported_elf(elf_path, allow_tls_metadata=guest_argv is not None and allow_linux_runtime)
    if guest_argv is not None:
        from chimera.linux_guest_abi import lift_x86_process
        return lift_x86_process(image, guest_argv, allow_unsupported_traps=allow_unsupported_traps, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)
    return lift_image(image, allow_vector=allow_vector, allow_linux_runtime=allow_linux_runtime)


def lift_pe_to_program(pe_path):
    from chimera.pe_loader import load_pe
    from chimera.win32_abi import lift_win32_image
    return lift_win32_image(load_pe(pe_path))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--elf")
    source.add_argument("--pe")
    parser.add_argument("--guest-entry", action="store_true")
    parser.add_argument("--specialize-argv", action="store_true", help="embed fixed entry stack instead of native runtime argv")
    parser.add_argument("--guest-arg", action="append", default=[])
    parser.add_argument("--out", required=True)
    parser.add_argument("--evaluate", action="store_true", help="run the Python reference interpreter and print a summary")
    parser.add_argument("--allow-vector", action="store_true")
    parser.add_argument("--allow-unsupported-traps", action="store_true")
    parser.add_argument("--linux-runtime", action="store_true")
    args = parser.parse_args(argv)
    if args.pe:
        if args.guest_entry or args.guest_arg:
            parser.error("PE process arguments are not yet modeled")
        program = lift_pe_to_program(args.pe)
    else:
        import os
        guest_argv = tuple(os.fsencode(a) for a in (args.elf, *args.guest_arg)) if args.guest_entry else None
        program = lift_elf_to_program(
            args.elf, allow_vector=args.allow_vector, allow_linux_runtime=args.linux_runtime,
            guest_argv=guest_argv, allow_unsupported_traps=args.allow_unsupported_traps
        )
    if args.guest_entry and args.linux_runtime and not args.specialize_argv:
        from chimera.elf import load_supported_elf
        payload = runtime_payload(program, load_supported_elf(args.elf, allow_tls_metadata=True))
    else:
        payload = export_program(program)
    Path(args.out).write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    summary = {
        "binary": args.elf or args.pe,
        "format": "pe" if args.pe else "elf",
        "out": args.out,
        "registers": len(payload["registers"]),
        "blocks": len(payload["blocks"]),
        "effects": sum(len(b["effects"]) for b in payload["blocks"]),
        "segments": len(payload["segments"]),
    }
    if args.evaluate:
        from chimera.ir.reference import evaluate
        result = evaluate(program, stdin=b"")
        summary.update(
            status=result.status,
            stdout_b64=base64.b64encode(result.stdout).decode("ascii"),
            stderr_b64=base64.b64encode(result.stderr).decode("ascii"),
            steps=result.steps,
            fault=result.fault,
        )
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
