#!/usr/bin/env python3
"""Compile and probe only the repository-owned simple static musl string app."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.probe_libc_owned import zig_command
from chimera.__main__ import verify_target, translate
from chimera.elf import load_supported_elf
from chimera.linux_guest_abi import lift_x86_process
from chimera.x86_lifter import Unsupported
from chimera.ir.reference import ir_eval

FIXTURE = ROOT / "tests/fixtures/libc_string.c"
CASES = ("hello", "world", "")

def run(cmd, env=None):
    return subprocess.run([str(x) for x in cmd], capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=180, env=env)

def outcome(p, expected):
    actual = (p.returncode, p.stdout, p.stderr)
    return dict(status=actual[0], stdout_hex=actual[1].hex(),
                stderr_hex=actual[2].hex(), exact_parity=actual==expected)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="fresh directory")
    opt=parser.parse_args()
    out=opt.out.absolute()
    out.mkdir()
    report={"schema":1,"source":str(FIXTURE.relative_to(ROOT)),
            "source_sha256":hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
            "cases":[]}
    env=dict(os.environ)
    env.setdefault("ZIG_LOCAL_CACHE_DIR",str(out/"zig-local"))
    env.setdefault("ZIG_GLOBAL_CACHE_DIR",str(out/"zig-global"))
    zig=zig_command()
    version=run([*zig,"version"],env)
    if version.returncode:
        raise RuntimeError(version.stderr.decode(errors="replace"))
    report["zig_version"]=version.stdout.decode().strip()
    if report["zig_version"]!="0.17.1":
        raise RuntimeError("This probe requires the repository-pinned Zig 0.17.1.")
    elf=out/"libc-string-original-x86"
    flags=["cc","-target","x86_64-linux-musl","-static","-O2","-s",
           "-fno-pie","-no-pie","-fno-builtin-strcmp","-fno-builtin-strlen"]
    report["compiler_flags"]=flags
    built=run([*zig,*flags,FIXTURE,"-o",elf],env)
    if built.returncode:
        raise RuntimeError(built.stderr.decode(errors="replace"))
    verify_target(elf,"x86_64")
    report["elf_sha256"]=hashlib.sha256(elf.read_bytes()).hexdigest()
    report["elf_size"]=elf.stat().st_size
    qemu=shutil.which("qemu-x86_64")
    for i, value in enumerate(CASES):
        expected=(0 if value=="hello" else 3,value.encode(),b"")
        rec={"argv":[value],"expected":{"status":expected[0],
                                      "stdout_hex":expected[1].hex(),
                                      "stderr_hex":expected[2].hex()}}
        report["cases"].append(rec)
        rec["native"]=outcome(run([elf,value]),expected)
        rec["qemu_original"]=outcome(run([qemu,elf,value]),expected) if qemu else {
            "status":"not_installed","exact_parity":False}
        if not rec["native"]["exact_parity"] or not rec["qemu_original"]["exact_parity"]:
            rec["admission"]="not_attempted_oracle_unverified"
            continue
        guest_argv=(os.fsencode(elf),value.encode())
        try:
            image=load_supported_elf(elf,allow_tls_metadata=True)
            p=lift_x86_process(image,guest_argv,allow_vector=True,allow_linux_runtime=True)
        except (Unsupported,ValueError) as exc:
            rec.update(admission="rejected",first_reason=str(exc))
            continue
        rec["admission"]="admitted"
        ref=ir_eval(p)
        rec["reference"]={"status":ref.status,"stdout_hex":ref.stdout.hex(),
                          "stderr_hex":ref.stderr.hex(),"fault":ref.fault,
                          "exact_parity":(ref.status,ref.stdout,ref.stderr,ref.fault)==(*expected,None)}
        if not rec["reference"]["exact_parity"]:
            continue
        rec["dbt"]={}
        for shared in False,True:
            args=[sys.executable,"-m","chimera","run",elf,"--backend","dbt",
                  "--trust-input","--guest-entry","--linux-runtime","--allow-vector"]
            if shared:
                args.append("--shared-engine")
            result=run([*args,"--",value],env)
            rec["dbt"]["shared" if shared else "independent"]=outcome(result,expected)
        rec["aot"]={}
        for target,oracle in (("x86_64",None),("aarch64","qemu-aarch64")):
            if oracle and not shutil.which(oracle):
                rec["aot"][target]={"status":"not_installed","exact_parity":False}
                continue
            dest=out/f"libc-string-{i}-{target}"
            try:
                translate(elf,dest,target,guest_argv=guest_argv,
                          allow_vector=True,allow_linux_runtime=True)
                verify_target(dest,target)
                rec["aot"][target]=outcome(run(([oracle] if oracle else [])+[dest]),expected)
            except (Unsupported,ValueError,RuntimeError,OSError,subprocess.TimeoutExpired) as exc:
                rec["aot"][target]={"status":"failed","reason":str(exc),"exact_parity":False}
    def all_pass(rec):
        return (rec.get("admission")=="admitted" and
                rec.get("reference",{}).get("exact_parity") is True and
                all(rec.get("dbt",{}).get(k,{}).get("exact_parity") is True
                    for k in ("independent","shared")) and
                all(rec.get("aot",{}).get(k,{}).get("exact_parity") is True
                    for k in ("x86_64","aarch64")))
    report["complete_translated_parity"]=all(all_pass(c) for c in report["cases"])
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
    return 0 if report["complete_translated_parity"] else 1

if __name__=="__main__":
    raise SystemExit(main())
