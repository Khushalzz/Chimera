#!/usr/bin/env python3
"""Run one real cross-arch ELF via plan_qemu_linux + QEMU and write an honest receipt.

Run ONLY on a Linux host where QEMU-user (and optionally bwrap) is actually
installed. Never writes a receipt from mocks and never retries on failure.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from chimera.qemu_multiarch import plan_qemu_linux
from chimera.sandbox import sanitized_env, wrap_bwrap

SLUG_TO_ROUTE = {
    "x86_64": "linux-to-linux-x86_64-qemu",
    "x86": "linux-to-linux-i386-qemu",
    "aarch64": "linux-to-linux-aarch64-qemu",
    "arm": "linux-to-linux-arm-qemu",
    "riscv64": "linux-to-linux-riscv64-qemu",
    "ppc64": "linux-to-linux-ppc64-qemu",
    "ppc64le": "linux-to-linux-ppc64le-qemu",
    "ppc": "linux-to-linux-ppc-qemu",
    "mips64": "linux-to-linux-mips64-qemu",
    "mips64el": "linux-to-linux-mips64el-qemu",
    "mips": "linux-to-linux-mips-qemu",
    "mipsel": "linux-to-linux-mipsel-qemu",
    "s390x": "linux-to-linux-s390x-qemu",
    "loongarch64": "linux-to-linux-loongarch64-qemu",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("--guest-arch", required=True, choices=sorted(SLUG_TO_ROUTE))
    p.add_argument("--endian", required=True, choices=("le", "be"))
    p.add_argument("--seed", default="12345")
    p.add_argument("--sysroot", type=Path)
    p.add_argument("--sandbox", choices=("none", "bwrap"), default="none")
    p.add_argument("--expected-exit", type=int, default=0)
    p.add_argument("--exit42", action="store_true", help="pass --exit42 to guest and expect 42")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--runner", default="local-linux-wsl2",
                   choices=("local-linux-wsl2", "github-actions", "local-linux"))
    p.add_argument("--output", type=Path, required=True, help="receipt JSON path under evidence/w1/")
    args = p.parse_args()

    if platform.system() != "Linux":
        print("refusing: live Linux QEMU receipts require a real Linux host", file=sys.stderr)
        return 2
    binary = args.binary.resolve(strict=True)
    guest_args = [args.seed] + (["--exit42"] if args.exit42 else [])
    expected_exit = 42 if args.exit42 else args.expected_exit
    plan = plan_qemu_linux(binary, sysroot=args.sysroot, guest_args=guest_args)
    if not plan["admitted"]:
        print(f"plan refused: {plan['reason']}", file=sys.stderr)
        return 1
    if plan["guest_arch"] != args.guest_arch:
        print(f"guest arch mismatch: plan={plan['guest_arch']} expected={args.guest_arch}", file=sys.stderr)
        return 1

    cmd = list(plan["command"])
    run_cmd = cmd
    if args.sandbox == "bwrap":
        run_cmd = wrap_bwrap(
            cmd, target_path=binary,
            sysroot=Path(plan["sysroot"]) if plan.get("sysroot") else None,
        )
    env = sanitized_env(qemu=True)
    qemu_path = cmd[0]
    ver = subprocess.run([qemu_path, "--version"], capture_output=True, text=True, timeout=10, check=False)
    ver_line = (ver.stdout.splitlines() or ["unknown"])[0]

    start = time.monotonic()
    try:
        proc = subprocess.run(run_cmd, capture_output=True, timeout=args.timeout, env=env, shell=False)
        rc = proc.returncode
        out_b, err_b = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc = 124
        out_b, err_b = exc.stdout or b"", b"timed out (no retry)"
    duration = round(time.monotonic() - start, 6)
    out_s = out_b.decode("utf-8", errors="replace")[:4096]
    err_s = err_b.decode("utf-8", errors="replace")[:4096]

    msg = f"Chimera:{args.seed}".encode("ascii")
    expected_crc = f"{zlib.crc32(msg) & 0xffffffff:08x}"
    expected_line = f"ARCH_TEST_OK crc={expected_crc} bits={plan['bits']} endian={args.endian}"
    matched = (rc == expected_exit and expected_line in out_s)

    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10, check=False)
    commit_sha = head.stdout.strip()
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt = {
        "schema": 1,
        "track": 1,
        "route_id": SLUG_TO_ROUTE[args.guest_arch],
        "host_os": "Linux",
        "host_arch": platform.machine(),
        "guest_os": "linux",
        "guest_arch": args.guest_arch,
        "backend": "qemu",
        "runtime_name": Path(qemu_path).name,
        "runtime_version": ver_line,
        "sandbox": args.sandbox,
        "artifact_path_hint": f"lab/w1/src/arch_test.c -> {binary.name}",
        "artifact_sha256": sha256_file(binary),
        "command": run_cmd if args.sandbox == "bwrap" else cmd,
        "guest_command": cmd,
        "expected_exit_status": expected_exit,
        "exit_status": rc,
        "stdout_excerpt": out_s,
        "stderr_excerpt": err_s,
        "observable_output_match": matched,
        "expected_stdout_line": expected_line,
        "duration_seconds": duration,
        "software_emulation": True,
        "timestamp_utc": now,
        "commit_sha": commit_sha,
        "runner": args.runner,
        "limitations": [
            "QEMU user-mode execution on Linux host; syscall/OS ABI compatibility bounded by host kernel.",
            "Receipt is valid only for this exact artifact_sha256, host_os/host_arch and commit_sha.",
        ],
        "commands_that_reproduce": [
            " ".join(f"'{part}'" if " " in part else part for part in (
                [sys.executable, "lab/w1/run_and_record.py", str(binary),
                 "--guest-arch", args.guest_arch, "--endian", args.endian,
                 "--sandbox", args.sandbox, "--output", str(args.output)]
            ))
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"wrote": str(args.output), "observable_output_match": matched,
                      "exit_status": rc, "expected_line": expected_line}))
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
