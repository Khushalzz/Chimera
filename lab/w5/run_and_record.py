#!/usr/bin/env python3
"""Execute the W5 bare-metal probe through chimera.system_vm and emit a real receipt.

This script only writes a receipt when QEMU actually launched the guest, the expected
serial marker was observed and the guest-initiated exit status matched. Skips and
refusals produce zero receipts.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MARKER = "CHIMERA_W5_SERIAL_OK"
EXPECTED_EXIT_STATUS = 1
ROUTE_ID = "linux-x86_64-to-linux-x86_64-qemu-system"


def runtime_version(exe: str) -> str:
    try:
        proc = subprocess.run([exe, "--version"], capture_output=True, text=True,
                              timeout=8, check=False)
        return ((proc.stdout or proc.stderr).splitlines() or ["unknown"])[0].strip()[:120]
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--accel", default="tcg", choices=("tcg", "kvm"))
    parser.add_argument("--evidence-dir", type=Path, default=REPO_ROOT / "evidence" / "w5")
    args = parser.parse_args(argv)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from chimera import system_vm as sv
    from build_fixture import build_flat_binary

    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        print("chimera-w5: qemu-system-x86_64 not found; zero receipts emitted", file=sys.stderr)
        return 0

    with tempfile.TemporaryDirectory(prefix="chimera-w5-lab-") as work:
        kernel = Path(work) / "probe.bin"
        blob = build_flat_binary()
        kernel.write_bytes(blob)
        plan = sv.plan_system_vm(
            None,
            host={"os": platform.system(), "isa": "x86_64"},
            kernel=kernel,
            machine="pc",
            guest_arch="x86_64",
            accel=args.accel,
            debug_exit=True,
            debug_exit_value=0,
            expected_marker=MARKER,
            append="console=ttyS0",
        )
        if not plan["admitted"]:
            print(f"chimera-w5: plan refused: {plan['reason']}; zero receipts emitted", file=sys.stderr)
            return 1
        observed = sv.execute_system_vm(plan, 60, trust_input=True, keep_run_dir=False)
        if not observed.get("observable_output_match") or observed.get("exit_status") != EXPECTED_EXIT_STATUS:
            print(json.dumps({
                "chimera-w5": "no genuine guest execution observed; zero receipts emitted",
                "exit_status": observed.get("exit_status"),
                "expected_exit_status": observed.get("expected_exit_status"),
                "termination_reason": observed.get("termination_reason"),
                "marker_observed": observed.get("marker_observed"),
                "serial_excerpt": observed.get("serial_excerpt", "")[:500],
                "stderr_excerpt": observed.get("stderr_excerpt", "")[:1000],
            }), file=sys.stderr)
            return 1
        commit = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=10, check=False).stdout.strip()
        receipt = {
            "schema": 1,
            "track": 5,
            "route_id": ROUTE_ID,
            "host_os": platform.system(),
            "host_arch": "x86_64",
            "guest_os": "linux",
            "guest_arch": "x86_64",
            "backend": plan["backend"],
            "runtime_name": "qemu-system-x86_64",
            "runtime_version": runtime_version(qemu),
            "sandbox": "none",
            "artifact_path_hint": "lab/w5/guest_serial.asm",
            "artifact_sha256": hashlib.sha256(blob).hexdigest(),
            "command": observed["command"],
            "expected_exit_status": EXPECTED_EXIT_STATUS,
            "exit_status": observed["exit_status"],
            "serial_excerpt": observed.get("serial_excerpt", ""),
            "stdout_excerpt": observed.get("stdout_excerpt", ""),
            "observable_output_match": True,
            "duration_seconds": observed.get("duration_seconds") or 0.0,
            "software_emulation": args.accel == "tcg",
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "commit_sha": commit,
            "runner": "github-actions",
            "limitations": [
                "bare-metal serial/isa-debug-exit probe; proves QEMU-system boot and deterministic guest exit, not guest OS or application compatibility",
            ],
        }
        args.evidence_dir.mkdir(parents=True, exist_ok=True)
        out = args.evidence_dir / f"{ROUTE_ID}__guest-serial.json"
        out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"chimera-w5: wrote verified receipt {out}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
