#!/usr/bin/env python3
"""Execute W9 lab fixtures through the real Chimera adapters and emit receipts only on proof."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _receipt_base(route_id, backend, runtime_name, runtime_version, artifact, command,
                  status, output, duration, guest_os, guest_arch, fmt, software_emulation):
    return {
        "schema": 1, "track": 8, "route_id": route_id,
        "host_os": platform.system(),
        "host_arch": platform.machine(),
        "guest_os": guest_os, "guest_arch": guest_arch,
        "backend": backend, "runtime_name": runtime_name,
        "runtime_version": runtime_version, "sandbox": "none",
        "artifact_path_hint": str(artifact),
        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "command": command, "expected_exit_status": 0, "exit_status": status,
        "stdout_excerpt": output, "observable_output_match": True,
        "duration_seconds": duration, "software_emulation": software_emulation,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit_sha": subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
                                     capture_output=True, text=True, timeout=10, check=False).stdout.strip(),
        "runner": "github-actions",
        "limitations": ["self-authored minimal fixture; proves adapter launch and output, not full application compatibility"],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("kind", choices=("wasm", "dos"))
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--marker", required=True)
    parser.add_argument("--evidence-dir", type=Path, default=REPO_ROOT / "evidence" / "w9")
    args = parser.parse_args(argv)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from chimera.host import probe_host

    if args.kind == "wasm":
        from chimera import wasm_backend as mod
        plan = mod.plan_wasm(args.artifact, probe_host())
        run = mod.run_wasm
        guest_os, guest_arch, fmt, software = "wasi", "wasm32", "WASM", False
    else:
        from chimera import dos_backend as mod
        plan = mod.plan_dos(args.artifact, probe_host())
        run = mod.run_dos
        guest_os, guest_arch, fmt, software = "dos", "x86", "COM", True
    if not plan["admitted"]:
        print(f"chimera-w9: {args.kind} plan refused: {plan['reason']}; zero receipts", file=sys.stderr)
        return 0
    import os
    import tempfile
    import time
    started = time.monotonic()
    # Both adapters inherit stdout/stderr; capture the child's real output in the same
    # execution (no second launch and no synthetic output).
    with tempfile.TemporaryFile() as out_file:
        saved_out, saved_err = os.dup(1), os.dup(2)
        try:
            os.dup2(out_file.fileno(), 1)
            os.dup2(out_file.fileno(), 2)
            status = run(plan, 60, trust_input=True)
        finally:
            os.dup2(saved_out, 1)
            os.dup2(saved_err, 2)
            os.close(saved_out)
            os.close(saved_err)
        out_file.seek(0)
        output = out_file.read(4096).decode("utf-8", "replace")
    duration = round(time.monotonic() - started, 3)
    if status != 0 or args.marker not in output:
        print(f"chimera-w9: {args.kind} exited {status} without marker; zero receipts", file=sys.stderr)
        return 1
    receipt = _receipt_base(plan["route_id"], plan["backend"], plan["runtime"],
                            plan.get("runtime_version") or "unknown", args.artifact,
                            plan["command"], status, output, duration,
                            guest_os, guest_arch, fmt, software)
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    out = args.evidence_dir / f"{plan['route_id']}__{args.kind}-lab.json"
    out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"chimera-w9: wrote receipt {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
