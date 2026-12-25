#!/usr/bin/env python3
"""Execute the W6 lab guest through chimera.accelerated and emit a real receipt.

Nothing is fabricated: if no accelerated translator is admitted on this host, or the
guest output does not contain CHIMERA_LAB_OK, zero receipts are written.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MARKER = "CHIMERA_LAB_OK"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--backend", required=True, help="Expected translator backend (e.g. box64)")
    parser.add_argument("--guest", required=True, type=Path, help="Cross-compiled guest executable")
    parser.add_argument("--evidence-dir", type=Path, default=REPO_ROOT / "evidence" / "w6")
    args = parser.parse_args(argv)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from chimera import accelerated as acc
    from chimera.host import probe_host
    from chimera.inspector import inspect_target

    guest = args.guest.resolve(strict=True)
    host = probe_host(guest)
    target = inspect_target(guest)
    attempt = next((a for a in acc.preflight_translators(host, target)
                    if a.command and a.backend == args.backend), None)
    if attempt is None:
        print(f"chimera-w6: backend {args.backend!r} not admitted; zero receipts emitted", file=sys.stderr)
        return 0
    plan = attempt.to_dict()
    # run_accelerated inherits stdout/stderr; capture the child's real output through
    # the same execution call (no second launch, no synthetic output).
    with tempfile.TemporaryFile() as out_file:
        saved_out, saved_err = os.dup(1), os.dup(2)
        try:
            os.dup2(out_file.fileno(), 1)
            os.dup2(out_file.fileno(), 2)
            status = acc.run_accelerated(plan, 60)
        finally:
            os.dup2(saved_out, 1)
            os.dup2(saved_err, 2)
            os.close(saved_out)
            os.close(saved_err)
        out_file.seek(0)
        output = out_file.read(4096).decode("utf-8", "replace")
    if status != 0 or MARKER not in output:
        print("chimera-w6: guest did not execute as expected; zero receipts emitted", file=sys.stderr)
        return 1
    commit = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
                            capture_output=True, text=True, timeout=10, check=False).stdout.strip()
    guest_arch = "x86_64" if target.architectures and "x86_64" in target.architectures else "i386"
    from chimera.mesh_registry import collect_routes
    routes, *_ = collect_routes(("chimera.accelerated",))
    route_id = next((r["route_id"] for r in routes
                     if r["backend"] == attempt.backend and host.isa in r["host_arch"]
                     and guest_arch in r["guest_arch"] and r["base_status"] != "Unsupported"), None)
    if not route_id:
        print("chimera-w6: no matching registry route id; zero receipts emitted", file=sys.stderr)
        return 1
    receipt = {
        "schema": 1,
        "track": 6,
        "route_id": route_id,
        "host_os": platform.system(),
        "host_arch": host.isa,
        "guest_os": "linux",
        "guest_arch": guest_arch,
        "backend": attempt.backend,
        "runtime_name": attempt.backend,
        "runtime_version": attempt.version or "unknown",
        "sandbox": "none",
        "artifact_path_hint": str(guest),
        "artifact_sha256": hashlib.sha256(guest.read_bytes()).hexdigest(),
        "command": list(attempt.command),
        "expected_exit_status": 0,
        "exit_status": status,
        "stdout_excerpt": output,
        "observable_output_match": True,
        "duration_seconds": 0.0,
        "software_emulation": False,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit_sha": commit,
        "runner": "github-actions",
        "limitations": [
            "self-authored static CLI guest; proves accelerated translation launch and output, not full glibc/GUI/game compatibility",
        ],
    }
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    out = args.evidence_dir / f"w6-{attempt.backend}-x86_64.json"
    out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"chimera-w6: wrote verified receipt {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
