"""Worker 8 tests: mesh registry schema validation, receipt validation, status rules, markdown rendering."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
import unittest

from chimera import core_mesh_entries, mesh_registry, release_history

GOOD_DESC = {
    "route_id": "linux-x86_64-to-linux-aarch64-qemu",
    "track": 1, "host_os": "Linux", "host_arch": ["x86_64"],
    "guest_os": "linux", "guest_arch": ["aarch64"], "formats": ["ELF"],
    "backend": "qemu", "runtime": "qemu-aarch64", "base_status": "Implemented but unverified",
    "sandbox": "bwrap", "requires_trust": True, "dependencies": ["qemu-aarch64"],
    "graphics": "console-only", "limitations": ["deps unverified"],
    "module": "chimera.qemu_multiarch", "plan_func": "plan_qemu_linux", "run_func": "run_qemu_plan",
}


def _receipt(**over):
    r = {
        "schema": 1, "track": 1, "route_id": "linux-x86_64-to-linux-aarch64-qemu",
        "host_os": "Linux", "host_arch": "x86_64", "guest_os": "linux", "guest_arch": "aarch64",
        "backend": "qemu", "runtime_name": "qemu-aarch64-static", "runtime_version": "8.2.2",
        "sandbox": "bwrap", "artifact_sha256": "a" * 64,
        "command": ["qemu-aarch64-static", "/tmp/app"], "expected_exit_status": 0, "exit_status": 0,
        "stdout_excerpt": "ARCH_TEST_OK 42", "stderr_excerpt": "", "observable_output_match": True,
        "duration_seconds": 0.25, "software_emulation": True,
        "timestamp_utc": "2026-12-25T12:00:00Z", "commit_sha": "b" * 40, "runner": "github-actions",
        "limitations": ["static binary"],
    }
    r.update(over)
    return r


class DescriptorValidationTests(unittest.TestCase):
    def test_good_descriptor_valid(self):
        self.assertEqual(mesh_registry.validate_route_descriptor(GOOD_DESC), [])

    def test_static_verified_rejected(self):
        bad = dict(GOOD_DESC, base_status="Verified")
        self.assertTrue(any("base_status" in e for e in mesh_registry.validate_route_descriptor(bad)))

    def test_static_runtime_unavailable_rejected(self):
        bad = dict(GOOD_DESC, base_status="Runtime unavailable")
        self.assertTrue(any("base_status" in e for e in mesh_registry.validate_route_descriptor(bad)))

    def test_bad_route_id_and_missing_keys(self):
        self.assertTrue(mesh_registry.validate_route_descriptor(dict(GOOD_DESC, route_id="Bad ID!")))
        self.assertTrue(mesh_registry.validate_route_descriptor({"route_id": "x"}))

    def test_non_serializable_rejected(self):
        bad = dict(GOOD_DESC, dependencies=[Path("x")])
        self.assertTrue(any("JSON" in e for e in mesh_registry.validate_route_descriptor(bad)))

    def test_collect_routes_tolerates_missing_provider(self):
        routes, providers, invalid, conflicts = mesh_registry.collect_routes(
            providers=("chimera.definitely_missing_module_xyz", "chimera.core_mesh_entries"))
        self.assertFalse(providers["chimera.definitely_missing_module_xyz"]["loaded"])
        self.assertTrue(providers["chimera.definitely_missing_module_xyz"]["error"])
        self.assertTrue(providers["chimera.core_mesh_entries"]["loaded"])
        self.assertGreaterEqual(len(routes), 1)
        self.assertEqual(invalid, [])
        self.assertEqual(conflicts, [])

    def test_core_entries_valid_and_json(self):
        rs = core_mesh_entries.get_mesh_routes()
        self.assertTrue(rs)
        for d in rs:
            self.assertEqual(mesh_registry.validate_route_descriptor(d), [], d["route_id"])
        json.dumps(rs, allow_nan=False)


class ReceiptValidationTests(unittest.TestCase):
    def test_good_receipt_valid(self):
        self.assertEqual(mesh_registry.validate_receipt(_receipt()), [])

    def test_mocked_or_simulated_rejected(self):
        self.assertTrue(mesh_registry.validate_receipt(_receipt(mocked=True)))
        self.assertTrue(mesh_registry.validate_receipt(_receipt(simulated=True)))

    def test_exit_mismatch_and_false_match(self):
        errs = mesh_registry.validate_receipt(_receipt(exit_status=1))
        self.assertTrue(any("exit_status" in e for e in errs))
        # observable_output_match False is valid receipt data (a failed run) but never counts as Verified
        self.assertEqual(mesh_registry.validate_receipt(_receipt(observable_output_match=False, exit_status=1)), [])

    def test_missing_output_proof_rejected(self):
        errs = mesh_registry.validate_receipt(_receipt(stdout_excerpt="", stderr_excerpt=""))
        self.assertTrue(any("output excerpt" in e for e in errs))

    def test_bad_hash_and_commit_rejected(self):
        self.assertTrue(mesh_registry.validate_receipt(_receipt(artifact_sha256="xyz")))
        self.assertTrue(mesh_registry.validate_receipt(_receipt(commit_sha="1234")))

    def test_schema_file_not_treated_as_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "schema.json").write_text(json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"}), encoding="utf-8")
            valid, invalid = mesh_registry.load_receipts([td])
            self.assertEqual(valid, [])
            self.assertEqual(invalid, [])

    def test_load_receipts_walks_nested_and_reports_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "a", "b").mkdir(parents=True)
            Path(td, "a", "b", "good.json").write_text(json.dumps(_receipt()), encoding="utf-8")
            Path(td, "bad.json").write_text(json.dumps(_receipt(mocked=True)), encoding="utf-8")
            valid, invalid = mesh_registry.load_receipts([td])
            self.assertEqual(len(valid), 1)
            self.assertEqual(len(invalid), 1)


class StatusLogicTests(unittest.TestCase):
    HOST_LINUX = {"os": "Linux", "isa": "x86_64", "tools": {}, "wsl_exe": None,
                  "rosetta_installed_hint": False, "kvm_device": False, "env": {}}

    def test_host_os_mismatch_unsupported(self):
        host = dict(self.HOST_LINUX, os="Windows")
        res = mesh_registry.compute_status(GOOD_DESC, host, [])
        self.assertEqual(res["status"], "Unsupported")
        self.assertIn("requires host OS Linux", res["reason"])

    def test_base_unsupported_never_verified_even_with_receipt(self):
        desc = dict(GOOD_DESC, base_status="Unsupported")
        host = dict(self.HOST_LINUX, tools={"qemu-aarch64": "/usr/bin/qemu-aarch64"})
        res = mesh_registry.compute_status(desc, host, [_receipt()])
        self.assertEqual(res["status"], "Unsupported")

    def test_runtime_unavailable_when_tool_missing(self):
        res = mesh_registry.compute_status(GOOD_DESC, self.HOST_LINUX, [])
        self.assertEqual(res["status"], "Runtime unavailable")
        self.assertFalse(res["available"])
        self.assertIn("qemu-aarch64", res["reason"])

    def test_implemented_but_unverified_when_runtime_detected_no_receipt(self):
        host = dict(self.HOST_LINUX, tools={"qemu-aarch64": "/usr/bin/qemu-aarch64"})
        res = mesh_registry.compute_status(GOOD_DESC, host, [])
        self.assertEqual(res["status"], "Implemented but unverified")
        self.assertTrue(res["available"])

    def test_verified_only_with_matching_host_receipt(self):
        host = dict(self.HOST_LINUX, tools={"qemu-aarch64": "/usr/bin/qemu-aarch64"})
        res = mesh_registry.compute_status(GOOD_DESC, host, [_receipt()])
        self.assertEqual(res["status"], "Verified")
        self.assertEqual(len(res["evidence"]), 1)
        # receipt from another host must NOT verify this host
        other = _receipt(host_os="Darwin", host_arch="aarch64")
        res2 = mesh_registry.compute_status(GOOD_DESC, host, [other])
        self.assertEqual(res2["status"], "Implemented but unverified")

    def test_verified_beats_missing_current_tool(self):
        # Receipt proves it ran on this host OS/ISA earlier even if tool not on PATH now.
        res = mesh_registry.compute_status(GOOD_DESC, self.HOST_LINUX, [_receipt()])
        self.assertEqual(res["status"], "Verified")

    def test_stale_commit_receipt_not_verified(self):
        host = dict(self.HOST_LINUX, tools={"qemu-aarch64": "/usr/bin/qemu-aarch64"})
        res = mesh_registry.compute_status(GOOD_DESC, host, [_receipt()], anchor=lambda c: False)
        self.assertEqual(res["status"], "Implemented but unverified")

    def test_no_evidence_flag_disables_verified(self):
        host = dict(self.HOST_LINUX, tools={"qemu-aarch64": "/usr/bin/qemu-aarch64"})
        res = mesh_registry.compute_status(GOOD_DESC, host, [_receipt()], include_receipts=False)
        self.assertEqual(res["status"], "Implemented but unverified")

    def test_wsl2_availability_uses_wsl_exe_only(self):
        desc = dict(GOOD_DESC, route_id="windows-x86_64-to-linux-aarch64-wsl2-qemu",
                    host_os="Windows", host_arch=["x86_64"], backend="wsl2+qemu", runtime="wsl.exe + qemu-aarch64")
        win_host = {"os": "Windows", "isa": "x86_64", "tools": {}, "wsl_exe": r"C:\Windows\System32\wsl.exe",
                    "rosetta_installed_hint": False, "kvm_device": False, "env": {}}
        res = mesh_registry.compute_status(desc, win_host, [])
        self.assertEqual(res["status"], "Implemented but unverified")
        win_no_wsl = dict(win_host, wsl_exe=None)
        self.assertEqual(mesh_registry.compute_status(desc, win_no_wsl, [])["status"], "Runtime unavailable")

    def test_historical_verification_separate_from_current_host(self):
        desc = dict(GOOD_DESC)
        hist = mesh_registry._historical(desc, [_receipt(host_os="Linux", host_arch="aarch64")], None)
        self.assertEqual(hist["status"], "Verified on recorded hosts")
        self.assertTrue(any(e["source"].startswith("receipt:") for e in hist["verified_environments"]))
        # current host Windows still cannot claim Verified from that receipt
        win_host = dict(self.HOST_LINUX, os="Windows")
        res = mesh_registry.compute_status(desc, win_host, [_receipt()])
        self.assertEqual(res["status"], "Unsupported")

    def test_release_history_records_are_documented(self):
        self.assertGreaterEqual(len(release_history.V1_5_RELEASE_RECORDS), 6)
        for rec in release_history.V1_5_RELEASE_RECORDS:
            self.assertEqual(rec["source"], "release-doc")
            self.assertEqual(rec["release"], "v1.5.0")
            self.assertRegex(rec["baseline_commit"], r"^[0-9a-f]{40}$")


class MatrixRenderingTests(unittest.TestCase):
    def _matrix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "evidence").mkdir()
            (root / "evidence" / "r.json").write_text(json.dumps(_receipt()), encoding="utf-8")
            return mesh_registry.build_matrix(repo_root=root, host_os="Linux", host_arch="x86_64")

    def test_build_matrix_shape_and_json(self):
        m = self._matrix()
        json.dumps(m, allow_nan=False)
        self.assertEqual(m["schema"], 1)
        self.assertEqual(set(m["summary"]) >= set(mesh_registry.STATUSES), True)
        self.assertEqual(m["summary"]["total"], len(m["routes"]))
        self.assertEqual(m["summary"]["Verified"] + m["summary"]["Implemented but unverified"]
                         + m["summary"]["Experimental"] + m["summary"]["Runtime unavailable"]
                         + m["summary"]["Unsupported"], m["summary"]["total"])
        for r in m["routes"]:
            self.assertIn(r["status"], mesh_registry.STATUSES)
            self.assertIn("current_host", r)
            self.assertIn("historical_verification", r)
            self.assertIn(r["current_host"]["status"], mesh_registry.STATUSES)

    def test_markdown_table_columns_consistent_with_pipe_escaping(self):
        desc = dict(GOOD_DESC, route_id="pipe-test-route")
        blocked = dict(GOOD_DESC, route_id="pipe-in-reason", base_status="Unsupported",
                       limitations=["a | b", "line1\nline2"])
        orig = mesh_registry.collect_routes
        try:
            mesh_registry.collect_routes = lambda providers=mesh_registry.PROVIDERS: ([desc, blocked], {}, [], [])
            m = mesh_registry.build_matrix(repo_root=Path(tempfile.mkdtemp()), host_os="Linux", host_arch="x86_64", include_receipts=False)
        finally:
            mesh_registry.collect_routes = orig
        md = mesh_registry.render_markdown(m)
        lines = md.splitlines()
        header = next(ln for ln in lines if ln.startswith("| Host OS |"))
        expected = len(re.findall(r"(?<!\\)\|", header))
        rows = lines[lines.index(header) + 2:]
        main_rows = []
        for ln in rows:
            if not ln.startswith("|"):
                break
            main_rows.append(ln)
        self.assertEqual(len(main_rows), 2)
        for ln in main_rows:
            self.assertEqual(len(re.findall(r"(?<!\\)\|", ln)), expected, ln)
        # pipe and newline inside a reason cell are escaped, not splitting columns
        self.assertTrue(any("a \\| b; line1<br>line2" in ln for ln in main_rows), main_rows)
        self.assertEqual(mesh_registry._md_cell("a | b\nc"), "a \\| b<br>c")

    def test_validate_receipts_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(mesh_registry.main(["--validate-receipts", "--evidence-dir", td]), 0)
            Path(td, "bad.json").write_text(json.dumps(_receipt(mocked=True)), encoding="utf-8")
            self.assertEqual(mesh_registry.main(["--validate-receipts", "--evidence-dir", td]), 1)


if __name__ == "__main__":
    unittest.main()
