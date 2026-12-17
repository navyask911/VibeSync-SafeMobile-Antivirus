"""Offline unit tests for the private static DEX audit runner; no APK binaries."""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools" / "audit_static_dex.py"
spec = importlib.util.spec_from_file_location("audit_static_dex", RUNNER)
audit = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = audit
spec.loader.exec_module(audit)

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

class StaticDexAuditRunnerTests(unittest.TestCase):
    def _make_inputs(self, root: Path, mismatch: bool = False):
        apk_root = root / "input"
        selected_path = root / "input" / "A28_SELECTED_AUDIT_SAMPLES.csv"
        plan_path = root / "input" / "plan.json"
        recovery_path = root / "input" / "recovery_log.csv"
        selected, samples, recovery = [], [], []
        for index in range(60):
            label = "malicious" if index < 30 else "benign"
            sid = f"{'malware' if label == 'malicious' else 'fdroid'}-test-{index:03d}"
            rel = Path("apks") / label / f"{sid}.apk"
            target = apk_root / "apks" / label / f"{sid}.apk"
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = f"synthetic-fixture-{index}".encode()
            target.write_bytes(raw)
            actual = digest(raw)
            expected = digest(raw + b"-different") if mismatch and index == 0 else actual
            url = f"https://fixture.invalid/{sid}.apk"
            samples.append({"sample_id": sid, "label": label, "url": url,
                            "sha256": expected, "family": "family-a" if label == "malicious" else "",
                            "source": "fixture-source" if label == "malicious" else ""})
            selected.append({"sample_id": sid, "label": label, "apk_url": url,
                             "apk_sha256": expected, "apk_group_sha256": actual,
                             "shard": str(index // 6), "android_status": "FEATURES"})
            recovery.append({"sample_id": sid, "label": label, "source_url": url, "expected_sha256": expected,
                             "observed_sha256": expected, "byte_size": str(len(raw)),
                             "retrieved_at_utc": "2026-12-17T00:00:00Z", "http_status": "200",
                             "verification_result": "VERIFIED",
                             "local_path": rel.as_posix(), "error_code": ""})
        selected_path.parent.mkdir(parents=True, exist_ok=True)
        with selected_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(selected[0]))
            writer.writeheader()
            writer.writerows(selected)
        with recovery_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(recovery[0]))
            writer.writeheader()
            writer.writerows(recovery)
        plan_path.write_text(json.dumps({"samples": samples}), encoding="utf-8")
        return apk_root, selected_path, plan_path, recovery_path

    def test_hash_mismatch_rejects_entire_cohort_before_parsing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apk_root, selected, plan, recovery = self._make_inputs(root, mismatch=True)
            code, output = audit.run_audit(apk_root, selected, plan, recovery, root / "output")
            self.assertEqual(code, 2)
            manifest = json.loads((output / "run_manifest.json").read_text())
            self.assertEqual(manifest["status"], "INPUT_VALIDATION_FAILED")
            samples = [json.loads(x) for x in (output / "per_sample_audit.jsonl").read_text().splitlines()]
            self.assertEqual(len(samples), 1)
            self.assertEqual(samples[0]["status"], "INPUT_HASH_MISMATCH")
            self.assertEqual((output / "indicator_occurrences.jsonl").read_text(), "")

    def test_limit_exceeded_records_exact_limit_and_observed_size(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apk = root / "limit.apk"
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr("classes.dex", b"0123456789")
            limits = audit.AuditLimits(max_dex_entry_bytes=5)
            with self.assertRaises(audit.AuditLimitError) as caught:
                audit.inspect_zip_limits(apk, limits)
            self.assertEqual(caught.exception.limit_name, "max_dex_entry_bytes")
            self.assertEqual(caught.exception.maximum, 5)
            self.assertEqual(caught.exception.observed, 10)
            self.assertEqual(caught.exception.stage, "zip-entry:classes.dex")

    def test_all_nine_output_files_and_schema_on_preflight_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apk_root, selected, plan, recovery = self._make_inputs(root, mismatch=True)
            code, output = audit.run_audit(apk_root, selected, plan, recovery, root / "output")
            self.assertEqual(code, 2)
            self.assertEqual(set(p.name for p in output.iterdir()), set(audit.OUTPUT_FILES))
            validation = list(csv.DictReader((output / "input_validation.csv").open(encoding="utf-8")))
            self.assertEqual(len(validation), 60)
            self.assertIn("status", validation[0])
            self.assertIn("sample_id", validation[0])
            prevalence = list(csv.DictReader((output / "indicator_prevalence.csv").open(encoding="utf-8")))
            self.assertEqual(prevalence, [])
            patterns = json.loads((output / "candidate_patterns.json").read_text())
            self.assertIn("patterns", patterns)
            self.assertEqual(patterns["patterns"], [])
            failure_rows = list(csv.DictReader((output / "audit_failures.csv").open(encoding="utf-8")))
            self.assertEqual(len(failure_rows), 1)
            self.assertEqual(failure_rows[0]["status"], "INPUT_HASH_MISMATCH")

    def test_limit_exceeded_is_written_as_incomplete_and_excluded(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apk_root, selected_path, plan_path, recovery_path = self._make_inputs(root, mismatch=False)
            selected = list(csv.DictReader(selected_path.open(encoding="utf-8")))
            recovery = list(csv.DictReader(recovery_path.open(encoding="utf-8")))
            plan_payload = json.loads(plan_path.read_text(encoding="utf-8"))
            plan_by_id = {row["sample_id"]: row for row in plan_payload["samples"]}
            recovery_by_id = {row["sample_id"]: row for row in recovery}
            for row in selected:
                sid, label = row["sample_id"], row["label"]
                target = apk_root / "apks" / label / f"{sid}.apk"
                with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as archive:
                    archive.writestr("classes.dex", b"0123456789")
                actual = digest(target.read_bytes())
                row["apk_sha256"] = actual
                plan_by_id[sid]["sha256"] = actual
                recovery_by_id[sid]["expected_sha256"] = actual
                recovery_by_id[sid]["observed_sha256"] = actual
                recovery_by_id[sid]["byte_size"] = str(target.stat().st_size)
            for path, rows in ((selected_path, selected), (recovery_path, recovery)):
                with path.open("w", newline="", encoding="utf-8") as stream:
                    writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                    writer.writeheader()
                    writer.writerows(rows)
            plan_path.write_text(json.dumps(plan_payload), encoding="utf-8")
            limits = audit.AuditLimits(max_dex_entry_bytes=5)
            with patch.object(audit, "_installed_version", return_value="4.1.4"):
                code, output = audit.run_audit(apk_root, selected_path, plan_path,
                                               recovery_path, root / "output", limits)
            self.assertEqual(code, 1)
            samples = [json.loads(x) for x in (output / "per_sample_audit.jsonl").read_text().splitlines()]
            self.assertEqual(len(samples), 60)
            self.assertTrue(all(item["status"] == "AUDIT_LIMIT_EXCEEDED" for item in samples))
            failures = list(csv.DictReader((output / "audit_failures.csv").open(encoding="utf-8")))
            self.assertEqual(len(failures), 60)
            self.assertEqual(failures[0]["error_code"], "max_dex_entry_bytes")

if __name__ == "__main__":
    unittest.main()
