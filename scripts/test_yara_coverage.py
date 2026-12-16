"""Offline fixtures for YARA-X coverage and fail-closed completion gates."""
import json
import tempfile
import unittest
from pathlib import Path

import yara_coverage


class YaraCoverageTests(unittest.TestCase):
    def _feature(self, sample_id, status="FEATURES"):
        if status == "FEATURES":
            vector, reason = [0] * 215, None
        else:
            vector, reason = None, "LIMIT_EXCEEDED"
        return {
            "sample_id": sample_id,
            "apk_group_sha256": "a" * 64,
            "android_app_commit": "1" * 40,
            "android_api_level": 33,
            "android_status": status,
            "android_vector": vector,
            "android_reason": reason
        }

    def test_per_rule_hits_misses_candidate_false_positives_and_unscannable_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = root / "results"
            results.mkdir()
            rules = root / "rules.yar"
            rules.write_text(
                "rule RuleAlpha { condition: true }\n"
                "rule RuleBeta { condition: true }\n",
                encoding="utf8"
            )
            benign = [
                {"sample_id": "fdroid-b0000", "label": "benign", "yara_state": "MATCHES",
                 "yara_rule_ids": ["RuleAlpha"], "yara_reason": None},
                {"sample_id": "fdroid-b0001", "label": "benign", "yara_state": "NO_MATCH",
                 "yara_rule_ids": [], "yara_reason": None},
                {"sample_id": "fdroid-b0002", "label": "benign", "yara_state": "MATCHES",
                 "yara_rule_ids": ["RuleBeta"], "yara_reason": None}
            ]
            malicious = [
                {"sample_id": "malware-m0000", "label": "malicious", "yara_state": "MATCHES",
                 "yara_rule_ids": ["RuleBeta"], "yara_reason": None},
                {"sample_id": "malware-m0001", "label": "malicious", "yara_state": "NO_MATCH",
                 "yara_rule_ids": [], "yara_reason": None},
                {"sample_id": "malware-m0002", "label": "malicious", "yara_state": "NOT_SCANNED",
                 "yara_rule_ids": [], "yara_reason": "YARA-X component scan incomplete."}
            ]
            (results / "batch-0-benign.json").write_text(
                json.dumps({"samples": benign}), encoding="utf8"
            )
            (results / "batch-0-malicious.json").write_text(
                json.dumps({"samples": malicious}), encoding="utf8"
            )
            benign_features = [
                self._feature("fdroid-b0000"),
                self._feature("fdroid-b0001"),
                self._feature("fdroid-b0002", "UNSCANNABLE")
            ]
            malicious_features = [
                self._feature("malware-m0000"),
                self._feature("malware-m0001"),
                self._feature("malware-m0002")
            ]
            (results / "android-groups-0-benign.jsonl").write_text(
                "\n".join(json.dumps(row) for row in benign_features) + "\n", encoding="utf8"
            )
            (results / "android-groups-0-malicious.jsonl").write_text(
                "\n".join(json.dumps(row) for row in malicious_features) + "\n", encoding="utf8"
            )

            report = yara_coverage.analyse(results, rules)
            self.assertEqual(report["benign_features"], 2)
            self.assertEqual(report["malicious_features"], 3)
            self.assertEqual(report["benign_unscannable"], 1)
            self.assertEqual(report["candidate_false_positive_count"], 2)
            self.assertEqual(report["per_rule"]["RuleAlpha"]["benign_hits"], 1)
            self.assertEqual(report["per_rule"]["RuleBeta"]["benign_hits"], 1)
            self.assertEqual(report["per_rule"]["RuleBeta"]["malicious_hits"], 1)
            self.assertEqual(report["per_rule"]["RuleBeta"]["benign_misses"], 2)
            self.assertEqual(report["disabled_samples"], 0)
            self.assertEqual(report["not_scanned_samples"], 1)
            self.assertEqual(
                report["incomplete_yara_reasons"]["NOT_SCANNED: YARA-X component scan incomplete."], 1
            )

    def test_disabled_runtime_is_reported_but_blocks_coverage_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = root / "results"
            results.mkdir()
            rules = root / "rules.yar"
            rules.write_text("rule RuleAlpha { condition: true }\n", encoding="utf8")
            scan = {"samples": [{
                "sample_id": "fdroid-b0000", "label": "benign",
                "yara_state": "DISABLED", "yara_rule_ids": [],
                "yara_reason": "YARA-X native library is unavailable: UnsatisfiedLinkError."
            }]}
            (results / "batch-0-benign.json").write_text(json.dumps(scan), encoding="utf8")
            (results / "android-groups-0-benign.jsonl").write_text(
                json.dumps(self._feature("fdroid-b0000")) + "\n", encoding="utf8"
            )
            report = yara_coverage.analyse(results, rules)
            self.assertEqual(report["disabled_samples"], 1)
            self.assertEqual(report["features_fully_scanned_by_yara"], 0)
            with self.assertRaisesRegex(ValueError, "YARA-X runtime is DISABLED"):
                yara_coverage.require_sufficient_yara_coverage(report, 0.95, 100)

    def test_completion_gate_requires_95_percent_and_at_least_100_scans_in_both_classes(self):
        report = {
            "features_samples": 200,
            "features_fully_scanned_by_yara": 190,
            "disabled_samples": 0,
            "benign_yara_feature_fully_scanned": 100,
            "malicious_yara_feature_fully_scanned": 90
        }
        self.assertEqual(yara_coverage.require_sufficient_yara_coverage(report, 0.95, 100), 0.95)
        report["features_fully_scanned_by_yara"] = 189
        with self.assertRaisesRegex(ValueError, "minimum required is 95.0%"):
            yara_coverage.require_sufficient_yara_coverage(report, 0.95, 100)
        report["features_fully_scanned_by_yara"] = 100
        with self.assertRaisesRegex(ValueError, "minimum required is 150"):
            yara_coverage.require_sufficient_yara_coverage(report, 0.95, 150)
        report["features_fully_scanned_by_yara"] = 190
        report["malicious_yara_feature_fully_scanned"] = 0
        with self.assertRaisesRegex(ValueError, "No malicious FEATURES"):
            yara_coverage.require_sufficient_yara_coverage(report, 0.95, 100)

    def test_missing_rule_id_or_reason_telemetry_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results"
            results.mkdir()
            (results / "batch-0.json").write_text(
                json.dumps({"samples": [{
                    "sample_id": "fdroid-b0000", "label": "benign",
                    "yara_state": "NO_MATCH", "yara_reason": None
                }]}),
                encoding="utf8"
            )
            with self.assertRaisesRegex(ValueError, "yara_rule_ids"):
                yara_coverage.load_json_rows(results)
            (results / "batch-0.json").write_text(
                json.dumps({"samples": [{
                    "sample_id": "fdroid-b0000", "label": "benign",
                    "yara_state": "NO_MATCH", "yara_rule_ids": []
                }]}),
                encoding="utf8"
            )
            with self.assertRaisesRegex(ValueError, "yara_reason"):
                yara_coverage.load_json_rows(results)


if __name__ == "__main__":
    unittest.main()
