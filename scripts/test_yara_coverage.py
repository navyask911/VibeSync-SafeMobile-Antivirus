"""Offline fixtures for YARA-X rule, pattern and component diagnostics."""
import json
import tempfile
import unittest
from pathlib import Path

import yara_coverage


RULE_SOURCE = """\
rule RuleAlpha {
 strings:
  $alpha = "alpha_token" ascii
  $beta = "beta_token" ascii
 condition:
  $alpha and $beta
}
rule RuleBeta {
 strings:
  $gamma = "gamma_token" ascii
 condition:
  $gamma
}
"""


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

    def _scan(self, sample_id, label, state, hits=(), presence=None, reason=None):
        hits = list(hits)
        rule_ids = sorted({hit["rule_id"] for hit in hits})
        if presence is None:
            presence = {}
            if state == "NO_MATCH":
                presence = {
                    "RuleAlpha": {"$alpha": False, "$beta": False},
                    "RuleBeta": {"$gamma": False}
                }
        return {
            "sample_id": sample_id,
            "label": label,
            "yara_state": state,
            "yara_reason": reason,
            "yara_rule_ids": rule_ids,
            "yara_rule_matches": hits,
            "yara_string_presence": presence
        }

    def _hit(self, rule_id, component, *pattern_ids):
        return {
            "rule_id": rule_id,
            "component_name": component,
            "matched_pattern_ids": list(pattern_ids)
        }

    def _write_results(self, root, scans, feature_rows):
        results = root / "results"
        results.mkdir()
        (results / "batch-0.json").write_text(
            json.dumps({"samples": scans}), encoding="utf8"
        )
        (results / "android-groups-0.jsonl").write_text(
            "\n".join(json.dumps(row) for row in feature_rows) + "\n",
            encoding="utf8"
        )
        rules = root / "rules.yar"
        rules.write_text(RULE_SOURCE, encoding="utf8")
        return results, rules

    def test_per_rule_and_string_presence_summary_includes_feature_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scans = [
                self._scan("fdroid-b0000", "benign", "MATCHES", [
                    self._hit("RuleAlpha", "classes.dex", "$alpha", "$beta")
                ]),
                self._scan("fdroid-b0001", "benign", "NO_MATCH", presence={
                    "RuleAlpha": {"$alpha": True, "$beta": False},
                    "RuleBeta": {"$gamma": False}
                }),
                self._scan("fdroid-b0002", "benign", "MATCHES", [
                    self._hit("RuleBeta", "AndroidManifest.xml", "$gamma")
                ]),
                self._scan("malware-m0000", "malicious", "MATCHES", [
                    self._hit("RuleBeta", "classes2.dex", "$gamma")
                ]),
                self._scan("malware-m0001", "malicious", "NO_MATCH", presence={
                    "RuleAlpha": {"$alpha": False, "$beta": True},
                    "RuleBeta": {"$gamma": False}
                }),
                self._scan("malware-m0002", "malicious", "NOT_SCANNED",
                           reason="APK streaming failed.")
            ]
            features = [
                self._feature("fdroid-b0000"),
                self._feature("fdroid-b0001"),
                self._feature("fdroid-b0002", "UNSCANNABLE"),
                self._feature("malware-m0000"),
                self._feature("malware-m0001"),
                self._feature("malware-m0002", "UNSCANNABLE")
            ]
            results, rules = self._write_results(root, scans, features)

            report = yara_coverage.analyse(results, rules)
            self.assertEqual(report["total_scan_samples"], 6)
            self.assertEqual(report["features_samples"], 4)
            self.assertEqual(report["benign_features"], 2)
            self.assertEqual(report["malicious_features"], 2)
            self.assertEqual(report["benign_unscannable"], 1)
            self.assertEqual(report["candidate_false_positive_count"], 2)
            self.assertEqual(report["per_rule"]["RuleAlpha"]["benign_hits"], 1)
            self.assertEqual(report["per_rule"]["RuleBeta"]["malicious_hits"], 1)

            diagnostics = report["pattern_diagnostics"]
            self.assertEqual(diagnostics["no_match_sample_count"], 2)
            self.assertEqual(diagnostics["complete_scan_sample_count"], 5)
            alpha = diagnostics["per_rule"]["RuleAlpha"]
            self.assertEqual(alpha["complete_scan_samples"], 3)
            self.assertEqual(alpha["unknown_due_to_other_rule_match_samples"], 2)
            self.assertEqual(alpha["strings"]["$alpha"]["benign_present_count"], 2)
            self.assertEqual(alpha["strings"]["$alpha"]["malicious_absent_count"], 1)
            self.assertEqual(alpha["strings"]["$alpha"]["benign_present_sample_ids"],
                             ["fdroid-b0000", "fdroid-b0001"])
            self.assertEqual(alpha["strings"]["$beta"]["malicious_present_sample_ids"],
                             ["malware-m0001"])
            self.assertEqual(
                alpha["malicious_partial_indicator_samples"][0]["sample_id"],
                "malware-m0001"
            )
            beta = diagnostics["per_rule"]["RuleBeta"]
            self.assertEqual(beta["complete_scan_samples"], 4)
            self.assertEqual(beta["unknown_due_to_other_rule_match_samples"], 1)
            self.assertEqual(beta["strings"]["$gamma"]["benign_present_sample_ids"],
                             ["fdroid-b0002"])
            self.assertEqual(
                diagnostics["complete_samples_by_label_and_android_status"]["benign"]["FEATURES"],
                2
            )

            json_path = root / "coverage.json"
            markdown_path = root / "coverage.md"
            yara_coverage.write_report(report, json_path, markdown_path)
            saved = json.loads(json_path.read_text(encoding="utf8"))
            self.assertIn("pattern_diagnostics", saved)
            markdown = markdown_path.read_text(encoding="utf8")
            self.assertIn("Individual string presence", markdown)
            self.assertIn("malware-m0001", markdown)

    def test_component_telemetry_rejects_paths_and_extra_private_fields(self):
        invalid_hits = [
            self._hit("RuleAlpha", "res/raw/classes.dex", "$alpha"),
            {
                **self._hit("RuleAlpha", "classes.dex", "$alpha"),
                "package_name": "example.must.not.be.exported"
            }
        ]
        for hit in invalid_hits:
            with self.subTest(hit=hit):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    scan = self._scan("fdroid-b0000", "benign", "MATCHES", [hit])
                    feature = self._feature("fdroid-b0000")
                    results, rules = self._write_results(root, [scan], [feature])
                    with self.assertRaisesRegex(ValueError, "component name|privacy-unsafe"):
                        yara_coverage.analyse(results, rules)

    def test_missing_pattern_telemetry_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results"
            results.mkdir()
            missing_match = self._scan("fdroid-b0000", "benign", "NO_MATCH")
            missing_match.pop("yara_rule_matches")
            (results / "batch-0.json").write_text(
                json.dumps({"samples": [missing_match]}), encoding="utf8"
            )
            (results / "android-groups-0.jsonl").write_text(
                json.dumps(self._feature("fdroid-b0000")) + "\n", encoding="utf8"
            )
            rules = Path(tmp) / "rules.yar"
            rules.write_text(RULE_SOURCE, encoding="utf8")
            with self.assertRaisesRegex(ValueError, "missing pattern/component telemetry"):
                yara_coverage.analyse(results, rules)
            # The detailed field set is also checked for NO_MATCH samples.
            (results / "batch-0.json").write_text(json.dumps({"samples": [{
                **self._scan("fdroid-b0000", "benign", "NO_MATCH"),
                "yara_string_presence": {}
            }]}), encoding="utf8")
            (results / "android-groups-0.jsonl").write_text(
                json.dumps(self._feature("fdroid-b0000")) + "\n", encoding="utf8"
            )
            rules = Path(tmp) / "rules.yar"
            rules.write_text(RULE_SOURCE, encoding="utf8")
            with self.assertRaisesRegex(ValueError, "incomplete NO_MATCH"):
                yara_coverage.analyse(results, rules)

    def test_disabled_runtime_is_reported_but_blocks_coverage_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scans = [self._scan(
                "fdroid-b0000", "benign", "DISABLED",
                reason="YARA-X native library is unavailable."
            )]
            results, rules = self._write_results(
                root, scans, [self._feature("fdroid-b0000")]
            )
            report = yara_coverage.analyse(results, rules)
            self.assertEqual(report["disabled_samples"], 1)
            self.assertEqual(report["features_fully_scanned_by_yara"], 0)
            with self.assertRaisesRegex(ValueError, "YARA-X runtime is DISABLED"):
                yara_coverage.require_sufficient_yara_coverage(report, 0.95, 100)

    def test_completion_gate_requires_fraction_and_both_classes(self):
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


if __name__ == "__main__":
    unittest.main()
