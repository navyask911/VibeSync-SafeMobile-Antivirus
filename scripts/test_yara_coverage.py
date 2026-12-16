"""Offline fixtures for YARA-X feature coverage reporting."""
import json
import tempfile
import unittest
from pathlib import Path

import yara_coverage


class YaraCoverageTests(unittest.TestCase):
    def test_per_rule_hits_misses_and_candidate_false_positives(self):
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
                {"sample_id": "fdroid-b0000", "label": "benign", "yara_state": "MATCHES", "yara_rule_ids": ["RuleAlpha"]},
                {"sample_id": "fdroid-b0001", "label": "benign", "yara_state": "NO_MATCH", "yara_rule_ids": []}
            ]
            malicious = [
                {"sample_id": "malware-m0000", "label": "malicious", "yara_state": "MATCHES", "yara_rule_ids": ["RuleBeta"]},
                {"sample_id": "malware-m0001", "label": "malicious", "yara_state": "NO_MATCH", "yara_rule_ids": []},
                {"sample_id": "malware-m0002", "label": "malicious", "yara_state": "NOT_SCANNED", "yara_rule_ids": []}
            ]
            (results / "batch-0-benign.json").write_text(
                json.dumps({"samples": benign}), encoding="utf8"
            )
            (results / "batch-0-malicious.json").write_text(
                json.dumps({"samples": malicious}), encoding="utf8"
            )

            def feature(sample_id, status):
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

            (results / "android-groups-0-benign.jsonl").write_text(
                "\n".join(json.dumps(feature(row["sample_id"], "FEATURES")) for row in benign) + "\n",
                encoding="utf8"
            )
            (results / "android-groups-0-malicious.jsonl").write_text(
                "\n".join([
                    json.dumps(feature("malware-m0000", "FEATURES")),
                    json.dumps(feature("malware-m0001", "FEATURES")),
                    json.dumps(feature("malware-m0002", "UNSCANNABLE"))
                ]) + "\n",
                encoding="utf8"
            )

            report = yara_coverage.analyse(results, rules)
            self.assertEqual(report["benign_features"], 2)
            self.assertEqual(report["malicious_features"], 2)
            self.assertEqual(report["malicious_unscannable"], 1)
            self.assertEqual(report["candidate_false_positive_count"], 1)
            self.assertEqual(report["malicious_rule_match_samples"], 1)
            self.assertEqual(report["malicious_rule_miss_samples"], 1)
            self.assertEqual(report["per_rule"]["RuleAlpha"]["benign_hits"], 1)
            self.assertEqual(report["per_rule"]["RuleAlpha"]["malicious_misses"], 2)
            self.assertEqual(report["per_rule"]["RuleBeta"]["malicious_hits"], 1)
            self.assertEqual(report["per_rule"]["RuleBeta"]["benign_misses"], 2)

    def test_disabled_yarax_runtime_cannot_be_reported_as_zero_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            results=root/"results"
            results.mkdir()
            rules=root/"rules.yar"
            rules.write_text("rule RuleAlpha { condition: true }\\n",encoding="utf8")
            scan={"samples":[{
                "sample_id":"fdroid-b0000","label":"benign",
                "yara_state":"DISABLED","yara_rule_ids":[]
            }]}
            (results/"batch-0-benign.json").write_text(json.dumps(scan),encoding="utf8")
            feature={
                "sample_id":"fdroid-b0000","apk_group_sha256":"a"*64,
                "android_app_commit":"1"*40,"android_api_level":33,
                "android_status":"FEATURES","android_vector":[0]*215,
                "android_reason":None
            }
            (results/"android-groups-0-benign.jsonl").write_text(
                json.dumps(feature)+"\\n",encoding="utf8")
            with self.assertRaisesRegex(ValueError,"YARA-X runtime is disabled"):
                yara_coverage.analyse(results,rules)

    def test_missing_rule_id_telemetry_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = root / "results"
            results.mkdir()
            rules = root / "rules.yar"
            rules.write_text("rule RuleAlpha { condition: true }\n", encoding="utf8")
            (results / "batch-0.json").write_text(
                json.dumps({"samples": [{
                    "sample_id": "fdroid-b0000",
                    "label": "benign"
                }]}),
                encoding="utf8"
            )
            with self.assertRaisesRegex(ValueError, "yara_rule_ids"):
                yara_coverage.load_json_rows(results)


if __name__ == "__main__":
    unittest.main()
