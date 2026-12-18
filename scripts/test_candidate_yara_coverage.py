#!/usr/bin/env python3
"""Offline unit tests for candidate YARA diagnostic aggregation."""
import json
import tempfile
import unittest
from pathlib import Path

import candidate_yara_coverage as candidate


ROOT = Path(__file__).resolve().parent.parent
RULE_SOURCE = ROOT / "app/src/androidTest/assets/yara/safemobile_android_dex_candidate.yar"


def empty_string_presence(patterns):
    return {
        rule_id: {pattern_id: False for pattern_id in sorted(pattern_ids)}
        for rule_id, pattern_ids in patterns.items()
    }


class CandidateYaraCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.patterns = candidate.parse_patterns(RULE_SOURCE)

    def test_candidate_rule_inventory_and_deprecated_rules(self):
        self.assertEqual(candidate.RULE_IDS, set(self.patterns))
        self.assertNotIn("Takopii_TOTP_Scraping_DEX", self.patterns)
        self.assertNotIn("Takopii_DCL_AntiForensics_DEX", self.patterns)
        all_literals = {
            rule_id: ids for rule_id, ids in self.patterns.items()
        }
        self.assertIn("$credential_password_type", all_literals["Takopii_Overlay_Banker_DEX"])
        self.assertIn("$phishing_system_alert", all_literals["Takopii_Overlay_Banker_DEX"])
        self.assertIn("$remote_endpoint_socket", all_literals["Takopii_RAT_Composite_DEX"])
        self.assertIn("$http_upload_output", all_literals["Takopii_RAT_Composite_DEX"])

    def test_candidate_record_rejects_raw_strings_hashes_and_unbounded_fields(self):
        expected = {"sample_id": "fdroid-b0000", "label": "benign"}
        row = {
            "sample_id": "fdroid-b0000",
            "label": "benign",
            "android_status": "FEATURES",
            "candidate_yara_state": "NO_MATCH",
            "candidate_yara_rule_matches": [],
            "candidate_yara_string_presence": empty_string_presence(self.patterns),
        }
        accepted = candidate.validate_record(row, expected, self.patterns)
        self.assertEqual(accepted["sample_id"], "fdroid-b0000")
        encoded = json.dumps(accepted, sort_keys=True)
        for forbidden_literal in ("AccessibilityService", "WindowManager", "DexClassLoader",
                                  "HttpURLConnection", "raw_dex_string", "package_name"):
            self.assertNotIn(forbidden_literal, encoded)

        bad_presence = json.loads(json.dumps(row))
        bad_presence["candidate_yara_string_presence"]["Takopii_Overlay_Banker_DEX"]["$a11y"] = "AccessibilityService"
        with self.assertRaises(ValueError):
            candidate.validate_record(bad_presence, expected, self.patterns)

        missing_pattern = json.loads(json.dumps(row))
        del missing_pattern["candidate_yara_string_presence"]["Takopii_Overlay_Banker_DEX"]["$a11y"]
        with self.assertRaises(ValueError):
            candidate.validate_record(missing_pattern, expected, self.patterns)

        unsafe = dict(row, raw_dex_string="password")
        with self.assertRaises(ValueError):
            candidate.validate_record(unsafe, expected, self.patterns)
        invalid_component = dict(row)
        invalid_component["candidate_yara_state"] = "MATCHES"
        invalid_component["candidate_yara_rule_matches"] = [{
            "rule_id": "Takopii_DCL_Reflection_Indicator",
            "component_name": "/data/user/0/classes.dex",
            "matched_patterns": [{
                "pattern_id": "$dcl",
                "match_count": 1,
                "locations": [{"offset": 100, "length": 13}],
            }],
        }]
        with self.assertRaises(ValueError):
            candidate.validate_record(invalid_component, expected, self.patterns)

        actual_match = dict(row)
        actual_match["candidate_yara_state"] = "MATCHES"
        actual_match["candidate_yara_string_presence"] = empty_string_presence(self.patterns)
        actual_match["candidate_yara_string_presence"]["Takopii_DCL_Reflection_Indicator"]["$dcl"] = True
        actual_match["candidate_yara_string_presence"]["Takopii_DCL_Reflection_Indicator"]["$method"] = True
        actual_match["candidate_yara_rule_matches"] = [{
            "rule_id": "Takopii_DCL_Reflection_Indicator",
            "component_name": "classes.dex",
            "matched_patterns": [
                {"pattern_id": "$dcl", "match_count": 1,
                 "locations": [{"offset": 100, "length": 13}]},
                {"pattern_id": "$method", "match_count": 2,
                 "locations": [{"offset": 200, "length": 18}, {"offset": 300, "length": 18}]},
            ],
        }]
        validated = candidate.validate_record(actual_match, expected, self.patterns)
        details = validated["candidate_yara_rule_matches"][0]["matched_patterns"]
        self.assertEqual([item["pattern_id"] for item in details], ["$dcl", "$method"])
        self.assertEqual(details[1]["match_count"], 2)

        empty_occurrences = dict(actual_match)
        empty_occurrences["candidate_yara_rule_matches"] = [{
            "rule_id": "Takopii_DCL_Reflection_Indicator",
            "component_name": "classes.dex",
            "matched_patterns": [{
                "pattern_id": "$dcl", "match_count": 0, "locations": [],
            }],
        }]
        with self.assertRaises(ValueError):
            candidate.validate_record(empty_occurrences, expected, self.patterns)

        oversized = dict(actual_match)
        oversized["candidate_yara_rule_matches"] = [{
            "rule_id": "Takopii_DCL_Reflection_Indicator",
            "component_name": "classes.dex",
            "matched_patterns": [{
                "pattern_id": "$dcl", "match_count": 1,
                "locations": [{"offset": 64 * 1024 * 1024 - 1, "length": 4}],
            }],
        }]
        with self.assertRaises(ValueError):
            candidate.validate_record(oversized, expected, self.patterns)

    def test_report_counts_benign_regressions_and_92_malicious_features(self):
        benign = [
            {"sample_id": f"fdroid-b{i:04d}", "label": "benign"}
            for i in range(200)
        ]
        malicious = [
            {"sample_id": f"malware-m{i:04d}", "label": "malicious"}
            for i in range(100)
        ]
        results = {}
        for index, row in enumerate(benign):
            matches = []
            presence = empty_string_presence(self.patterns)
            if index == 0:
                matches = [{
                    "rule_id": "Takopii_Overlay_Banker_DEX",
                    "component_name": "classes.dex",
                    "matched_patterns": [
                        {"pattern_id": "$a11y", "match_count": 1,
                         "locations": [{"offset": 10, "length": 21}]},
                        {"pattern_id": "$overlay", "match_count": 1,
                         "locations": [{"offset": 40, "length": 13}]},
                        {"pattern_id": "$credential_password", "match_count": 1,
                         "locations": [{"offset": 60, "length": 8}]},
                    ],
                }]
            for match in matches:
                for pattern in match["matched_patterns"]:
                    presence[match["rule_id"]][pattern["pattern_id"]] = True
            if index == 1:
                # A benign app contains one overlay indicator, but not the full conjunction.
                presence["Takopii_Overlay_Banker_DEX"]["$a11y"] = True
            results[row["sample_id"]] = {
                "sample_id": row["sample_id"],
                "label": "benign",
                "android_status": "FEATURES" if index < 112 else "UNSCANNABLE",
                "candidate_yara_state": "MATCHES" if matches else "NO_MATCH",
                "candidate_yara_rule_matches": matches,
                "candidate_yara_string_presence": presence,
            }
        for index, row in enumerate(malicious):
            matches = []
            presence = empty_string_presence(self.patterns)
            if index == 0:
                matches = [{
                    "rule_id": "Takopii_DCL_Reflection_Indicator",
                    "component_name": "classes2.dex",
                    "matched_patterns": [
                        {"pattern_id": "$dcl", "match_count": 1,
                         "locations": [{"offset": 15, "length": 13}]},
                        {"pattern_id": "$method", "match_count": 1,
                         "locations": [{"offset": 40, "length": 18}]},
                    ],
                }]
            elif index == 1:
                matches = [{
                    "rule_id": "Takopii_Dropper_Config_DEX",
                    "component_name": "classes.dex",
                    "matched_patterns": [
                        {"pattern_id": "$check", "match_count": 1,
                         "locations": [{"offset": 1, "length": 14}]},
                        {"pattern_id": "$connection", "match_count": 1,
                         "locations": [{"offset": 20, "length": 18}]},
                        {"pattern_id": "$write", "match_count": 1,
                         "locations": [{"offset": 50, "length": 10}]},
                    ],
                }]
            for match in matches:
                for pattern in match["matched_patterns"]:
                    presence[match["rule_id"]][pattern["pattern_id"]] = True
            if index == 2:
                # A malware sample has one dropper indicator but the conjunction fails.
                presence["Takopii_Dropper_Config_DEX"]["$connection"] = True
            results[row["sample_id"]] = {
                "sample_id": row["sample_id"],
                "label": "malicious",
                "android_status": "FEATURES" if index < 92 else "UNSCANNABLE",
                "candidate_yara_state": "MATCHES" if matches else "NO_MATCH",
                "candidate_yara_rule_matches": matches,
                "candidate_yara_string_presence": presence,
            }

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output_json = root / "candidate.json"
            output_md = root / "candidate.md"
            candidate.write_outputs(
                results, benign, malicious, "50075222629", "50120000123",
                output_json, output_md
            )
            report = json.loads(output_json.read_text(encoding="utf-8"))
            self.assertEqual(report["candidate_rules"]["Takopii_Overlay_Banker_DEX"]["benign"]["hits"], 1)
            self.assertEqual(report["candidate_rules"]["Takopii_DCL_Reflection_Indicator"]["malicious"]["hits"], 1)
            self.assertEqual(report["candidate_rules"]["Takopii_Dropper_Config_DEX"]["malicious"]["misses"], 99)
            self.assertEqual(report["candidate_match_counts"]["malicious_features_with_any_candidate_match"], 2)
            self.assertEqual(report["source_plan_run_id"], 50075222629)
            self.assertEqual(report["diagnostic_run_id"], 50120000123)
            self.assertEqual(len(report["known_benign_fp_regression_samples"]), 10)
            self.assertTrue(all(not item["candidate_any_rule_match"]
                                for item in report["known_benign_fp_regression_samples"]))
            self.assertEqual(len(report["malicious_features_sample_results"]), 92)
            self.assertEqual(report["android_status_counts"], {"FEATURES": 204, "UNSCANNABLE": 96})
            overlay = report["individual_string_presence"]["Takopii_Overlay_Banker_DEX"]
            self.assertIn("fdroid-b0001", [
                item["sample_id"] for item in overlay["benign_samples_with_any_indicator"]
            ])
            self.assertFalse(next(
                item["rule_matched"] for item in overlay["benign_samples_with_any_indicator"]
                if item["sample_id"] == "fdroid-b0001"
            ))
            dropper = report["individual_string_presence"]["Takopii_Dropper_Config_DEX"]
            self.assertIn("malware-m0002", [
                item["sample_id"]
                for item in dropper["malicious_samples_with_indicators_but_rule_unmatched"]
            ])
            self.assertEqual(dropper["patterns"]["$connection"]["counts"]["malicious"]["present"], 2)
            self.assertIn("Individual string indicators by rule", output_md.read_text(encoding="utf-8"))
            self.assertTrue(output_md.is_file())

    def test_plan_requires_exact_200_plus_100_corpus(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plan.json"
            rows = (
                [{"sample_id": f"fdroid-b{i:04d}", "label": "benign"} for i in range(200)]
                + [{"sample_id": f"malware-m{i:04d}", "label": "malicious"} for i in range(100)]
            )
            path.write_text(json.dumps({"samples": rows}), encoding="utf-8")
            _plan, benign, malicious = candidate.load_plan(path)
            self.assertEqual((len(benign), len(malicious)), (200, 100))
            path.write_text(json.dumps({"samples": rows[:-1]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                candidate.load_plan(path)


if __name__ == "__main__":
    unittest.main()
