"""Offline structural-summary tests; no APKs, raw DEX or network."""
from __future__ import annotations
import importlib.util
from pathlib import Path
import tempfile
import unittest
import sys

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "dex_structural_report.py"
spec = importlib.util.spec_from_file_location("dex_structural_report", TOOL)
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = module
spec.loader.exec_module(module)

def row(key, calls=(), flags=(), strings=()):
    return {"key": key, "calls": set(calls), "flags": set(flags), "strings": set(strings)}

class StructuralReportTests(unittest.TestCase):
    def test_capture_sink_same_call_component_is_approximate(self):
        a, b = "source", "relay"
        result = module.build_findings([
            row(a, calls=[b], flags=["capture"]),
            row(b, flags=["network_sink"]),
        ])
        self.assertTrue(result["capture_to_network"]["reachable_path_approx"])
        self.assertEqual(result["capture_to_network"]["path_kind"], "same_call_graph_component")
        self.assertEqual(result["capture_to_network"]["confidence"], "medium")
        self.assertIn("call_graph_component_does_not_prove_source_to_sink_dataflow",
                      result["capture_to_network"]["limitations"])

    def test_disconnected_source_and_sink_do_not_form_path(self):
        result = module.build_findings([
            row("capture", flags=["capture"]),
            row("sink", flags=["network_sink"]),
        ])
        self.assertFalse(result["capture_to_network"]["reachable_path_approx"])

    def test_dynamic_loading_source_decode_and_integrity(self):
        result = module.build_findings([
            row("download", calls=["decode"], flags=["source_remote"]),
            row("decode", calls=["verify"], flags=["decoder"]),
            row("verify", calls=["loader"], flags=["integrity"]),
            row("loader", flags=["loader"]),
        ])
        d = result["dynamic_loading"]
        self.assertEqual(d["source_category"], "remote")
        self.assertTrue(d["loader_api_present"])
        self.assertTrue(d["payload_decoded"])
        self.assertTrue(d["integrity_verified"])

    def test_unconnected_remote_api_is_not_reported_as_loading_source(self):
        result = module.build_findings([
            row("loader", flags=["loader"]),
            row("unrelated_network", flags=["source_remote", "decoder"]),
        ])
        d = result["dynamic_loading"]
        self.assertEqual(d["source_category"], "unknown")
        self.assertFalse(d["payload_decoded"])
        self.assertFalse(d["integrity_verified"])

    def test_connected_remote_source_decoder_and_integrity_are_loading_context(self):
        result = module.build_findings([
            row("loader", calls=["network"], flags=["loader"]),
            row("network", calls=["decode"], flags=["source_remote"]),
            row("decode", calls=["verify"], flags=["decoder"]),
            row("verify", flags=["integrity"]),
        ])
        d = result["dynamic_loading"]
        self.assertEqual(d["source_category"], "remote")
        self.assertTrue(d["payload_decoded"])
        self.assertTrue(d["integrity_verified"])

    def test_assets_source_category(self):
        result = module.build_findings([row("assets", flags=["source_assets", "loader"])])
        self.assertEqual(result["dynamic_loading"]["source_category"], "assets")

    def test_reflection_target_resolution_is_literal_name_comparison(self):
        result = module.build_findings([
            row("reflect", flags=["reflection"], strings=["pluginEntry"])
        ], {"pluginEntry"})
        self.assertFalse(result["dynamic_loading"]["reflection_targets_resolved"])
        self.assertTrue(result["dynamic_loading"]["reflection_target_literal_candidate_present"])
        self.assertIn("reflection_target_resolution_requires_register_argument_dataflow",
                      result["dynamic_loading"]["limitations"])

    def test_overlay_semantics_require_all_three_signals(self):
        result = module.build_findings([
            row("overlay", calls=["target", "credential"], flags=["overlay_create"]),
            row("target", flags=["target_context"]),
            row("credential", flags=["credential_semantics"]),
        ])
        o = result["overlay"]
        self.assertTrue(o["overlay_created_evidence"])
        self.assertTrue(o["target_app_context"])
        self.assertTrue(o["credential_interception_semantics"])
        self.assertEqual(o["confidence"], "medium")

    def test_config_to_execution_chain(self):
        result = module.build_findings([
            row("config", calls=["write"], flags=["config_retrieval"]),
            row("write", calls=["load"], flags=["payload_write"]),
            row("load", flags=["executable_load"]),
        ])
        e = result["config_to_execution"]
        self.assertTrue(e["config_retrieval"])
        self.assertTrue(e["payload_write"])
        self.assertTrue(e["executable_load_or_install"])
        self.assertEqual(e["confidence"], "medium")

    def test_privacy_guard_rejects_sensitive_values(self):
        for value in ("https://example.invalid/path", "a" * 64,
                      "com.example.privateapp", "Lcom/example/Private;->method()V"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    module.privacy_check({"field": value})

    def test_privacy_guard_rejects_path_and_digest_field_names(self):
        with self.assertRaises(ValueError):
            module.privacy_check({"samples": [{"sample_id": "fdroid-b0001",
                                               "apk_path": "/tmp/secret.apk"}]})

    def test_empty_schema_has_required_sections(self):
        result = module._empty_findings()
        self.assertEqual(result["dynamic_loading"]["source_category"], "unknown")
        self.assertIn("reflection_targets_resolved", result["dynamic_loading"])
        self.assertIn("reachable_path_approx", result["capture_to_network"])
        self.assertIn("credential_interception_semantics", result["overlay"])
        self.assertIn("executable_load_or_install", result["config_to_execution"])

    def test_worker_eof_is_accounted_as_parser_error(self):
        class ClosedPipe:
            def recv(self):
                raise EOFError()

        self.assertEqual(
            module._read_worker_result(ClosedPipe()),
            {"ok": False, "error": "parser_worker_no_result"},
        )


    def test_complete_normalized_report_allows_privacy_assertion_fields(self):
        sample = module.build_findings([])
        sample.update({"sample_id": "fdroid-b0033", "label": "benign",
                       "analysis_status": "COMPLETE"})
        payload = {
            "schema_version": "1.0",
            "source_plan_run_id": 50075222629,
            "diagnostic_run_id": 50217403559,
            "parser_version": "4.1.4",
            "selected_sample_count": 35,
            "label_counts": {"benign": 13, "malicious": 22},
            "analysis_status": "COMPLETE",
            "privacy": {
                "apk_downloaded_to_ephemeral_runner": True,
                "apk_uploaded": False,
                "raw_dex_uploaded": False,
                "hashes_exported": False,
                "package_identifiers_exported": False,
                "raw_strings_or_method_names_exported": False,
                "network_identifiers_exported": False,
                "user_data_collected": False,
                "apk_installed_or_executed": False,
                "analyzer_network_access": False,
            },
            "samples": [sample],
        }
        module.privacy_check(payload)

    def test_android_status_map_accepts_only_complete_sample_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text('{"samples":[{"sample_id":"fdroid-b0001","android_status":"FEATURES"},'
                            '{"sample_id":"malware-m0001","android_status":"UNSCANNABLE"}]}')
            result = module.load_android_status(path, {"fdroid-b0001", "malware-m0001"})
        self.assertEqual(result, {"fdroid-b0001": "FEATURES",
                                  "malware-m0001": "UNSCANNABLE"})

    def test_android_status_map_rejects_unexpected_or_missing_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text('{"samples":[{"sample_id":"fdroid-b0001","android_status":"FEATURES"}]}')
            with self.assertRaises(ValueError):
                module.load_android_status(path, {"fdroid-b0001", "malware-m0001"})

    def test_prevalence_is_split_by_class_and_android_status_and_excludes_errors(self):
        benign = module._empty_findings()
        benign.update({"sample_id": "fdroid-b0001", "label": "benign",
                       "analysis_status": "COMPLETE", "android_status": "FEATURES"})
        benign["dynamic_loading"]["loader_api_present"] = True
        malicious = module._empty_findings()
        malicious.update({"sample_id": "malware-m0001", "label": "malicious",
                          "analysis_status": "COMPLETE", "android_status": "UNSCANNABLE"})
        malicious["dynamic_loading"]["loader_api_present"] = True
        failed = module._empty_findings()
        failed.update({"sample_id": "malware-m0002", "label": "malicious",
                       "analysis_status": "PARSER_ERROR", "android_status": "FEATURES"})
        result = module.aggregate_prevalence([benign, malicious, failed])
        self.assertEqual(result["prevalence_by_class"]["loader_api_present"]["benign"],
                         {"positive": 1, "n": 1, "pct": 100.0})
        self.assertEqual(result["prevalence_by_class"]["loader_api_present"]["malicious"],
                         {"positive": 1, "n": 1, "pct": 100.0})
        self.assertEqual(result["prevalence_by_android_status"]["loader_api_present"]["FEATURES"],
                         {"positive": 1, "n": 1, "pct": 100.0})
        self.assertEqual(result["prevalence_by_class_and_android_status"]
                         ["loader_api_present"]["malicious"]["UNSCANNABLE"],
                         {"positive": 1, "n": 1, "pct": 100.0})

    def test_subset_contains_a29_rat_positive_malicious_control(self):
        ids = module.read_ids(ROOT / "tools" / "dex_structural_subset.sample_ids.txt")
        self.assertIn("malware-m0081", ids)
        self.assertNotIn("malware-m0026", ids)

    def test_subset_is_exactly_35_unique_sample_ids(self):
        ids = ROOT / "tools" / "dex_structural_subset.sample_ids.txt"
        self.assertEqual(len(module.read_ids(ids)), 35)

if __name__ == "__main__":
    unittest.main()
