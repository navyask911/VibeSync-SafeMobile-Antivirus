#!/usr/bin/env python3
"""Determinism, graph semantics and privacy tests for the method-level DEX audit."""
import json
import tempfile
import unittest
from pathlib import Path

import dex_method_callgraph_audit as audit

ROOT = Path(__file__).resolve().parent.parent


class DexMethodCallgraphAuditTests(unittest.TestCase):
    def setUp(self):
        self.root = "Lorg/example/app/MainActivity;"
        self.capture = "Lorg/example/lib/CaptureBridge;"
        self.dispatch = "Lorg/example/lib/DispatchBridge;"
        self.network = "Lorg/example/lib/NetworkBridge;"
        self.unused = "Lorg/example/lib/UnusedAudio;"
        self.records = [
            {
                "key": self.root + "->onCreate()V", "class_desc": self.root,
                "method_name": "onCreate", "dex_index": 0, "calls": {self.capture + "->capture()V"},
                "pattern_refs": {("Takopii_RAT_Composite_DEX", "$input_accessibility_context", "constant_string")},
                "api_sites": [], "has_code": True,
            },
            {
                "key": self.capture + "->capture()V", "class_desc": self.capture,
                "method_name": "capture", "dex_index": 0, "calls": {self.dispatch + "->forward()V"},
                "pattern_refs": {("Takopii_RAT_Composite_DEX", "$capture_audio", "invoke_reference")},
                "api_sites": [
                    {"category": "capture_audio", "owner": "Landroid/media/AudioRecord;", "target": "Landroid/media/AudioRecord;->read([BII)I"}
                ], "has_code": True,
            },
            {
                "key": self.dispatch + "->forward()V", "class_desc": self.dispatch,
                "method_name": "forward", "dex_index": 0, "calls": {self.network + "->send()V"},
                "pattern_refs": set(), "api_sites": [], "has_code": True,
            },
            {
                "key": self.network + "->send()V", "class_desc": self.network,
                "method_name": "send", "dex_index": 0, "calls": set(),
                "pattern_refs": {("Takopii_RAT_Composite_DEX", "$http_upload_method", "invoke_reference")},
                "api_sites": [
                    {"category": "network_http_sink", "owner": "Ljava/net/HttpURLConnection;", "target": "Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;"}
                ], "has_code": True,
            },
            {
                "key": self.unused + "->unused()V", "class_desc": self.unused,
                "method_name": "unused", "dex_index": 0, "calls": set(),
                "pattern_refs": {("Takopii_RAT_Composite_DEX", "$capture_audio", "invoke_reference")},
                "api_sites": [], "has_code": True,
            },
        ]

    def test_reachable_library_and_transitive_capture_to_network_path(self):
        report = audit._normalize_records(
            self.records, "org.example.app", {self.root}, set(), False
        )
        self.assertEqual(len(report["capture_to_network_paths"]), 1)
        edge = report["capture_to_network_paths"][0]
        self.assertEqual(edge["relationship"], "transitive_call_path")
        self.assertEqual(len(edge["path_method_ids"]), 3)
        refs = [x for x in report["pattern_references"] if x["pattern_id"] == "$capture_audio"]
        self.assertEqual(len(refs), 2)
        by_method = {x["method_id"]: x for x in refs}
        self.assertEqual(len({x["reachability"] for x in refs}), 2)
        self.assertIn("reachable_bundled_library_code", {x["reachability"] for x in refs})
        self.assertIn("unreached_bundled_library_code", {x["reachability"] for x in refs})
        self.assertNotIn("org.example", json.dumps(report))
        self.assertNotIn("CaptureBridge", json.dumps(report))
        self.assertNotIn("AudioRecord", json.dumps(report))

    def test_direct_same_method_capture_to_network(self):
        one = dict(self.records[1])
        one["api_sites"] = self.records[1]["api_sites"] + self.records[3]["api_sites"]
        one["calls"] = set()
        report = audit._normalize_records([self.records[0], one], "org.example.app", {self.root}, set(), False)
        self.assertEqual(report["capture_to_network_paths"][0]["relationship"], "same_method_direct")

    def test_deterministic_output_independent_of_record_order(self):
        left = audit._normalize_records(self.records, "org.example.app", {self.root}, set(), True)
        right = audit._normalize_records(list(reversed(self.records)), "org.example.app", {self.root}, set(), True)
        self.assertEqual(left, right)

    def test_zero_indicator_profile_keeps_structural_metrics(self):
        clean = [dict(x, pattern_refs=set()) for x in self.records]
        clean = [dict(x, api_sites=[]) for x in clean]
        report = audit._normalize_records(clean, "org.example.app", {self.root}, set(), False)
        self.assertTrue(report["metrics"]["zero_candidate_indicator_sample"])
        self.assertEqual(report["metrics"]["class_count"], 5)
        self.assertEqual(report["metrics"]["defined_method_count"], 5)

    def test_privacy_rejects_raw_package_descriptor_and_path(self):
        for unsafe in (
            {"package_name": "org.example.app"},
            {"method": "Lorg/example/app/MainActivity;->onCreate()V"},
            {"apk_path": "/tmp/private.apk"},
            {"value": "https://example.invalid"},
            {"sha256": "a" * 64},
        ):
            with self.assertRaises(ValueError):
                audit.privacy_check(unsafe)

    def test_privacy_accepts_hashed_structural_identifiers(self):
        report = audit._normalize_records(self.records, "org.example.app", {self.root}, set(), False)
        audit.privacy_check(report)
        with self.assertRaises(ValueError):
            audit.privacy_check({"value": "AudioRecord"}, forbidden_literals=("AudioRecord",))
        self.assertRegex(report["pattern_references"][0]["class_id"], r"^c_[0-9a-f]{20}$")
        self.assertRegex(report["pattern_references"][0]["method_id"], r"^m_[0-9a-f]{20}$")

    def test_privacy_allows_pattern_ids_but_rejects_literal_values(self):
        audit.privacy_check(
            {"pattern_id": "$credential_password"},
            forbidden_literals=("password",),
        )
        with self.assertRaises(ValueError):
            audit.privacy_check(
                {"observed_value": "password"},
                forbidden_literals=("password",),
            )

    def test_markdown_privacy_allows_pattern_id_but_rejects_raw_literal(self):
        rules = {"Takopii_Overlay_Banker_DEX": {"$credential_password": "password"}}
        audit.privacy_check_markdown("Pattern ID: $credential_password", rules)
        with self.assertRaises(ValueError):
            audit.privacy_check_markdown(
                "Observed literal password in a method", rules
            )

    def test_exact_selected_sample_cohort_and_candidate_rule_inventory(self):
        ids = audit.read_selected_ids(ROOT / "tools/dex_method_callgraph_subset.sample_ids.txt")
        self.assertEqual(len(ids), 27)
        self.assertEqual(len([x for x in ids if x.startswith("fdroid-b")]), 6)
        self.assertEqual(len([x for x in ids if x.startswith("malware-m")]), 21)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "candidate.yar"
            source.write_text("""
rule Takopii_Overlay_Banker_DEX {
 strings:
  $a11y = "AccessibilityService" ascii
 condition: $a11y
}
rule Takopii_RAT_Composite_DEX {
 strings:
  $capture_audio = "AudioRecord" ascii
 condition: $capture_audio
}
rule Takopii_DCL_Reflection_Indicator {
 strings:
  $dcl = "DexClassLoader" ascii
 condition: $dcl
}
rule Takopii_Dropper_Config_DEX {
 strings:
  $check = "/api/v1/check" ascii
 condition: $check
}
""", encoding="utf-8")
            rules = audit.parse_candidate_patterns(source)
        self.assertEqual(set(rules), {"Takopii_Overlay_Banker_DEX", "Takopii_RAT_Composite_DEX", "Takopii_DCL_Reflection_Indicator", "Takopii_Dropper_Config_DEX"})
        self.assertIn("$capture_audio", rules["Takopii_RAT_Composite_DEX"])
        self.assertIn("$dcl", rules["Takopii_DCL_Reflection_Indicator"])

    def test_application_component_scalar_is_treated_as_one_entrypoint(self):
        class FakeApk:
            def get_application(self):
                return "org.example.app.MainApplication"
            def get_activities(self):
                return [".MainActivity"]
            def get_services(self):
                return []
            def get_receivers(self):
                return []
            def get_providers(self):
                return []
        components = audit._component_descriptors(FakeApk(), "org.example.app")
        self.assertEqual(components, {
            "Lorg/example/app/MainApplication;",
            "Lorg/example/app/MainActivity;",
        })

    def test_capture_api_categories_require_capture_operations(self):
        self.assertEqual(audit._api_category("Landroid/media/AudioRecord;", "startRecording"), "capture_audio")
        self.assertIsNone(audit._api_category("Landroid/media/AudioRecord;", "getMinBufferSize"))
        self.assertEqual(audit._api_category("Landroid/hardware/camera2/CameraManager;", "openCamera"), "capture_camera")
        self.assertIsNone(audit._api_category("Landroid/hardware/camera2/CameraManager;", "getCameraIdList"))
        self.assertEqual(audit._api_category("Landroid/media/projection/MediaProjection;", "createVirtualDisplay"), "capture_screen")
        self.assertEqual(audit._api_category("Ljava/net/Socket;", "getOutputStream"), "network_socket_sink")
        self.assertEqual(audit._api_category("Ljava/net/Socket;", "connect"), "network_socket_endpoint")
        self.assertEqual(audit._api_category("Ljava/net/HttpURLConnection;", "setRequestMethod"), "network_http_request_config")

    def test_reference_relationship_labels_are_explicit(self):
        report = audit._normalize_records(self.records, "org.example.app", {self.root}, set(), False)
        labels = {x["reference_relationship"] for x in report["pattern_references"]}
        self.assertIn("direct_reachable_app_code", labels)
        self.assertIn("transitive_reachable_bundled_library_code", labels)
        self.assertIn("unreachable_bundled_library_code", labels)


if __name__ == "__main__":
    unittest.main()
