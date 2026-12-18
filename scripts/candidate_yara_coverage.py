#!/usr/bin/env python3
"""Aggregate instrumentation-only candidate YARA telemetry; never handles APK bytes."""
import argparse
import json
import re
import sys
from pathlib import Path

RULE_IDS = {
    "Takopii_Overlay_Banker_DEX",
    "Takopii_RAT_Composite_DEX",
    "Takopii_DCL_Reflection_Indicator",
    "Takopii_Dropper_Config_DEX",
}
REGRESSION_FP_IDS = {
    "fdroid-b0016", "fdroid-b0028", "fdroid-b0051", "fdroid-b0061",
    "fdroid-b0073", "fdroid-b0099", "fdroid-b0103", "fdroid-b0126",
    "fdroid-b0165", "fdroid-b0183",
}
COMPONENT = re.compile(r"(?:AndroidManifest\.xml|classes(?:[0-9]+)?\.dex)")
SAMPLE_ID = re.compile(r"(?:fdroid-b|malware-m)[0-9]{4}")


def fail(message):
    raise ValueError(message)


def parse_patterns(path):
    source = path.read_text(encoding="utf-8")
    rule_re = re.compile(r"(?s)\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\}")
    pattern_re = re.compile(r'(?m)^\s*(\$\w+)\s*=\s*"([^"\r\n]+)"\s+ascii(?:\s+nocase)?\s*$')
    parsed = {}
    for match in rule_re.finditer(source):
        rule_id, body = match.group(1), match.group(2)
        if "strings:" not in body or "condition:" not in body:
            fail(f"{rule_id}: missing strings/condition section")
        section = body.split("strings:", 1)[1].split("condition:", 1)[0]
        ids = {item.group(1) for item in pattern_re.finditer(section)}
        if not ids:
            fail(f"{rule_id}: no supported candidate string IDs")
        if rule_id in parsed:
            fail(f"{rule_id}: duplicate candidate rule")
        parsed[rule_id] = ids
    if set(parsed) != RULE_IDS:
        fail("Candidate source does not contain exactly the four approved rules")
    return parsed


def load_plan(path):
    plan = json.loads(path.read_text(encoding="utf-8"))
    samples = plan.get("samples")
    if not isinstance(samples, list) or len(samples) != 300:
        fail("Expected the immutable 300-sample benchmark plan")
    ids = [row.get("sample_id") for row in samples]
    if len(set(ids)) != 300 or any(not isinstance(x, str) or not SAMPLE_ID.fullmatch(x) for x in ids):
        fail("Plan contains missing, duplicated or invalid sample IDs")
    benign = [row for row in samples if row.get("label") == "benign"]
    malicious = [row for row in samples if row.get("label") == "malicious"]
    if len(benign) != 200 or len(malicious) != 100:
        fail("Pinned plan must contain exactly 200 benign + 100 malicious")
    return plan, benign, malicious


def expected_shard(rows, shard):
    per_shard = len(rows) // 10
    if per_shard * 10 != len(rows):
        fail("Sample class cannot be split evenly across ten shards")
    return rows[shard * per_shard:(shard + 1) * per_shard]


def validate_record(row, expected, patterns):
    allowed_fields = {
        "sample_id", "label", "android_status", "candidate_yara_state",
        "candidate_yara_rule_matches", "candidate_yara_string_presence",
    }
    if not isinstance(row, dict) or set(row) != allowed_fields:
        fail("Candidate telemetry has an unexpected or privacy-unsafe field set")
    sample_id = row.get("sample_id")
    if sample_id != expected.get("sample_id") or row.get("label") != expected.get("label"):
        fail("Candidate telemetry sample order/label differs from the pinned plan")
    if row.get("android_status") not in ("FEATURES", "UNSCANNABLE"):
        fail(f"{sample_id}: invalid Android feature status")
    state = row.get("candidate_yara_state")
    if state not in ("MATCHES", "NO_MATCH"):
        fail(f"{sample_id}: candidate YARA scan was incomplete")
    matches = row.get("candidate_yara_rule_matches")
    if not isinstance(matches, list):
        fail(f"{sample_id}: candidate match list is malformed")
    if (state == "MATCHES") != bool(matches):
        fail(f"{sample_id}: candidate scan state disagrees with its matches")

    presence = row.get("candidate_yara_string_presence")
    if not isinstance(presence, dict) or set(presence) != set(patterns):
        fail(f"{sample_id}: candidate string-presence rule inventory is incomplete")
    normalized_presence = {}
    for rule_id, pattern_ids in patterns.items():
        values = presence.get(rule_id)
        if not isinstance(values, dict) or set(values) != set(pattern_ids):
            fail(f"{sample_id}: {rule_id} string-presence inventory is incomplete")
        if any(type(value) is not bool for value in values.values()):
            fail(f"{sample_id}: string presence values must be booleans")
        normalized_presence[rule_id] = {
            pattern_id: values[pattern_id] for pattern_id in sorted(pattern_ids)
        }

    normalized = []
    seen = set()
    for match in matches:
        if not isinstance(match, dict) or set(match) != {
            "rule_id", "component_name", "matched_patterns"
        }:
            fail(f"{sample_id}: candidate match contains an unapproved field")
        rule_id = match.get("rule_id")
        component = match.get("component_name")
        matched_patterns = match.get("matched_patterns")
        if rule_id not in patterns or not isinstance(component, str) or not COMPONENT.fullmatch(component):
            fail(f"{sample_id}: invalid candidate rule/component attribution")
        if not isinstance(matched_patterns, list) or not matched_patterns:
            fail(f"{sample_id}: rule match has no actual matched patterns")
        normalized_patterns = []
        seen_pattern_ids = set()
        for pattern in matched_patterns:
            if not isinstance(pattern, dict) or set(pattern) != {
                "pattern_id", "match_count", "locations"
            }:
                fail(f"{sample_id}: matched pattern has an unapproved field set")
            pattern_id = pattern.get("pattern_id")
            match_count = pattern.get("match_count")
            locations = pattern.get("locations")
            if not isinstance(pattern_id, str) or pattern_id not in patterns[rule_id]:
                fail(f"{sample_id}: matched pattern is not declared by its candidate rule")
            if pattern_id in seen_pattern_ids:
                fail(f"{sample_id}: duplicate matched pattern identifier")
            seen_pattern_ids.add(pattern_id)
            if isinstance(match_count, bool) or not isinstance(match_count, int) or not 1 <= match_count <= 32:
                fail(f"{sample_id}: invalid bounded pattern match count")
            if not isinstance(locations, list) or not 1 <= len(locations) <= min(match_count, 8):
                fail(f"{sample_id}: pattern has no bounded occurrence locations")
            normalized_locations = []
            seen_locations = set()
            for location in locations:
                if not isinstance(location, dict) or set(location) != {"offset", "length"}:
                    fail(f"{sample_id}: pattern location has an unapproved field set")
                offset = location.get("offset")
                length = location.get("length")
                if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset < 64 * 1024 * 1024:
                    fail(f"{sample_id}: pattern offset is outside the telemetry bound")
                if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= 4096:
                    fail(f"{sample_id}: pattern length is outside the telemetry bound")
                if offset + length > 64 * 1024 * 1024:
                    fail(f"{sample_id}: pattern location exceeds the telemetry bound")
                if (offset, length) in seen_locations:
                    fail(f"{sample_id}: duplicate pattern location")
                seen_locations.add((offset, length))
                normalized_locations.append({"offset": offset, "length": length})
            if not normalized_presence[rule_id][pattern_id]:
                fail(f"{sample_id}: matched pattern is not marked present in the boolean matrix")
            normalized_patterns.append({
                "pattern_id": pattern_id,
                "match_count": match_count,
                "locations": normalized_locations,
            })
        key = (rule_id, component)
        if key in seen:
            fail(f"{sample_id}: duplicate candidate rule/component match")
        seen.add(key)
        normalized.append({
            "rule_id": rule_id,
            "component_name": component,
            "matched_patterns": sorted(normalized_patterns, key=lambda x: x["pattern_id"]),
        })
    return {
        "sample_id": sample_id,
        "label": row["label"],
        "android_status": row["android_status"],
        "candidate_yara_state": state,
        "candidate_yara_rule_matches": sorted(
            normalized, key=lambda x: (x["rule_id"], x["component_name"])
        ),
        "candidate_yara_string_presence": normalized_presence,
    }


def load_results(shards_dir, run_id, benign, malicious, patterns):
    expected_dirs = {f"candidate-yara-shard-{i}-{run_id}" for i in range(10)}
    found_dirs = {p.name for p in shards_dir.iterdir() if p.is_dir()}
    if found_dirs != expected_dirs:
        fail(f"Expected ten candidate shard artifacts; found {sorted(found_dirs)}")
    results = {}
    for shard in range(10):
        folder = shards_dir / f"candidate-yara-shard-{shard}-{run_id}"
        expected_files = {"candidate-yara-benign.json", "candidate-yara-malicious.json"}
        actual_files = {p.name for p in folder.iterdir() if p.is_file()}
        if actual_files != expected_files:
            fail(f"Shard {shard} has missing/extra candidate telemetry files")
        for label, full_rows in (("benign", benign), ("malicious", malicious)):
            expected_rows = expected_shard(full_rows, shard)
            path = folder / f"candidate-yara-{label}.json"
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or set(payload) != {"samples"}:
                fail(f"{path.name}: unexpected root schema")
            actual = payload["samples"]
            if not isinstance(actual, list) or len(actual) != len(expected_rows):
                fail(f"{path.name}: incomplete candidate sample group")
            for row, expected in zip(actual, expected_rows):
                validated = validate_record(row, expected, patterns)
                sample_id = validated["sample_id"]
                if sample_id in results:
                    fail("Duplicate candidate sample ID across shards")
                results[sample_id] = validated
        print(f"Verified candidate telemetry shard {shard}/9", flush=True)
    if len(results) != 300:
        fail(f"Expected 300 unique candidate results, received {len(results)}")
    return results


def describe_component_matches(matches):
    details = []
    for match in matches:
        patterns = []
        for pattern in match["matched_patterns"]:
            locations = ",".join(
                f"{item['offset']}+{item['length']}" for item in pattern["locations"]
            )
            patterns.append(f"{pattern['pattern_id']}@{locations}")
        details.append(f"{match['component_name']} [" + "; ".join(patterns) + "]")
    return "; ".join(details)


def write_outputs(
    results, benign, malicious, source_plan_run_id, diagnostic_run_id,
    output_json, output_md
):
    candidate_rules = {}
    for rule_id in sorted(RULE_IDS):
        by_label = {}
        for label, rows in (("benign", benign), ("malicious", malicious)):
            hits = [
                row for row in rows
                if any(
                    match["rule_id"] == rule_id
                    for match in results[row["sample_id"]]["candidate_yara_rule_matches"]
                )
            ]
            by_label[label] = {
                "samples": len(rows),
                "hits": len(hits),
                "misses": len(rows) - len(hits),
                "hit_sample_details": [
                    {
                        "sample_id": row["sample_id"],
                        "components": [
                            {
                                "component_name": match["component_name"],
                                "matched_patterns": match["matched_patterns"],
                            }
                            for match in results[row["sample_id"]]["candidate_yara_rule_matches"]
                            if match["rule_id"] == rule_id
                        ],
                    }
                    for row in hits
                ],
            }
#!/usr/bin/env python3
"""Aggregate instrumentation-only candidate YARA telemetry; never handles APK bytes."""
import argparse
import json
import re
import sys
from pathlib import Path

RULE_IDS = {
    "Takopii_Overlay_Banker_DEX",
    "Takopii_RAT_Composite_DEX",
    "Takopii_DCL_Reflection_Indicator",
    "Takopii_Dropper_Config_DEX",
}
REGRESSION_FP_IDS = {
    "fdroid-b0016", "fdroid-b0028", "fdroid-b0051", "fdroid-b0061",
    "fdroid-b0073", "fdroid-b0099", "fdroid-b0103", "fdroid-b0126",
    "fdroid-b0165", "fdroid-b0183",
}
COMPONENT = re.compile(r"(?:AndroidManifest\.xml|classes(?:[0-9]+)?\.dex)")
SAMPLE_ID = re.compile(r"(?:fdroid-b|malware-m)[0-9]{4}")


def fail(message):
    raise ValueError(message)


def parse_patterns(path):
    source = path.read_text(encoding="utf-8")
    rule_re = re.compile(r"(?s)\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\}")
    pattern_re = re.compile(r'(?m)^\s*(\$\w+)\s*=\s*"([^"\r\n]+)"\s+ascii(?:\s+nocase)?\s*$')
    parsed = {}
    for match in rule_re.finditer(source):
        rule_id, body = match.group(1), match.group(2)
        if "strings:" not in body or "condition:" not in body:
            fail(f"{rule_id}: missing strings/condition section")
        section = body.split("strings:", 1)[1].split("condition:", 1)[0]
        ids = {item.group(1) for item in pattern_re.finditer(section)}
        if not ids:
            fail(f"{rule_id}: no supported candidate string IDs")
        if rule_id in parsed:
            fail(f"{rule_id}: duplicate candidate rule")
        parsed[rule_id] = ids
    if set(parsed) != RULE_IDS:
        fail("Candidate source does not contain exactly the four approved rules")
    return parsed


def load_plan(path):
    plan = json.loads(path.read_text(encoding="utf-8"))
    samples = plan.get("samples")
    if not isinstance(samples, list) or len(samples) != 300:
        fail("Expected the immutable 300-sample benchmark plan")
    ids = [row.get("sample_id") for row in samples]
    if len(set(ids)) != 300 or any(not isinstance(x, str) or not SAMPLE_ID.fullmatch(x) for x in ids):
        fail("Plan contains missing, duplicated or invalid sample IDs")
    benign = [row for row in samples if row.get("label") == "benign"]
    malicious = [row for row in samples if row.get("label") == "malicious"]
    if len(benign) != 200 or len(malicious) != 100:
        fail("Pinned plan must contain exactly 200 benign + 100 malicious")
    return plan, benign, malicious


def expected_shard(rows, shard):
    per_shard = len(rows) // 10
    if per_shard * 10 != len(rows):
        fail("Sample class cannot be split evenly across ten shards")
    return rows[shard * per_shard:(shard + 1) * per_shard]


def validate_record(row, expected, patterns):
    allowed_fields = {
        "sample_id", "label", "android_status", "candidate_yara_state",
        "candidate_yara_rule_matches", "candidate_yara_string_presence",
    }
    if not isinstance(row, dict) or set(row) != allowed_fields:
        fail("Candidate telemetry has an unexpected or privacy-unsafe field set")
    sample_id = row.get("sample_id")
    if sample_id != expected.get("sample_id") or row.get("label") != expected.get("label"):
        fail("Candidate telemetry sample order/label differs from the pinned plan")
    if row.get("android_status") not in ("FEATURES", "UNSCANNABLE"):
        fail(f"{sample_id}: invalid Android feature status")
    state = row.get("candidate_yara_state")
    if state not in ("MATCHES", "NO_MATCH"):
        fail(f"{sample_id}: candidate YARA scan was incomplete")
    matches = row.get("candidate_yara_rule_matches")
    if not isinstance(matches, list):
        fail(f"{sample_id}: candidate match list is malformed")
    if (state == "MATCHES") != bool(matches):
        fail(f"{sample_id}: candidate scan state disagrees with its matches")

    presence = row.get("candidate_yara_string_presence")
    if not isinstance(presence, dict) or set(presence) != set(patterns):
        fail(f"{sample_id}: candidate string-presence rule inventory is incomplete")
    normalized_presence = {}
    for rule_id, pattern_ids in patterns.items():
        values = presence.get(rule_id)
        if not isinstance(values, dict) or set(values) != set(pattern_ids):
            fail(f"{sample_id}: {rule_id} string-presence inventory is incomplete")
        if any(type(value) is not bool for value in values.values()):
            fail(f"{sample_id}: string presence values must be booleans")
        normalized_presence[rule_id] = {
            pattern_id: values[pattern_id] for pattern_id in sorted(pattern_ids)
        }

    normalized = []
    seen = set()
    for match in matches:
        if not isinstance(match, dict) or set(match) != {
            "rule_id", "component_name", "matched_patterns"
        }:
            fail(f"{sample_id}: candidate match contains an unapproved field")
        rule_id = match.get("rule_id")
        component = match.get("component_name")
        matched_patterns = match.get("matched_patterns")
        if rule_id not in patterns or not isinstance(component, str) or not COMPONENT.fullmatch(component):
            fail(f"{sample_id}: invalid candidate rule/component attribution")
        if not isinstance(matched_patterns, list) or not matched_patterns:
            fail(f"{sample_id}: rule match has no actual matched patterns")
        normalized_patterns = []
        seen_pattern_ids = set()
        for pattern in matched_patterns:
            if not isinstance(pattern, dict) or set(pattern) != {
                "pattern_id", "match_count", "locations"
            }:
                fail(f"{sample_id}: matched pattern has an unapproved field set")
            pattern_id = pattern.get("pattern_id")
            match_count = pattern.get("match_count")
            locations = pattern.get("locations")
            if not isinstance(pattern_id, str) or pattern_id not in patterns[rule_id]:
                fail(f"{sample_id}: matched pattern is not declared by its candidate rule")
            if pattern_id in seen_pattern_ids:
                fail(f"{sample_id}: duplicate matched pattern identifier")
            seen_pattern_ids.add(pattern_id)
            if isinstance(match_count, bool) or not isinstance(match_count, int) or not 1 <= match_count <= 32:
                fail(f"{sample_id}: invalid bounded pattern match count")
            if not isinstance(locations, list) or not 1 <= len(locations) <= min(match_count, 8):
                fail(f"{sample_id}: pattern has no bounded occurrence locations")
            normalized_locations = []
            seen_locations = set()
            for location in locations:
                if not isinstance(location, dict) or set(location) != {"offset", "length"}:
                    fail(f"{sample_id}: pattern location has an unapproved field set")
                offset = location.get("offset")
                length = location.get("length")
                if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset < 64 * 1024 * 1024:
                    fail(f"{sample_id}: pattern offset is outside the telemetry bound")
                if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= 4096:
                    fail(f"{sample_id}: pattern length is outside the telemetry bound")
                if offset + length > 64 * 1024 * 1024:
                    fail(f"{sample_id}: pattern location exceeds the telemetry bound")
                if (offset, length) in seen_locations:
                    fail(f"{sample_id}: duplicate pattern location")
                seen_locations.add((offset, length))
                normalized_locations.append({"offset": offset, "length": length})
            if not normalized_presence[rule_id][pattern_id]:
                fail(f"{sample_id}: matched pattern is not marked present in the boolean matrix")
            normalized_patterns.append({
                "pattern_id": pattern_id,
                "match_count": match_count,
                "locations": normalized_locations,
            })
        key = (rule_id, component)
        if key in seen:
            fail(f"{sample_id}: duplicate candidate rule/component match")
        seen.add(key)
        normalized.append({
            "rule_id": rule_id,
            "component_name": component,
            "matched_patterns": sorted(normalized_patterns, key=lambda x: x["pattern_id"]),
        })
    return {
        "sample_id": sample_id,
        "label": row["label"],
        "android_status": row["android_status"],
        "candidate_yara_state": state,
        "candidate_yara_rule_matches": sorted(
            normalized, key=lambda x: (x["rule_id"], x["component_name"])
        ),
        "candidate_yara_string_presence": normalized_presence,
    }


def load_results(shards_dir, run_id, benign, malicious, patterns):
    expected_dirs = {f"candidate-yara-shard-{i}-{run_id}" for i in range(10)}
    found_dirs = {p.name for p in shards_dir.iterdir() if p.is_dir()}
    if found_dirs != expected_dirs:
        fail(f"Expected ten candidate shard artifacts; found {sorted(found_dirs)}")
    results = {}
    for shard in range(10):
        folder = shards_dir / f"candidate-yara-shard-{shard}-{run_id}"
        expected_files = {"candidate-yara-benign.json", "candidate-yara-malicious.json"}
        actual_files = {p.name for p in folder.iterdir() if p.is_file()}
        if actual_files != expected_files:
            fail(f"Shard {shard} has missing/extra candidate telemetry files")
        for label, full_rows in (("benign", benign), ("malicious", malicious)):
            expected_rows = expected_shard(full_rows, shard)
            path = folder / f"candidate-yara-{label}.json"
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or set(payload) != {"samples"}:
                fail(f"{path.name}: unexpected root schema")
            actual = payload["samples"]
            if not isinstance(actual, list) or len(actual) != len(expected_rows):
                fail(f"{path.name}: incomplete candidate sample group")
            for row, expected in zip(actual, expected_rows):
                validated = validate_record(row, expected, patterns)
                sample_id = validated["sample_id"]
                if sample_id in results:
                    fail("Duplicate candidate sample ID across shards")
                results[sample_id] = validated
        print(f"Verified candidate telemetry shard {shard}/9", flush=True)
    if len(results) != 300:
        fail(f"Expected 300 unique candidate results, received {len(results)}")
    return results


def describe_component_matches(matches):
    details = []
    for match in matches:
        patterns = []
        for pattern in match["matched_patterns"]:
            locations = ",".join(
                f"{item['offset']}+{item['length']}" for item in pattern["locations"]
            )
            patterns.append(f"{pattern['pattern_id']}@{locations}")
        details.append(f"{match['component_name']} [" + "; ".join(patterns) + "]")
    return "; ".join(details)


def write_outputs(
    results, benign, malicious, source_plan_run_id, diagnostic_run_id,
    output_json, output_md
):
    candidate_rules = {}
    for rule_id in sorted(RULE_IDS):
        by_label = {}
        for label, rows in (("benign", benign), ("malicious", malicious)):
            hits = [
                row for row in rows
                if any(
                    match["rule_id"] == rule_id
                    for match in results[row["sample_id"]]["candidate_yara_rule_matches"]
                )
            ]
            by_label[label] = {
                "samples": len(rows),
                "hits": len(hits),
                "misses": len(rows) - len(hits),
                "hit_sample_details": [
                    {
                        "sample_id": row["sample_id"],
                        "components": [
                            {
                                "component_name": match["component_name"],
                                "matched_patterns": match["matched_patterns"],
                            }
                            for match in results[row["sample_id"]]["candidate_yara_rule_matches"]
                            if match["rule_id"] == rule_id
                        ],
                    }
                    for row in hits
                ],
            }

    for sample_id in sorted(REGRESSION_FP_IDS):
        row = results.get(sample_id)
        if row is None or row["label"] != "benign":
            fail(f"Missing known benign candidate-FP regression sample: {sample_id}")
        regression.append({
            "sample_id": sample_id,
            "candidate_any_rule_match": bool(row["candidate_yara_rule_matches"]),
            "matches": row["candidate_yara_rule_matches"],
        })

    malicious_features = [
        row for row in malicious if results[row["sample_id"]]["android_status"] == "FEATURES"
    ]
    feature_details = []
    for row in malicious_features:
        result = results[row["sample_id"]]
        feature_details.append({
            "sample_id": row["sample_id"],
            "candidate_any_rule_match": bool(result["candidate_yara_rule_matches"]),
            "matches": result["candidate_yara_rule_matches"],
        })

    candidate_match_counts = {
        "benign_samples_with_any_candidate_match": sum(
            bool(results[row["sample_id"]]["candidate_yara_rule_matches"]) for row in benign
        ),
        "malicious_samples_with_any_candidate_match": sum(
            bool(results[row["sample_id"]]["candidate_yara_rule_matches"]) for row in malicious
        ),
        "malicious_features_samples": len(malicious_features),
        "malicious_features_with_any_candidate_match": sum(
            item["candidate_any_rule_match"] for item in feature_details
        ),
        "malicious_features_without_candidate_match": sum(
            not item["candidate_any_rule_match"] for item in feature_details
        ),
    }
    report = {
        "status": "MEASURED",
        "source_plan_run_id": int(source_plan_run_id),
        "diagnostic_run_id": int(diagnostic_run_id),
        "total_samples": 300,
        "benign_samples": 200,
        "malicious_samples": 100,
        "candidate_rules": candidate_rules,
        "candidate_match_counts": candidate_match_counts,
        "android_status_counts": android_status_counts,
        "individual_string_presence": individual_string_presence,
        "known_benign_fp_regression_samples": regression,
        "malicious_features_sample_results": feature_details,
        "label_caveat": "The 200 benign and 100 malicious labels are source-derived and not independently adjudicated ground truth.",
        "privacy": "Contains sample IDs, labels/status, candidate rule IDs, pattern IDs, boolean string-presence values, bounded component names and bounded offsets/lengths only; no APK bytes, hashes, package IDs, paths or raw DEX strings.",
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# Instrumentation-only candidate YARA diagnostic",
        "",
        f"- Source corpus plan run: {source_plan_run_id}",
        f"- Candidate diagnostic workflow run: {diagnostic_run_id}",
        "- Scans: 300 APKs (200 benign + 100 malicious)",
        "- Candidate rules: " + ", ".join(sorted(RULE_IDS)),
        "- Production rule pack: not loaded or modified by the candidate scanner",
        "- Privacy: sample IDs, labels/status, candidate rule IDs, pattern IDs, boolean indicator presence, component names and bounded offsets/lengths only; no APK bytes, hashes, package IDs, file paths or raw DEX strings.",
        "",
        "## Per-rule sample counts",
        "",
        "| Candidate rule | Benign hits | Benign misses | Malicious hits | Malicious misses |",
        "|---|---:|---:|---:|---:|",
    ]
    for rule_id in sorted(RULE_IDS):
        values = candidate_rules[rule_id]
        lines.append(
            f"| {rule_id} | {values['benign']['hits']} | {values['benign']['misses']} | "
            f"{values['malicious']['hits']} | {values['malicious']['misses']} |"
        )
        for label in ("benign", "malicious"):
            lines.extend(["", f"### {rule_id} — {label} hit components", ""])
            details = values[label]["hit_sample_details"]
            if not details:
                lines.append("- None")
            for item in details:
                lines.append(
                    f"- {item['sample_id']}: {describe_component_matches(item['components'])}"
                )

    lines.extend([
        "",
        "## Known benign FP regression samples",
        "",
        "| Sample ID | Any candidate rule matches? | Matched rules/components/pattern locations |",
        "|---|---|---|",
    ])
    for item in regression:
        detail = describe_component_matches([
            {
                "component_name": match["component_name"],
                "matched_patterns": match["matched_patterns"],
            }
            for match in item["matches"]
        ]) or "None"
        rules = ", ".join(sorted({match["rule_id"] for match in item["matches"]})) or "None"
        lines.append(
            f"| {item['sample_id']} | {'YES' if item['candidate_any_rule_match'] else 'NO'} | {rules}: {detail} |"
        )

    lines.extend([
        "",
        f"## Malicious FEATURES candidate scan ({len(malicious_features)} samples)",
        "",
        f"- Any candidate match: {candidate_match_counts['malicious_features_with_any_candidate_match']}/{len(malicious_features)}",
        f"- No candidate match: {candidate_match_counts['malicious_features_without_candidate_match']}/{len(malicious_features)}",
        "",
        "| Sample ID | Any candidate rule matches? | Matched rules/components/pattern locations |",
        "|---|---|---|",
    ])
    for item in feature_details:
        detail = describe_component_matches([
            {
                "component_name": match["component_name"],
                "matched_patterns": match["matched_patterns"],
            }
            for match in item["matches"]
        ]) or "None"
        rules = ", ".join(sorted({match["rule_id"] for match in item["matches"]})) or "None"
        lines.append(
            f"| {item['sample_id']} | {'YES' if item['candidate_any_rule_match'] else 'NO'} | {rules}: {detail} |"
        )
    lines.extend([
        "",
        "## Android status split",
        "",
        f"- FEATURES: {android_status_counts['FEATURES']}/300",
        f"- UNSCANNABLE: {android_status_counts['UNSCANNABLE']}/300",
        "- Counts are taken from the benchmark's Android feature-export status, independently of YARA match state.",
        "",
        "## Individual string indicators by rule",
        "",
        "| Rule | Pattern | All present | Benign present | Malware present | FEATURES present | UNSCANNABLE present |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    for rule_id in sorted(individual_string_presence):
        summary = individual_string_presence[rule_id]
        for pattern_id, details in summary["patterns"].items():
            counts = details["counts"]
            lines.append(
                f"| {rule_id} | {pattern_id} | "
                f"{counts['all']['present']}/{counts['all']['samples']} | "
                f"{counts['benign']['present']}/{counts['benign']['samples']} | "
                f"{counts['malicious']['present']}/{counts['malicious']['samples']} | "
                f"{counts['FEATURES']['present']}/{counts['FEATURES']['samples']} | "
                f"{counts['UNSCANNABLE']['present']}/{counts['UNSCANNABLE']['samples']} |"
            )
        lines.extend(["", f"### {rule_id} — benign samples with indicators", ""])
        benign_details = summary["benign_samples_with_any_indicator"]
        if not benign_details:
            lines.append("- None")
        for item in benign_details:
            status = "rule matched" if item["rule_matched"] else "conjunction did not match"
            lines.append(
                f"- {item['sample_id']} [{item['android_status']}; {status}]: "
                + ", ".join(item["present_pattern_ids"])
            )
        lines.extend([
            "",
            f"### {rule_id} — malicious samples with indicators but no rule match",
            "",
        ])
        partial_details = summary["malicious_samples_with_indicators_but_rule_unmatched"]
        if not partial_details:
            lines.append("- None")
        for item in partial_details:
            lines.append(
                f"- {item['sample_id']} [{item['android_status']}]: "
                + ", ".join(item["present_pattern_ids"])
            )

    lines.extend(["", "## Label limitation", "", report["label_caveat"], ""])
    output_md.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--shards", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--source-plan-run-id", required=True)
    parser.add_argument("--rules-source", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    args = parser.parse_args()
    try:
        if not args.run_id.isdigit():
            fail("Diagnostic run ID must be numeric")
        if not args.source_plan_run_id.isdigit():
            fail("Source benchmark plan run ID must be numeric")
        _, benign, malicious = load_plan(args.plan)
        patterns = parse_patterns(args.rules_source)
        results = load_results(args.shards, args.run_id, benign, malicious, patterns)
        write_outputs(
            results, benign, malicious, args.source_plan_run_id, args.run_id,
            args.output_json, args.output_markdown
        )
        print(
            "Candidate diagnostic complete: 300/300 sample records and 10/10 shards. "
            f"Android status split: {android_status_counts['FEATURES']} FEATURES + "
            f"{android_status_counts['UNSCANNABLE']} UNSCANNABLE. "
            "Per-string prevalence, benign indicators and malicious partial conjunctions summarized."
        )
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
        sys.exit("Candidate YARA diagnostic cannot be published: " + str(error))


if __name__ == "__main__":
    main()
