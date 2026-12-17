#!/usr/bin/env python3
"""Fail-closed per-rule YARA-X coverage across all APK scans and Drebin feature groups."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


def fail(message):
    raise ValueError(message)


def parse_rule_patterns(rules_text: str):
    """Parse shipped ASCII literals without evaluating or modifying YARA rules."""
    rule_blocks = re.compile(r"(?s)\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\}")
    pattern_line = re.compile(r'(?m)^\s*(\$\w+)\s*=\s*"([^"\r\n]+)"\s+ascii\s*$')
    parsed = {}
    for match in rule_blocks.finditer(rules_text):
        rule_id, body = match.group(1), match.group(2)
        if "strings:" not in body or "condition:" not in body:
            fail(f"{rule_id}: expected strings and condition sections")
        section = body.split("strings:", 1)[1].split("condition:", 1)[0]
        patterns = {}
        for pattern in pattern_line.finditer(section):
            pattern_id, literal = pattern.group(1), pattern.group(2)
            if pattern_id in patterns:
                fail(f"{rule_id}: duplicate pattern identifier {pattern_id}")
            patterns[pattern_id] = literal
        if not patterns:
            fail(f"{rule_id}: no supported ASCII string declarations found")
        parsed[rule_id] = dict(sorted(patterns.items()))
    if not parsed:
        fail("No YARA rules were found in the supplied source")
    return dict(sorted(parsed.items()))


def load_json_rows(results: Path):
    scans = {}
    for path in sorted(results.glob("batch-*.json")):
        payload = json.loads(path.read_text(encoding="utf8"))
        rows = payload.get("samples") if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            fail(f"{path.name}: expected samples array")
        for row in rows:
            if not isinstance(row, dict):
                fail(f"{path.name}: malformed scan row")
            sample_id = row.get("sample_id")
            if not isinstance(sample_id, str) or sample_id in scans:
                fail("Missing or duplicate scan sample_id")
            rules = row.get("yara_rule_ids")
            if not isinstance(rules, list) or any(not isinstance(x, str) or not x for x in rules):
                fail(f"{sample_id}: missing or invalid yara_rule_ids telemetry")
            if len(rules) != len(set(rules)):
                fail(f"{sample_id}: duplicate YARA rule identifier")
            if "yara_reason" not in row:
                fail(f"{sample_id}: missing yara_reason telemetry")
            reason = row["yara_reason"]
            if reason is not None and (not isinstance(reason, str) or not reason.strip()):
                fail(f"{sample_id}: invalid yara_reason telemetry")
            scans[sample_id] = row
    if not scans:
        fail("No scan batch JSON files found")
    return scans


def load_feature_rows(results: Path):
    features = {}
    expected_fields = {
        "sample_id", "apk_group_sha256", "android_app_commit", "android_api_level",
        "android_status", "android_vector", "android_reason"
    }
    for path in sorted(results.glob("android-groups-*.jsonl")):
        for line_number, line in enumerate(path.read_text(encoding="utf8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                fail(f"{path.name}:{line_number}: invalid JSON: {error}")
            if not isinstance(row, dict) or set(row) != expected_fields:
                fail(f"{path.name}:{line_number}: unexpected Android feature schema")
            sample_id = row.get("sample_id")
            if not isinstance(sample_id, str) or sample_id in features:
                fail("Missing or duplicate feature sample_id")
            features[sample_id] = row
    if not features:
        fail("No Android feature JSONL files found")
    return features


def validate_pattern_telemetry(sample_id, scan, rule_patterns):
    """Validate debug telemetry without accepting package/path/content data."""
    if "yara_rule_matches" not in scan or "yara_string_presence" not in scan:
        fail(f"{sample_id}: missing pattern/component telemetry")
    matches = scan["yara_rule_matches"]
    if not isinstance(matches, list):
        fail(f"{sample_id}: yara_rule_matches must be a list")
    observed, seen = set(), set()
    for item in matches:
        if not isinstance(item, dict) or set(item) != {
            "rule_id", "component_name", "matched_pattern_ids"
        }:
            fail(f"{sample_id}: malformed or privacy-unsafe YARA component match")
        rule_id, component, patterns = (
            item["rule_id"], item["component_name"], item["matched_pattern_ids"]
        )
        if rule_id not in rule_patterns:
            fail(f"{sample_id}: unknown matched rule identifier")
        if not isinstance(component, str) or not re.fullmatch(
            r"(?:AndroidManifest\.xml|classes(?:[0-9]+)?\.dex)", component
        ):
            fail(f"{sample_id}: unsafe or unsupported YARA component name")
        if not isinstance(patterns, list) or not patterns or any(
            not isinstance(value, str) or value not in rule_patterns[rule_id]
            for value in patterns
        ) or len(patterns) != len(set(patterns)):
            fail(f"{sample_id}: invalid matched pattern identifiers")
        key = (rule_id, component)
        if key in seen:
            fail(f"{sample_id}: duplicate rule/component telemetry")
        seen.add(key)
        observed.add(rule_id)
    if observed != set(scan.get("yara_rule_ids", [])):
        fail(f"{sample_id}: rule IDs do not match component-level telemetry")

    presence = scan["yara_string_presence"]
    if not isinstance(presence, dict):
        fail(f"{sample_id}: yara_string_presence must be an object")
    if scan.get("yara_state") == "NO_MATCH":
        if matches or set(presence) != set(rule_patterns):
            fail(f"{sample_id}: incomplete NO_MATCH pattern telemetry")
        for rule_id, patterns in rule_patterns.items():
            values = presence.get(rule_id)
            if not isinstance(values, dict) or set(values) != set(patterns):
                fail(f"{sample_id}: incomplete string-presence data for {rule_id}")
            if any(type(value) is not bool for value in values.values()):
                fail(f"{sample_id}: string-presence values must be booleans")
    elif presence:
        fail(f"{sample_id}: string probes are only valid for NO_MATCH samples")


def summarize_pattern_presence(scans, features, rule_patterns):
    """Summarize known literal presence from complete YARA hits and NO_MATCH probes."""
    complete_rows = [
        (sample_id, scan) for sample_id, scan in scans.items()
        if scan.get("yara_state") in ("MATCHES", "NO_MATCH")
    ]
    no_match_count = sum(scan.get("yara_state") == "NO_MATCH" for _, scan in complete_rows)
    by_label_status = {
        label: {"FEATURES": 0, "UNSCANNABLE": 0}
        for label in ("benign", "malicious")
    }
    per_rule = {}
    for rule_id, patterns in rule_patterns.items():
        details = {
            "complete_scan_samples": 0,
            "matched_samples": 0,
            "no_match_samples": 0,
            "unknown_due_to_other_rule_match_samples": 0,
            "benign_samples_with_indicators": [],
            "malicious_samples_with_indicators": [],
            "malicious_partial_indicator_samples": [],
            "malicious_all_indicators_present_but_rule_no_match": [],
            "strings": {}
        }
        for pattern_id in patterns:
            details["strings"][pattern_id] = {
                "benign_present_count": 0, "malicious_present_count": 0,
                "benign_absent_count": 0, "malicious_absent_count": 0,
                "benign_present_sample_ids": [], "malicious_present_sample_ids": [],
                "present_by_android_status": {
                    "FEATURES": {"benign": 0, "malicious": 0},
                    "UNSCANNABLE": {"benign": 0, "malicious": 0}
                }
            }
        per_rule[rule_id] = details

    for sample_id, scan in complete_rows:
        label = scan["label"]
        status = features[sample_id]["android_status"]
        by_label_status[label][status] += 1
        state = scan["yara_state"]
        matched_patterns = {}
        for match in scan["yara_rule_matches"]:
            matched_patterns.setdefault(match["rule_id"], set()).update(
                match["matched_pattern_ids"]
            )

        for rule_id, patterns in rule_patterns.items():
            details = per_rule[rule_id]
            if state == "MATCHES" and rule_id not in matched_patterns:
                # Another rule hit this APK, but this rule's individual indicators
                # were not probed. Keep this as unknown rather than false/absent.
                details["unknown_due_to_other_rule_match_samples"] += 1
                continue
            if state == "NO_MATCH":
                presence = scan["yara_string_presence"][rule_id]
                details["no_match_samples"] += 1
            else:
                # YARA-X reports pattern IDs which matched for this rule/component.
                observed = matched_patterns[rule_id]
                presence = {pattern_id: pattern_id in observed for pattern_id in patterns}
                details["matched_samples"] += 1
            details["complete_scan_samples"] += 1
            present = sorted(pattern for pattern, found in presence.items() if found)
            missing = sorted(pattern for pattern, found in presence.items() if not found)

            for pattern_id in patterns:
                stats = details["strings"][pattern_id]
                if presence[pattern_id]:
                    stats[label + "_present_count"] += 1
                    stats[label + "_present_sample_ids"].append(sample_id)
                    stats["present_by_android_status"][status][label] += 1
                else:
                    stats[label + "_absent_count"] += 1

            if present:
                item = {
                    "sample_id": sample_id,
                    "android_status": status,
                    "yara_state": state,
                    "present_pattern_ids": present,
                    "missing_pattern_ids": missing
                }
                details[label + "_samples_with_indicators"].append(item)
                if label == "malicious" and state == "NO_MATCH" and missing:
                    details["malicious_partial_indicator_samples"].append(item)
                if label == "malicious" and state == "NO_MATCH" and not missing:
                    details["malicious_all_indicators_present_but_rule_no_match"].append(item)

    for details in per_rule.values():
        for stats in details["strings"].values():
            stats["benign_present_sample_ids"].sort()
            stats["malicious_present_sample_ids"].sort()
    return {
        "scope": (
            "Per-rule counts include NO_MATCH APKs (explicit all-string probes) and MATCHES APKs "
            "where that specific rule fired (YARA-X matched pattern IDs). MATCHES APKs where a "
            "different rule fired are marked unknown for this rule, not absent. Partial-conjunction "
            "samples are NO_MATCH records only."
        ),
        "complete_scan_sample_count": len(complete_rows),
        "no_match_sample_count": no_match_count,
        "complete_samples_by_label_and_android_status": by_label_status,
        "per_rule": per_rule
    }

def analyse(results: Path, rules_source: Path):
    scans = load_json_rows(results)
    features = load_feature_rows(results)
    if set(scans) != set(features):
        fail("Scan JSON and Android feature JSONL sample inventories differ")

    rules_text = rules_source.read_text(encoding="utf8")
    rule_patterns = parse_rule_patterns(rules_text)
    rule_ids = sorted(rule_patterns)

    counts = {
        "benign": {
            "samples": 0, "fully_scanned": 0, "incomplete_yara": 0,
            "disabled": 0, "not_scanned": 0, "rule_match_samples": 0,
            "rule_miss_samples": 0, "partial_rule_hit_samples": 0,
            "features": 0, "feature_fully_scanned": 0,
            "feature_incomplete_yara": 0, "unscannable": 0,
            "rule_ids": set()
        },
        "malicious": {
            "samples": 0, "fully_scanned": 0, "incomplete_yara": 0,
            "disabled": 0, "not_scanned": 0, "rule_match_samples": 0,
            "rule_miss_samples": 0, "partial_rule_hit_samples": 0,
            "features": 0, "feature_fully_scanned": 0,
            "feature_incomplete_yara": 0, "unscannable": 0,
            "rule_ids": set()
        }
    }
    per_rule = {
        rule: {
            "benign_hits": 0, "benign_misses": 0, "benign_partial_hits": 0,
            "malicious_hits": 0, "malicious_misses": 0, "malicious_partial_hits": 0,
            "benign_sample_ids": [], "malicious_sample_ids": []
        } for rule in rule_ids
    }
    unscannable_reasons = {}
    incomplete_yara_reasons = {}
    benign_complete_fp_ids = set()
    benign_partial_fp_ids = set()

    for sample_id, scan in scans.items():
        label = scan.get("label")
        if label not in counts:
            fail(f"{sample_id}: unrecognized source label")
        state = scan.get("yara_state")
        yara_ids = scan["yara_rule_ids"]
        yara_reason = scan["yara_reason"]
        if state not in ("MATCHES", "NO_MATCH", "DISABLED", "NOT_SCANNED"):
            fail(f"{sample_id}: invalid YARA state")
        complete = state in ("MATCHES", "NO_MATCH")
        if complete and yara_reason is not None:
            fail(f"{sample_id}: complete YARA-X scans must have null yara_reason")
        if not complete and (not isinstance(yara_reason, str) or not yara_reason.strip()):
            fail(f"{sample_id}: incomplete YARA-X scans must include a non-empty yara_reason")
        if state == "DISABLED" and yara_ids:
            fail(f"{sample_id}: disabled YARA-X cannot report matched rules")
        unknown = set(yara_ids) - set(rule_ids)
        if unknown:
            fail(f"{sample_id}: unknown YARA rule identifiers {sorted(unknown)}")
        matched = set(yara_ids)
        if state == "MATCHES" and not matched:
            fail(f"{sample_id}: MATCHES state has no matched rule identifiers")
        if state == "NO_MATCH" and matched:
            fail(f"{sample_id}: NO_MATCH state contains rule identifiers")
        validate_pattern_telemetry(sample_id, scan, rule_patterns)

        values = counts[label]
        values["samples"] += 1
        if complete:
            values["fully_scanned"] += 1
        else:
            values["incomplete_yara"] += 1
            if state == "DISABLED":
                values["disabled"] += 1
            else:
                values["not_scanned"] += 1
            reason_key = f"{state}: {yara_reason.strip()}"
            incomplete_yara_reasons[reason_key] = incomplete_yara_reasons.get(reason_key, 0) + 1

        if matched:
            values["rule_match_samples"] += 1
            values["rule_ids"].update(matched)
            if not complete:
                values["partial_rule_hit_samples"] += 1
            if label == "benign":
                (benign_complete_fp_ids if complete else benign_partial_fp_ids).add(sample_id)
        elif complete:
            values["rule_miss_samples"] += 1

        # Rule-level counts cover all APKs scanned by YARA-X, including APKs
        # whose independent Drebin feature extraction is UNSCANNABLE.
        for rule in rule_ids:
            hit = rule in matched
            if complete:
                per_rule[rule][f"{label}_{'hits' if hit else 'misses'}"] += 1
            elif hit:
                per_rule[rule][f"{label}_partial_hits"] += 1
            if hit:
                per_rule[rule][f"{label}_sample_ids"].append(sample_id)

        feature = features[sample_id]
        status = feature.get("android_status")
        if status == "UNSCANNABLE":
            values["unscannable"] += 1
            reason = str(feature.get("android_reason") or "UNKNOWN")
            unscannable_reasons[reason] = unscannable_reasons.get(reason, 0) + 1
            continue
        if status != "FEATURES":
            fail(f"{sample_id}: unknown Android feature status")
        vector = feature.get("android_vector")
        if not isinstance(vector, list) or len(vector) != 215 or any(
            isinstance(bit, bool) or not isinstance(bit, int) or bit not in (0, 1)
            for bit in vector
        ):
            fail(f"{sample_id}: invalid 215-bit feature vector")
        if feature.get("android_reason") is not None:
            fail(f"{sample_id}: FEATURES row must have null android_reason")
        values["features"] += 1
        if complete:
            values["feature_fully_scanned"] += 1
        else:
            values["feature_incomplete_yara"] += 1

    for values in counts.values():
        values["rule_ids"] = sorted(values["rule_ids"])

    benign_features = counts["benign"]["features"]
    malicious_features = counts["malicious"]["features"]
    pattern_diagnostics = summarize_pattern_presence(scans, features, rule_patterns)
    output = {
        "status": "MEASURED",
        "total_scan_samples": len(scans),
        "benign_scan_samples": counts["benign"]["samples"],
        "malicious_scan_samples": counts["malicious"]["samples"],
        "benign_yara_fully_scanned": counts["benign"]["fully_scanned"],
        "malicious_yara_fully_scanned": counts["malicious"]["fully_scanned"],
        "benign_rule_match_samples": counts["benign"]["rule_match_samples"],
        "benign_rule_miss_samples": counts["benign"]["rule_miss_samples"],
        "malicious_rule_match_samples": counts["malicious"]["rule_match_samples"],
        "malicious_rule_miss_samples": counts["malicious"]["rule_miss_samples"],
        "benign_partial_rule_hit_samples": counts["benign"]["partial_rule_hit_samples"],
        "malicious_partial_rule_hit_samples": counts["malicious"]["partial_rule_hit_samples"],
        "features_samples": benign_features + malicious_features,
        "features_fully_scanned_by_yara": (
            counts["benign"]["feature_fully_scanned"] + counts["malicious"]["feature_fully_scanned"]
        ),
        "features_with_incomplete_yara": (
            counts["benign"]["feature_incomplete_yara"] + counts["malicious"]["feature_incomplete_yara"]
        ),
        "benign_features": benign_features,
        "malicious_features": malicious_features,
        "benign_yara_feature_fully_scanned": counts["benign"]["feature_fully_scanned"],
        "malicious_yara_feature_fully_scanned": counts["malicious"]["feature_fully_scanned"],
        "disabled_samples": counts["benign"]["disabled"] + counts["malicious"]["disabled"],
        "not_scanned_samples": counts["benign"]["not_scanned"] + counts["malicious"]["not_scanned"],
        "benign_yara_disabled": counts["benign"]["disabled"],
        "malicious_yara_disabled": counts["malicious"]["disabled"],
        "benign_yara_not_scanned": counts["benign"]["not_scanned"],
        "malicious_yara_not_scanned": counts["malicious"]["not_scanned"],
        "incomplete_yara_reasons": dict(sorted(incomplete_yara_reasons.items())),
        "benign_unscannable": counts["benign"]["unscannable"],
        "malicious_unscannable": counts["malicious"]["unscannable"],
        "unscannable_reasons": dict(sorted(unscannable_reasons.items())),
        "candidate_false_positive_count": len(benign_complete_fp_ids),
        "candidate_false_positive_sample_ids": sorted(benign_complete_fp_ids),
        "candidate_partial_false_positive_count": len(benign_partial_fp_ids),
        "candidate_partial_false_positive_sample_ids": sorted(benign_partial_fp_ids),
        "observed_rule_ids": sorted({
            rule for values in counts.values() for rule in values["rule_ids"]
        }),
        "per_rule": per_rule,
        "pattern_diagnostics": pattern_diagnostics,
        "rule_source_sha256": hashlib.sha256(rules_text.encode("utf8")).hexdigest(),
        "label_caveat": (
            "Benign/malicious groups use source-derived benchmark labels, not independently "
            "adjudicated ground truth. Benign YARA-X matches are candidate false positives and require review."
        )
    }
    return output


def require_sufficient_yara_coverage(output, minimum_fraction: float = 0.95,
                                     minimum_complete_samples: int = 100):
    """Reject incomplete/disabled YARA-X results rather than counting them as misses."""
    if not isinstance(minimum_fraction, (int, float)) or isinstance(minimum_fraction, bool) or not (
        0.0 < minimum_fraction <= 1.0
    ):
        fail("Minimum complete YARA-X fraction must be in (0, 1].")
    if isinstance(minimum_complete_samples, bool) or not isinstance(minimum_complete_samples, int) or minimum_complete_samples < 1:
        fail("Minimum complete YARA-X sample count must be a positive integer.")
    total = output.get("features_samples")
    complete = output.get("features_fully_scanned_by_yara")
    if isinstance(total, bool) or not isinstance(total, int) or total <= 0:
        fail("No eligible FEATURES samples are available for YARA-X coverage.")
    if isinstance(complete, bool) or not isinstance(complete, int) or not 0 <= complete <= total:
        fail("Invalid complete YARA-X FEATURES count.")
    disabled = output.get("disabled_samples")
    if isinstance(disabled, bool) or not isinstance(disabled, int) or disabled < 0:
        fail("Invalid YARA-X DISABLED sample count.")
    if disabled:
        fail(
            f"YARA-X runtime is DISABLED for {disabled} APK samples; "
            f"reasons={output.get('incomplete_yara_reasons', {})}. "
            "Check emulator ABI packaging and native initialization."
        )
    benign_complete = output.get("benign_yara_feature_fully_scanned")
    malicious_complete = output.get("malicious_yara_feature_fully_scanned")
    if isinstance(benign_complete, bool) or not isinstance(benign_complete, int) or benign_complete <= 0:
        fail("No benign FEATURES sample completed YARA-X scanning.")
    if isinstance(malicious_complete, bool) or not isinstance(malicious_complete, int) or malicious_complete <= 0:
        fail("No malicious FEATURES sample completed YARA-X scanning.")
    if complete < minimum_complete_samples:
        fail(
            f"YARA-X completed only {complete} FEATURES scans; "
            f"minimum required is {minimum_complete_samples}."
        )
    fraction = complete / total
    if fraction < minimum_fraction:
        fail(
            f"YARA-X coverage is incomplete: {complete}/{total} FEATURES samples "
            f"({fraction:.1%}); minimum required is {minimum_fraction:.1%}."
        )
    return fraction


def write_report(output, json_path: Path, markdown_path: Path):
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf8")
    lines = [
        "# SafeMobile YARA-X coverage",
        "",
        f"- Total APK scans: {output['total_scan_samples']}",
        f"- Benign APK scans: {output['benign_scan_samples']}",
        f"- Malicious APK scans: {output['malicious_scan_samples']}",
        f"- Benign complete YARA-X matches (candidate FPs): {output['candidate_false_positive_count']}",
        f"- Benign incomplete/partial YARA-X matches: {output['candidate_partial_false_positive_count']}",
        f"- FEATURES groups: {output['features_samples']}",
        f"- Benign FEATURES: {output['benign_features']}",
        f"- Malicious FEATURES: {output['malicious_features']}",
        f"- YARA-X fully scanned FEATURES: {output['features_fully_scanned_by_yara']}",
        f"- YARA-X incomplete FEATURES: {output['features_with_incomplete_yara']}",
        f"- YARA-X DISABLED scan samples: {output['disabled_samples']}",
        f"- YARA-X NOT_SCANNED samples: {output['not_scanned_samples']}",
        "",
        "## Incomplete YARA-X reasons",
        ""
    ]
    for reason, count in output["incomplete_yara_reasons"].items():
        lines.append(f"- {count}: {reason}")
    if not output["incomplete_yara_reasons"]:
        lines.append("- None")
    lines.extend([
        "",
        "| Rule | Malicious hits | Malicious misses | Malicious partial hits | Benign hits (candidate FPs) | Benign misses | Benign partial hits |",
        "|---|---:|---:|---:|---:|---:|---:|"
    ])
    for rule, values in sorted(output["per_rule"].items()):
        lines.append(
            f"| {rule} | {values['malicious_hits']} | {values['malicious_misses']} | "
            f"{values['malicious_partial_hits']} | {values['benign_hits']} | "
            f"{values['benign_misses']} | {values['benign_partial_hits']} |"
        )
    diagnostics = output["pattern_diagnostics"]
    lines.extend(["", "## Individual string presence across complete scans", "",
                  diagnostics["scope"], "",
                  f"- Complete samples summarized: {diagnostics['complete_scan_sample_count']}",
                  f"- NO_MATCH samples with explicit string probes: {diagnostics['no_match_sample_count']}", ""])
    for label, statuses in diagnostics["complete_samples_by_label_and_android_status"].items():
        lines.append(f"- {label}: FEATURES={statuses['FEATURES']}, UNSCANNABLE={statuses['UNSCANNABLE']}")
    for rule, details in sorted(diagnostics["per_rule"].items()):
        lines.extend(["", f"### {rule}", "",
                      "| Pattern | Benign present | Benign absent | Malicious present | Malicious absent |",
                      "|---|---:|---:|---:|---:|"])
        lines.append(
            f"- Known scans for this rule: {details['complete_scan_samples']}; "
            f"rule matches: {details['matched_samples']}; NO_MATCH probes: {details['no_match_samples']}; "
            f"unknown because another rule matched: {details['unknown_due_to_other_rule_match_samples']}"
        )
        for pattern_id, stats in sorted(details["strings"].items()):
            lines.append(f"| {pattern_id} | {stats['benign_present_count']} | {stats['benign_absent_count']} | "
                         f"{stats['malicious_present_count']} | {stats['malicious_absent_count']} |")
        for heading, key in (
            ("Benign samples with individual indicators", "benign_samples_with_indicators"),
            ("Malicious samples with individual indicators but NO_MATCH", "malicious_samples_with_indicators"),
            ("Malicious partial-indicator samples", "malicious_partial_indicator_samples"),
            ("All indicators present but rule still NO_MATCH (review anomalies)",
             "malicious_all_indicators_present_but_rule_no_match")
        ):
            lines.extend(["", f"**{heading}:**"])
            if details[key]:
                for item in details[key]:
                    lines.append(f"- {item['sample_id']} ({item['android_status']}): "
                                 f"present={','.join(item['present_pattern_ids'])}; "
                                 f"missing={','.join(item['missing_pattern_ids'])}")
            else:
                lines.append("- None")
    lines.extend(["", "## Label caveat", "", output["label_caveat"], ""])
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text("\n".join(lines), encoding="utf8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--rules-source", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    parser.add_argument("--minimum-complete-yara-fraction", type=float, default=0.95)
    parser.add_argument("--minimum-complete-yara-samples", type=int, default=100)
    args = parser.parse_args()
    try:
        result = analyse(args.results, args.rules_source)
        # Preserve diagnostic output even if the publication gate rejects incomplete YARA-X runs.
        write_report(result, args.output_json, args.output_markdown)
        completion = require_sufficient_yara_coverage(
            result, args.minimum_complete_yara_fraction, args.minimum_complete_yara_samples
        )
        print(f"YARA-X completion: {result['features_fully_scanned_by_yara']}/{result['features_samples']} FEATURES ({completion:.1%})")
        print(
            f"YARA coverage measured: {result['malicious_features']} malicious FEATURES, "
            f"{result['candidate_false_positive_count']} benign candidate false positives across all APK scans"
        )
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
        sys.exit("YARA coverage report cannot be published: " + str(error))


if __name__ == "__main__":
    main()
