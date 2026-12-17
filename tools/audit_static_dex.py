#!/usr/bin/env python3
"""Private, static-only DEX evidence audit. Never executes or installs APK code.

This tool is intentionally outside the Android application source sets. It reads
only caller-supplied local APKs and metadata; it has no sample-download code.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import itertools
import json
import math
import multiprocessing
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import time
import zipfile
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

EXPECTED_PARSER_VERSION = "4.1.4"
EXPECTED_SAMPLES_PER_CLASS = 30
EXPECTED_TOTAL = 60
LABELS = ("malicious", "benign")
OUTPUT_FILES = (
    "run_manifest.json", "input_validation.csv", "per_sample_audit.jsonl",
    "indicator_occurrences.jsonl", "indicator_prevalence.csv",
    "benign_control_comparison.csv", "candidate_patterns.json",
    "audit_failures.csv", "A30_AUDIT_REPORT.md",
)
RECOVERY_FIELDS = {
    "sample_id", "label", "source_url", "expected_sha256", "observed_sha256",
    "byte_size", "retrieved_at_utc", "http_status", "verification_result",
    "local_path", "error_code",
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
INVOKE_RE = re.compile(r"(L[^;\s,]+;)->([^\s(,]+)\(([^)]*)\)(\S+)?")
URL_RE = re.compile(r"(?i)\b(?:https?|wss?)://[^\s\"'<>]+")
DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|app|dev|xyz|top|site|cloud|online|tech|me|co|uk|de|in)\b")
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
HEX_RE = re.compile(r"(?i)\b[0-9a-f]{40,}\b")
SENSITIVE_API_RE = re.compile(
    r"(?:android/(?:accessibilityservice|view/windowmanager|telephony|"
    r"app/notification|content/clipboard|hardware/camera2|media/ projection)|"
    r"java/lang/reflect|dalvik/system/.*classloader|"
    r"java/lang/(?:runtime|processbuilder)|java/net/|javax/net/|"
    r"javax/crypto/|java/security/|android/content/pm/packageinstaller)",
    re.I,
)
REFLECTION_RE = re.compile(r"(?:Class;->forName|ClassLoader;->loadClass|"
                            r"getDeclaredMethod|getDeclaredField|Method;->invoke|"
                            r"Field;->set|DexClassLoader|PathClassLoader|"
                            r"InMemoryDexClassLoader|loadLibrary|Runtime;->exec|"
                            r"ProcessBuilder)", re.I)
NETWORK_API_RE = re.compile(r"(?:java/net/|okhttp|retrofit|websocket|"
                            r"URLConnection|HttpURLConnection|Socket;->|"
                            r"DatagramSocket|WebView;->loadUrl)", re.I)
CRYPTO_API_RE = re.compile(r"(?:javax/crypto|java/security/MessageDigest|"
                           r"KeyStore;->|TrustManager|SSLContext|"
                           r"SecretKeySpec|Cipher;->|Mac;->)", re.I)
OBFUSCATED_CLASS_RE = re.compile(r"^L(?:[a-z]/){1,5}[a-zA-Z0-9]{1,2};$")
OBFUSCATED_METHOD_RE = re.compile(r"^[a-zA-Z_$][a-zA-Z0-9_$]{0,1}$")
INTERESTING_STRING_RE = re.compile(
    r"(?i)(?:accessibility|overlay|sms|telephony|notification|"
    r"device.?admin|dexclassloader|classloader|reflection|"
    r"cipher|keystore|trustmanager|websocket|socket|http|"
    r"base64|xor|decrypt|encrypt|payload|config|command|"
    r"screen.?capture|keylog|clipboard|authenticator|totp)"
)

@dataclass(frozen=True)
class AuditLimits:
    max_apk_bytes: int = 100 * 1024 * 1024
    max_expanded_zip_bytes: int = 300 * 1024 * 1024
    max_dex_count: int = 16
    max_dex_entry_bytes: int = 32 * 1024 * 1024
    max_total_dex_bytes: int = 128 * 1024 * 1024
    max_strings_per_dex: int = 250_000
    max_strings_per_apk: int = 1_000_000
    max_method_references: int = 300_000
    max_class_type_references: int = 500_000
    max_compression_ratio: float = 100.0
    wall_seconds_per_apk: int = 120
    memory_bytes_per_apk: int = 2 * 1024 * 1024 * 1024
    max_cpu_cores: int = 2
    max_occurrences_per_apk: int = 50_000

DEFAULT_LIMITS = AuditLimits()

class InputContractError(Exception):
    pass

class AuditLimitError(Exception):
    def __init__(self, limit_name: str, maximum: Any, observed: Any, stage: str):
        super().__init__(f"{limit_name} exceeded at {stage}: observed={observed}, maximum={maximum}")
        self.limit_name = limit_name
        self.maximum = maximum
        self.observed = observed
        self.stage = stage

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def _field(row: dict[str, Any], *names: str, default: str = "") -> str:
    for name in names:
        value = row.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return default

def _load_csv(path: Path, required: set[str] | None = None) -> list[dict[str, str]]:
    if not path.is_file():
        raise InputContractError(f"Required CSV is missing: {path}")
    with path.open("r", newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        fields = set(reader.fieldnames or [])
        if required and not required.issubset(fields):
            raise InputContractError(f"{path.name} missing fields: {sorted(required - fields)}")
        return [dict(row) for row in reader]

def _load_plan(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        raise InputContractError(f"Required plan JSON is missing: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    samples = payload.get("samples") if isinstance(payload, dict) else None
    if not isinstance(samples, list):
        raise InputContractError("plan.json must contain a samples array")
    result: dict[str, dict[str, Any]] = {}
    for item in samples:
        if not isinstance(item, dict):
            continue
        sid = _field(item, "sample_id", "id")
        if sid:
            if sid in result:
                raise InputContractError(f"Duplicate sample_id in plan.json: {sid}")
            result[sid] = item
    return result

def _relative_expected_path(label: str, sample_id: str) -> str:
    return f"apks/{label}/{sample_id}.apk"

def preflight_inputs(apk_root: Path, selected_csv: Path, plan_json: Path,
                     recovery_log: Path, limits: AuditLimits = DEFAULT_LIMITS
                     ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate the full 30+30 cohort before starting any parser process."""
    raw_root = Path(apk_root)
    if raw_root.is_symlink():
        raise InputContractError("apk-root must not be a symlink")
    apk_root = raw_root.resolve()
    if not apk_root.is_dir():
        raise InputContractError("apk-root must be an existing directory")
    samples_root = apk_root if apk_root.name.lower() == "apks" else apk_root / "apks"
    if not samples_root.is_dir():
        raise InputContractError("apk-root must contain apks/malicious and apks/benign, or be the apks directory itself")
    selected = _load_csv(selected_csv)
    recovery = _load_csv(recovery_log, RECOVERY_FIELDS)
    plan = _load_plan(plan_json)
    by_id: dict[str, dict[str, str]] = {}
    for row in recovery:
        sid = _field(row, "sample_id")
        if not sid or sid in by_id:
            raise InputContractError(f"Missing or duplicate sample_id in recovery_log.csv: {sid!r}")
        by_id[sid] = row
    selected_ids = [_field(row, "sample_id") for row in selected]
    if len(selected) != EXPECTED_TOTAL or any(not sid for sid in selected_ids):
        raise InputContractError(f"Selected CSV must contain exactly {EXPECTED_TOTAL} non-empty sample records")
    if len(set(selected_ids)) != len(selected_ids):
        raise InputContractError("Selected CSV contains duplicate sample IDs")
    counts = Counter(_field(row, "label").lower() for row in selected)
    if counts != Counter({"malicious": EXPECTED_SAMPLES_PER_CLASS, "benign": EXPECTED_SAMPLES_PER_CLASS}):
        raise InputContractError(f"Selected CSV must contain 30 malicious and 30 benign rows; got {dict(counts)}")
    if set(selected_ids) - set(plan):
        raise InputContractError(f"Selected sample IDs missing from plan.json: {sorted(set(selected_ids) - set(plan))}")
    unexpected_recovery_ids = set(by_id) - set(selected_ids)
    if unexpected_recovery_ids:
        raise InputContractError(f"Recovery log contains unselected sample IDs: {sorted(unexpected_recovery_ids)}")
    validation: list[dict[str, Any]] = []
    sample_meta: dict[str, Any] = {}
    for row in selected:
        sid = _field(row, "sample_id")
        label = _field(row, "label").lower()
        errors: list[str] = []
        status = "VERIFIED"
        if label not in LABELS:
            errors.append("INVALID_LABEL")
            status = "INPUT_UNAVAILABLE"
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", sid):
            errors.append("UNSAFE_SAMPLE_ID")
            status = "INPUT_UNAVAILABLE"
        plan_row = plan[sid]
        log_row = by_id[sid]
        plan_label = _field(plan_row, "label").lower()
        if plan_label != label:
            errors.append("SELECTED_PLAN_LABEL_MISMATCH")
            status = "INPUT_UNAVAILABLE"
        if _field(row, "android_status").upper() != "FEATURES":
            errors.append("SELECTED_SAMPLE_NOT_FEATURES")
            status = "INPUT_UNAVAILABLE"
        group_sha = _field(row, "apk_group_sha256").lower()
        if not SHA256_RE.fullmatch(group_sha):
            errors.append("INVALID_APK_GROUP_SHA256")
            status = "INPUT_UNAVAILABLE"
        try:
            shard_number = int(_field(row, "shard"))
            if shard_number not in range(10):
                raise ValueError
        except ValueError:
            errors.append("INVALID_SHARD_NUMBER")
            status = "INPUT_UNAVAILABLE"
        expected = _field(plan_row, "sha256", "apk_sha256").lower()
        selected_expected = _field(row, "apk_sha256", "expected_sha256", "sha256").lower()
        url = _field(plan_row, "url", "apk_url", "download_url")
        selected_url = _field(row, "apk_url", "source_url", "url")
        if not SHA256_RE.fullmatch(expected):
            errors.append("INVALID_PLAN_SHA256")
            status = "INPUT_UNAVAILABLE"
        if selected_expected and selected_expected != expected:
            errors.append("SELECTED_PLAN_SHA256_MISMATCH")
            status = "INPUT_HASH_MISMATCH"
        if selected_url and url and selected_url != url:
            errors.append("SELECTED_PLAN_URL_MISMATCH")
            status = "INPUT_UNAVAILABLE"
        log_expected = _field(log_row, "expected_sha256").lower()
        if log_expected != expected:
            errors.append("RECOVERY_EXPECTED_SHA256_MISMATCH")
            status = "INPUT_HASH_MISMATCH"
        if _field(log_row, "label").lower() != label:
            errors.append("RECOVERY_LABEL_MISMATCH")
            status = "INPUT_UNAVAILABLE"
        if _field(log_row, "source_url") != url:
            errors.append("RECOVERY_SOURCE_URL_MISMATCH")
            status = "INPUT_UNAVAILABLE"
        if _field(log_row, "verification_result").upper() != "VERIFIED":
            errors.append("RECOVERY_NOT_VERIFIED")
            status = "INPUT_UNAVAILABLE"
        observed_log = _field(log_row, "observed_sha256").lower()
        if observed_log != expected:
            errors.append("RECOVERY_OBSERVED_SHA256_MISMATCH")
            status = "INPUT_HASH_MISMATCH"
        try:
            http_status = int(_field(log_row, "http_status"))
        except ValueError:
            http_status = 0
        if http_status != 200:
            errors.append("RECOVERY_HTTP_STATUS_NOT_200")
            status = "INPUT_UNAVAILABLE"
        relative_path = _field(row, "local_path") or _field(log_row, "local_path") or _relative_expected_path(label, sid)
        rel = Path(relative_path)
        if rel.is_absolute() or ".." in rel.parts:
            errors.append("UNSAFE_LOCAL_PATH")
            status = "INPUT_UNAVAILABLE"
            path = apk_root / "__invalid_path__"
        else:
            # Canonical contract is apks/<label>/<sample_id>.apk relative to the
            # supplied apk-root. Accept a recovery-log path only if it is exact.
            canonical = Path(_relative_expected_path(label, sid))
            if rel.as_posix() not in (canonical.as_posix(), f"{label}/{sid}.apk"):
                errors.append("FILENAME_OR_CLASS_DIRECTORY_MISMATCH")
                status = "INPUT_UNAVAILABLE"
            path = samples_root / label / f"{sid}.apk"
        class_dir = samples_root / label
        if class_dir.is_symlink():
            errors.append("APK_CLASS_DIRECTORY_IS_SYMLINK")
            status = "INPUT_UNAVAILABLE"
        if not path.is_file() or path.is_symlink() or class_dir.is_symlink():
            errors.append("APK_FILE_MISSING_OR_SYMLINK")
            status = "INPUT_UNAVAILABLE"
            actual_hash = ""
            byte_size = 0
        else:
            byte_size = path.stat().st_size
            actual_hash = sha256_file(path)
            if actual_hash != expected:
                errors.append("INPUT_HASH_MISMATCH")
                status = "INPUT_HASH_MISMATCH"
            if byte_size <= 0:
                errors.append("APK_EMPTY")
                status = "INPUT_UNAVAILABLE"
            if byte_size > limits.max_apk_bytes:
                errors.append(f"APK_SIZE_LIMIT:{byte_size}>{limits.max_apk_bytes}")
                status = "AUDIT_LIMIT_EXCEEDED"
        try:
            logged_size = int(_field(log_row, "byte_size"))
        except ValueError:
            logged_size = -1
        if byte_size and logged_size != byte_size:
            errors.append("RECOVERY_BYTE_SIZE_MISMATCH")
            status = "INPUT_UNAVAILABLE"
        if logged_size > 0 and logged_size > limits.max_apk_bytes:
            errors.append("RECOVERY_LOGGED_SIZE_EXCEEDS_LIMIT")
            status = "AUDIT_LIMIT_EXCEEDED"
        record = {
            "sample_id": sid, "label": label, "status": status,
            "apk_path": str(path), "relative_path": _relative_expected_path(label, sid),
            "expected_sha256": expected, "observed_sha256": actual_hash,
            "byte_size": byte_size, "source_url": url,
            "apk_group_sha256": _field(row, "apk_group_sha256"),
            "shard": _field(row, "shard"), "android_status": _field(row, "android_status"),
            "errors": errors,
        }
        validation.append(record)
        sample_meta[sid] = {
            "family": _field(plan_row, "family", "malware_family", "family_name"),
            "source": _field(plan_row, "source", "source_name", "feed"),
        }
    summary = {
        "selected_count": len(selected), "label_counts": dict(counts),
        "unique_ids": len(set(selected_ids)), "plan_samples": len(plan),
        "recovery_rows": len(recovery),
        "eligible": sum(r["status"] == "VERIFIED" for r in validation),
        "rejected": sum(r["status"] != "VERIFIED" for r in validation),
    }
    return validation, {"summary": summary, "sample_meta": sample_meta}

def inspect_zip_limits(path: Path, limits: AuditLimits = DEFAULT_LIMITS) -> dict[str, Any]:
    if path.stat().st_size > limits.max_apk_bytes:
        raise AuditLimitError("max_apk_bytes", limits.max_apk_bytes, path.stat().st_size, "input")
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            total_expanded = sum(item.file_size for item in infos)
            if total_expanded > limits.max_expanded_zip_bytes:
                raise AuditLimitError("max_expanded_zip_bytes", limits.max_expanded_zip_bytes,
                                      total_expanded, "zip-preflight")
            for item in infos:
                if item.file_size and item.compress_size == 0:
                    raise AuditLimitError("max_compression_ratio", limits.max_compression_ratio,
                                          "infinite", "zip-preflight")
                if item.compress_size:
                    ratio = item.file_size / item.compress_size
                    if ratio > limits.max_compression_ratio:
                        raise AuditLimitError("max_compression_ratio", limits.max_compression_ratio,
                                              round(ratio, 2), f"zip-entry:{item.filename}")
            dex_infos = [item for item in infos if re.fullmatch(r"classes(?:[2-9][0-9]*)?\.dex", item.filename)]
            if len(dex_infos) > limits.max_dex_count:
                raise AuditLimitError("max_dex_count", limits.max_dex_count, len(dex_infos), "zip-preflight")
            total_dex = sum(item.file_size for item in dex_infos)
            if total_dex > limits.max_total_dex_bytes:
                raise AuditLimitError("max_total_dex_bytes", limits.max_total_dex_bytes,
                                      total_dex, "zip-preflight")
            for item in dex_infos:
                if item.file_size > limits.max_dex_entry_bytes:
                    raise AuditLimitError("max_dex_entry_bytes", limits.max_dex_entry_bytes,
                                          item.file_size, f"zip-entry:{item.filename}")
            if not dex_infos:
                raise ValueError("APK contains no classes*.dex entries")
            return {
                "zip_entries": len(infos), "expanded_zip_bytes": total_expanded,
                "dex_entries": [x.filename for x in dex_infos],
                "dex_count": len(dex_infos), "total_dex_bytes": total_dex,
            }
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid APK ZIP container: {exc}") from exc

def _norm_class(value: str) -> str:
    return str(value).replace("/", ".").removeprefix("L").removesuffix(";")

def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())

def _indicator(occurrences: list[dict[str, Any]], seen: set[tuple[str, str]],
               sample_id: str, label: str, kind: str, value: str, dex_entry: str = "",
               class_name: str = "", method_name: str = "", evidence: str = "",
               origin: str = "") -> None:
    value = str(value).strip()
    if not value:
        return
    key = (kind, value)
    if key in seen:
        return
    seen.add(key)
    occurrences.append({
        "sample_id": sample_id, "label": label, "indicator_type": kind,
        "indicator_value": value[:1024], "indicator_id": f"{kind}::{value[:1024]}",
        "dex_entry": dex_entry, "class_name": class_name, "method_name": method_name,
        "evidence": evidence[:512], "origin": origin,
    })

def _parse_static_apk(path: str, sample_id: str, label: str,
                      limits_dict: dict[str, Any]) -> dict[str, Any]:
    """Child-process parser. All imports are local; no code is loaded or executed."""
    limits = AuditLimits(**limits_dict)
    from androguard.misc import AnalyzeAPK
    from loguru import logger
    logger.remove()
    logger.add(sys.stderr, level="ERROR")
    apk, dexes, _analysis = AnalyzeAPK(path)
    if not apk.is_valid_APK() or not dexes:
        raise ValueError("Androguard rejected APK or returned no DEX objects")
    occurrences: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    permissions = sorted(set(apk.get_permissions() or []))
    components: dict[str, list[str]] = {}
    for kind, getter in (
        ("activity", apk.get_activities), ("service", apk.get_services),
        ("receiver", apk.get_receivers), ("provider", apk.get_providers),
    ):
        try:
            components[kind] = sorted(set(getter() or []))
        except Exception:
            components[kind] = []
        for component in components[kind]:
            _indicator(occurrences, seen, sample_id, label, "MANIFEST_COMPONENT",
                       f"{kind}:{component}", evidence=component, origin="AndroidManifest.xml")
    for permission in permissions:
        _indicator(occurrences, seen, sample_id, label, "PERMISSION",
                   permission, evidence=permission, origin="AndroidManifest.xml")
    actions: set[str] = set()
    for kind, names in (("activity", apk.get_activities()), ("service", apk.get_services()),
                        ("receiver", apk.get_receivers())):
        for component in names or []:
            try:
                filters = apk.get_intent_filters(kind, component) or {}
                actions.update(filters.get("action", []) or [])
            except Exception:
                continue
    for action in sorted(actions):
        _indicator(occurrences, seen, sample_id, label, "INTENT_ACTION",
                   action, evidence=action, origin="AndroidManifest.xml")

    dex_summaries = []
    string_total = method_ref_total = type_ref_total = 0
    for dex_index, dex in enumerate(dexes, start=1):
        dex_name = "classes.dex" if dex_index == 1 else f"classes{dex_index}.dex"
        strings = list(dex.get_strings())
        if len(strings) > limits.max_strings_per_dex:
            raise AuditLimitError("max_strings_per_dex", limits.max_strings_per_dex,
                                  len(strings), dex_name)
        string_total += len(strings)
        if string_total > limits.max_strings_per_apk:
            raise AuditLimitError("max_strings_per_apk", limits.max_strings_per_apk,
                                  string_total, dex_name)
        method_refs = sum(1 for _ in dex.get_methods())
        method_ref_total += method_refs
        if method_ref_total > limits.max_method_references:
            raise AuditLimitError("max_method_references", limits.max_method_references,
                                  method_ref_total, dex_name)
        type_refs = sum(1 for _ in dex.get_types())
        type_ref_total += type_refs
        if type_ref_total > limits.max_class_type_references:
            raise AuditLimitError("max_class_type_references", limits.max_class_type_references,
                                  type_ref_total, dex_name)
        classes = dex.get_classes()
        for class_def in classes:
            class_name = _norm_class(class_def.get_name())
            if OBFUSCATED_CLASS_RE.fullmatch(class_def.get_name()):
                _indicator(occurrences, seen, sample_id, label, "OBFUSCATED_CLASS",
                           class_name, dex_name, class_name, evidence=class_def.get_name(),
                           origin="DEX class definition")
            for method in class_def.get_methods():
                method_name = method.get_name()
                method_context = f"{class_name}->{method_name}{method.get_descriptor()}"
                if OBFUSCATED_METHOD_RE.fullmatch(method_name) and method_name not in ("a", "b"):
                    _indicator(occurrences, seen, sample_id, label, "OBFUSCATED_METHOD",
                               method_name, dex_name, class_name, method_name,
                               evidence=method_context, origin="DEX method definition")
                try:
                    instructions = method.get_instructions()
                except Exception:
                    instructions = []
                for instruction in instructions:
                    op_name = instruction.get_name()
                    out = instruction.get_output() or ""
                    if op_name.startswith("invoke-"):
                        match = INVOKE_RE.search(out)
                        if match:
                            owner, invoked, proto, ret = match.groups()
                            api_value = f"{owner}->{invoked}({proto}){ret or ''}"
                            context = method_context
                            if SENSITIVE_API_RE.search(owner) or SENSITIVE_API_RE.search(api_value):
                                _indicator(occurrences, seen, sample_id, label, "API_CALL",
                                           api_value, dex_name, class_name, method_name,
                                           context, "DEX invoke instruction")
                            if REFLECTION_RE.search(api_value):
                                _indicator(occurrences, seen, sample_id, label,
                                           "REFLECTION_DYNAMIC_LOADING", api_value,
                                           dex_name, class_name, method_name, context,
                                           "DEX invoke instruction")
                            if NETWORK_API_RE.search(api_value):
                                _indicator(occurrences, seen, sample_id, label, "NETWORK_API",
                                           api_value, dex_name, class_name, method_name,
                                           context, "DEX invoke instruction")
                            if CRYPTO_API_RE.search(api_value):
                                _indicator(occurrences, seen, sample_id, label, "CRYPTO_API",
                                           api_value, dex_name, class_name, method_name,
                                           context, "DEX invoke instruction")
                    if op_name.startswith("const-string"):
                        for match in re.finditer(r'"([^"\\]{4,})"', out):
                            literal = match.group(1)
                            _collect_string(occurrences, seen, sample_id, label, literal,
                                            dex_name, class_name, method_name, method_context,
                                            limits)
        for literal in strings:
            _collect_string(occurrences, seen, sample_id, label, str(literal),
                            dex_name, "", "", "", limits)
            if len(occurrences) > limits.max_occurrences_per_apk:
                raise AuditLimitError("max_occurrences_per_apk", limits.max_occurrences_per_apk,
                                      len(occurrences), dex_name)
        dex_summaries.append({"dex_entry": dex_name, "string_count": len(strings),
                              "method_reference_count": method_refs, "type_reference_count": type_refs,
                              "class_count": len(classes)})
    if len(occurrences) > limits.max_occurrences_per_apk:
        raise AuditLimitError("max_occurrences_per_apk", limits.max_occurrences_per_apk,
                              len(occurrences), "indicator-collection")
    return {
        "permissions": permissions, "components": components,
        "intent_actions": sorted(actions), "dex": dex_summaries,
        "string_count": string_total, "method_reference_count": method_ref_total,
        "class_type_reference_count": type_ref_total,
        "occurrences": occurrences,
    }

def _collect_string(occurrences: list[dict[str, Any]], seen: set[tuple[str, str]],
                    sample_id: str, label: str, literal: str, dex_name: str,
                    class_name: str, method_name: str, method_context: str,
                    limits: AuditLimits) -> None:
    value = literal.strip()
    if len(value) < 4:
        return
    context = method_context
    for match in URL_RE.findall(value):
        _indicator(occurrences, seen, sample_id, label, "NETWORK_ENDPOINT",
                   match.rstrip(".,;)]}"), dex_name, class_name, method_name,
                   context or value, "DEX string / const-string")
    for match in DOMAIN_RE.findall(value):
        _indicator(occurrences, seen, sample_id, label, "NETWORK_DOMAIN",
                   match.lower(), dex_name, class_name, method_name,
                   context or value, "DEX string / const-string")
    for match in IP_RE.findall(value):
        _indicator(occurrences, seen, sample_id, label, "NETWORK_IP",
                   match, dex_name, class_name, method_name,
                   context or value, "DEX string / const-string")
    if INTERESTING_STRING_RE.search(value):
        _indicator(occurrences, seen, sample_id, label, "SUSPICIOUS_STRING",
                   value[:1024], dex_name, class_name, method_name,
                   context or value, "DEX string / const-string")
    if BASE64_RE.search(value):
        _indicator(occurrences, seen, sample_id, label, "ENCODED_STRING_BASE64",
                   value[:256], dex_name, class_name, method_name,
                   context or "high-length base64-like literal", "DEX string")
    if HEX_RE.search(value):
        _indicator(occurrences, seen, sample_id, label, "ENCODED_STRING_HEX",
                   value[:256], dex_name, class_name, method_name,
                   context or "long hex-like literal", "DEX string")
    if len(value) >= 24 and _entropy(value) >= 4.2 and not value.startswith(("http://", "https://")):
        _indicator(occurrences, seen, sample_id, label, "HIGH_ENTROPY_STRING",
                   value[:256], dex_name, class_name, method_name,
                   context or f"length={len(value)} entropy={_entropy(value):.2f}",
                   "DEX string")

def _worker_entry(pipe: Any, apk_path: str, sample_id: str, label: str,
                  limits_dict: dict[str, Any]) -> None:
    try:
        if os.name != "nt":
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_CPU, (limits_dict["wall_seconds_per_apk"],
                                                          limits_dict["wall_seconds_per_apk"] + 1))
                resource.setrlimit(resource.RLIMIT_AS, (limits_dict["memory_bytes_per_apk"],
                                                         limits_dict["memory_bytes_per_apk"]))
            except (ImportError, ValueError, OSError):
                pass
        payload = _parse_static_apk(apk_path, sample_id, label, limits_dict)
        pipe.send({"status": "COMPLETE", "payload": payload})
    except AuditLimitError as exc:
        pipe.send({"status": "AUDIT_LIMIT_EXCEEDED", "error": {
            "limit_name": exc.limit_name, "maximum": exc.maximum,
            "observed": exc.observed, "stage": exc.stage, "message": str(exc)}})
    except BaseException as exc:
        pipe.send({"status": "PARSER_ERROR", "error": {
            "exception_type": type(exc).__name__, "message": str(exc)[:1000],
            "stage": "androguard-static-parse"}})
    finally:
        pipe.close()

def parse_one_isolated(record: dict[str, Any], limits: AuditLimits) -> dict[str, Any]:
    # Exactly one child process at a time; process-level timeout and memory kill
    # prevent a malformed archive from stalling or exhausting the parent runner.
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_worker_entry, args=(
        child, record["apk_path"], record["sample_id"], record["label"], asdict(limits)))
    process.start()
    child.close()
    started = time.monotonic()
    result: dict[str, Any] | None = None
    memory_error: dict[str, Any] | None = None
    try:
        import psutil
        monitor = psutil.Process(process.pid)
        allowed_cpus = monitor.cpu_affinity()
        monitor.cpu_affinity(allowed_cpus[:limits.max_cpu_cores])
    except Exception as exc:
        process.terminate()
        process.join()
        parent.close()
        return {"status": "PARSER_ERROR", "error": {
            "exception_type": type(exc).__name__,
            "message": "psutil is required for the 2 GiB process memory limit",
            "stage": "resource-monitor"}}
    while process.is_alive():
        elapsed = time.monotonic() - started
        if elapsed > limits.wall_seconds_per_apk:
            process.terminate()
            process.join()
            result = {"status": "AUDIT_LIMIT_EXCEEDED", "error": {
                "limit_name": "wall_seconds_per_apk",
                "maximum": limits.wall_seconds_per_apk,
                "observed": round(elapsed, 2), "stage": "process-watchdog"}}
            break
        try:
            rss = monitor.memory_info().rss
            if rss > limits.memory_bytes_per_apk:
                process.terminate()
                process.join()
                result = {"status": "AUDIT_LIMIT_EXCEEDED", "error": {
                    "limit_name": "memory_bytes_per_apk",
                    "maximum": limits.memory_bytes_per_apk,
                    "observed": rss, "stage": "process-watchdog"}}
                break
        except Exception:
            pass
        if parent.poll(0.1):
            result = parent.recv()
            break
        time.sleep(0.05)
    process.join(timeout=1)
    if result is None and parent.poll():
        result = parent.recv()
    if result is None:
        result = {"status": "PARSER_ERROR", "error": {
            "exception_type": "WorkerExit",
            "message": f"Parser worker exited with code {process.exitcode} without a result",
            "stage": "process-supervision"}}
    parent.close()
    return result

def _write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(row.get(key), sort_keys=True) if isinstance(row.get(key), (dict, list)) else row.get(key, "")
                             for key in fields})

def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")

def _empty_outputs(output: Path, manifest: dict[str, Any],
                   validation: list[dict[str, Any]], samples: list[dict[str, Any]],
                   failures: list[dict[str, Any]], report: str) -> None:
    output.mkdir(parents=True, exist_ok=True)
    (output / "run_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write_csv(output / "input_validation.csv", validation, [
        "sample_id", "label", "status", "relative_path", "expected_sha256",
        "observed_sha256", "byte_size", "source_url", "apk_group_sha256",
        "shard", "android_status", "errors"])
    _write_jsonl(output / "per_sample_audit.jsonl", samples)
    _write_jsonl(output / "indicator_occurrences.jsonl", [])
    _write_csv(output / "indicator_prevalence.csv", [], [
        "indicator_id", "indicator_type", "indicator_value", "malicious_samples",
        "malicious_denominator", "malicious_prevalence", "benign_samples",
        "benign_denominator", "benign_prevalence", "risk_difference"])
    _write_csv(output / "benign_control_comparison.csv", [], [
        "indicator_id", "indicator_type", "indicator_value", "malicious_samples",
        "malicious_prevalence", "benign_samples", "benign_prevalence",
        "benign_control_hit", "comparison"])
    (output / "candidate_patterns.json").write_text(json.dumps({
        "schema_version": 1, "patterns": [], "note": "No candidate calculation without a complete input set."
    }, indent=2) + "\n", encoding="utf-8")
    _write_csv(output / "audit_failures.csv", failures, [
        "sample_id", "label", "status", "stage", "error_code", "details"])
    (output / "A30_AUDIT_REPORT.md").write_text(report, encoding="utf-8")

def build_outputs(output: Path, manifest: dict[str, Any],
                  validation: list[dict[str, Any]], sample_results: list[dict[str, Any]],
                  occurrences: list[dict[str, Any]], failures: list[dict[str, Any]],
                  sample_meta: dict[str, Any]) -> None:
    complete = [r for r in sample_results if r.get("status") == "COMPLETE"]
    denominator = {label: sum(r.get("label") == label for r in complete) for label in LABELS}
    presence: dict[str, dict[str, set[str]]] = defaultdict(lambda: {"malicious": set(), "benign": set()})
    types_values: dict[str, tuple[str, str]] = {}
    for item in occurrences:
        iid = item["indicator_id"]
        presence[iid][item["label"]].add(item["sample_id"])
        types_values[iid] = (item["indicator_type"], item["indicator_value"])
    prevalence_rows, control_rows = [], []
    for iid in sorted(presence):
        kind, value = types_values[iid]
        m = len(presence[iid]["malicious"])
        b = len(presence[iid]["benign"])
        md, bd = denominator["malicious"], denominator["benign"]
        mp = m / md if md else 0.0
        bp = b / bd if bd else 0.0
        row = {"indicator_id": iid, "indicator_type": kind, "indicator_value": value,
               "malicious_samples": m, "malicious_denominator": md,
               "malicious_prevalence": round(mp, 6), "benign_samples": b,
               "benign_denominator": bd, "benign_prevalence": round(bp, 6),
               "risk_difference": round(mp - bp, 6)}
        prevalence_rows.append(row)
        control_rows.append({
            "indicator_id": iid, "indicator_type": kind, "indicator_value": value,
            "malicious_samples": m, "malicious_prevalence": round(mp, 6),
            "benign_samples": b, "benign_prevalence": round(bp, 6),
            "benign_control_hit": "YES" if b else "NO",
            "comparison": "observed-in-controls" if b else "not-observed-in-30-controls"})
    _write_csv(output / "indicator_prevalence.csv", prevalence_rows, [
        "indicator_id", "indicator_type", "indicator_value", "malicious_samples",
        "malicious_denominator", "malicious_prevalence", "benign_samples",
        "benign_denominator", "benign_prevalence", "risk_difference"])
    _write_csv(output / "benign_control_comparison.csv", control_rows, [
        "indicator_id", "indicator_type", "indicator_value", "malicious_samples",
        "malicious_prevalence", "benign_samples", "benign_prevalence",
        "benign_control_hit", "comparison"])

    # Generate bounded pairwise discovery candidates from the most prevalent
    # indicators. This is triage evidence, not an automatic YARA rule generator.
    top_ids = [row["indicator_id"] for row in sorted(prevalence_rows,
               key=lambda x: (-x["malicious_samples"], x["indicator_id"]))[:100]]
    sample_indicator_sets: dict[str, set[str]] = defaultdict(set)
    sample_labels = {r["sample_id"]: r["label"] for r in complete}
    for item in occurrences:
        if item["indicator_id"] in top_ids and item["sample_id"] in sample_labels:
            sample_indicator_sets[item["sample_id"]].add(item["indicator_id"])
    pair_support: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(
        lambda: {"malicious": set(), "benign": set()})
    for sid, indicators in sample_indicator_sets.items():
        for left, right in itertools.combinations(sorted(indicators), 2):
            pair_support[(left, right)][sample_labels[sid]].add(sid)
    patterns = []
    for pair, groups in pair_support.items():
        mset, bset = groups["malicious"], groups["benign"]
        if len(mset) < 10:
            continue
        family_support = set()
        source_support = set()
        for sid in mset:
            meta = sample_meta.get(sid, {})
            if meta.get("family"):
                family_support.add(meta["family"])
            if meta.get("source"):
                source_support.add(meta["source"])
        independent_support = max(len(family_support), len(source_support))
        patterns.append({
            "indicators": list(pair), "malicious_sample_count": len(mset),
            "malicious_sample_ids": sorted(mset), "benign_sample_count": len(bset),
            "benign_sample_ids": sorted(bset),
            "distinct_family_count": len(family_support),
            "distinct_source_count": len(source_support),
            "independent_family_or_source_support": independent_support,
            "meets_discovery_support": len(mset) >= 10,
            "meets_zero_control_hits": len(bset) == 0,
            "meets_two_family_or_source_support": independent_support >= 2,
            "evidence_gate": ("ELIGIBLE_FOR_HELD_OUT_REVIEW" if len(mset) >= 10 and
                              len(bset) == 0 and independent_support >= 2 else
                              "INSUFFICIENT_EVIDENCE_OR_SOURCE_METADATA"),
            "rule_authored": False,
        })
    patterns.sort(key=lambda x: (-x["malicious_sample_count"], x["indicators"]))
    candidate_payload = {
        "schema_version": 1,
        "cohort": {"malicious_complete": denominator["malicious"], "benign_complete": denominator["benign"]},
        "minimum_malicious_support": 10, "minimum_distinct_families_or_sources": 2,
        "required_benign_control_hits": 0,
        "held_out_validation_required": True,
        "patterns": patterns,
        "note": "Exploratory static indicators only. This file does not create or modify YARA rules.",
    }
    (output / "candidate_patterns.json").write_text(json.dumps(candidate_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write_csv(output / "input_validation.csv", validation, [
        "sample_id", "label", "status", "relative_path", "expected_sha256",
        "observed_sha256", "byte_size", "source_url", "apk_group_sha256",
        "shard", "android_status", "errors"])
    _write_jsonl(output / "per_sample_audit.jsonl", sample_results)
    _write_jsonl(output / "indicator_occurrences.jsonl", occurrences)
    _write_csv(output / "audit_failures.csv", failures, [
        "sample_id", "label", "status", "stage", "error_code", "details"])
    manifest["completed_counts"] = denominator
    manifest["failed_count"] = len(failures)
    manifest["indicator_occurrence_count"] = len(occurrences)
    manifest["candidate_pattern_count"] = len(patterns)
    (output / "run_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = [
        "# Static DEX audit report", "",
        f"- Run: {manifest['run_id']}",
        f"- Parser: Androguard {manifest.get('androguard_version', 'not recorded')}",
        f"- Status: {manifest.get('status')}",
        f"- Complete: {denominator['malicious']} malicious / {denominator['benign']} benign",
        f"- Failed or incomplete: {len(failures)}",
        f"- Indicator occurrences: {len(occurrences)}",
        f"- Candidate pairs: {len(patterns)}", "",
        "## Interpretation", "",
        "All prevalence denominators include only samples with status COMPLETE. " +
        "AUDIT_LIMIT_EXCEEDED, PARSER_ERROR, INPUT_HASH_MISMATCH and INPUT_UNAVAILABLE " +
        "are reported separately and never interpreted as indicator absence.",
        "", "Candidate pairs are discovery leads only. They require independent held-out " +
        "validation and human review; this runner never authors a YARA rule.", "",
        "## Production boundary", "",
        "Static parsing only. No APK installation or execution, no network access, " +
        "no sample upload, and no production application or ML configuration changes.",
    ]
    (output / "A30_AUDIT_REPORT.md").write_text("\n".join(report) + "\n", encoding="utf-8")

def run_audit(apk_root: Path, selected_csv: Path, plan_json: Path,
              recovery_log: Path, output_root: Path,
              limits: AuditLimits = DEFAULT_LIMITS) -> tuple[int, Path]:
    run_id = datetime.now(timezone.utc).strftime("audit-%Y%m%dT%H%M%SZ")
    output = output_root.resolve() / run_id
    apk_input = Path(apk_root)
    apk_real = apk_input.resolve()
    if output == apk_real or apk_real in output.parents:
        raise InputContractError("Output directory must be outside the APK input directory")
    try:
        validation, meta = preflight_inputs(apk_input, selected_csv, plan_json, recovery_log, limits)
    except Exception as exc:
        manifest = {"schema_version": 1, "run_id": run_id, "created_at_utc": utc_now(),
                    "status": "INPUT_CONTRACT_ERROR", "error": f"{type(exc).__name__}: {exc}",
                    "static_only": True, "network_access": False}
        failures = [{"sample_id": "", "label": "", "status": "INPUT_UNAVAILABLE",
                     "stage": "input-preflight", "error_code": type(exc).__name__, "details": str(exc)}]
        _empty_outputs(output, manifest, [], [], failures, f"# Static DEX audit blocked\n\n{exc}\n")
        return 2, output
    invalid = [item for item in validation if item["status"] != "VERIFIED"]
    manifest = {
        "schema_version": 1, "run_id": run_id, "created_at_utc": utc_now(),
        "status": "INPUT_VALIDATION_FAILED" if invalid else "READY",
        "static_only": True, "network_access": False,
        "apk_execution": False, "apk_installation": False,
        "expected_parser_version": EXPECTED_PARSER_VERSION,
        "python_version": sys.version.split()[0],
        "androguard_version": _installed_version("androguard"),
        "psutil_version": _installed_version("psutil"),
        "limits": asdict(limits), "input_summary": meta["summary"],
        "input_files": {"selected_csv_sha256": sha256_file(selected_csv),
                        "plan_json_sha256": sha256_file(plan_json),
                        "recovery_log_sha256": sha256_file(recovery_log)},
    }
    failures: list[dict[str, Any]] = []
    sample_results: list[dict[str, Any]] = []
    if invalid:
        for item in invalid:
            sample_results.append({k: item.get(k) for k in ("sample_id", "label", "status", "expected_sha256", "observed_sha256", "errors")})
            failures.append({"sample_id": item["sample_id"], "label": item["label"],
                             "status": item["status"], "stage": "input-preflight",
                             "error_code": "|".join(item["errors"]), "details": json.dumps(item["errors"])})
        manifest["status"] = "INPUT_VALIDATION_FAILED"
        _empty_outputs(output, manifest, validation, sample_results, failures,
                       "# Static DEX audit blocked\n\nInput validation failed; no APK was parsed.\n")
        return 2, output
    if manifest["androguard_version"] != EXPECTED_PARSER_VERSION:
        manifest["status"] = "DEPENDENCY_VERSION_ERROR"
        failures.append({"sample_id": "", "label": "", "status": "PARSER_ERROR",
                         "stage": "dependency-check", "error_code": "ANDROGUARD_VERSION_MISMATCH",
                         "details": f"Required {EXPECTED_PARSER_VERSION}, found {manifest['androguard_version']}"})
        sample_results = [{"sample_id": x["sample_id"], "label": x["label"], "status": "PARSER_ERROR",
                           "error": "Androguard version mismatch; parsing not started"} for x in validation]
        _empty_outputs(output, manifest, validation, sample_results, failures,
                       "# Static DEX audit blocked\n\nAndroguard version mismatch; no APK was parsed.\n")
        return 2, output
    manifest["status"] = "RUNNING"
    all_occurrences: list[dict[str, Any]] = []
    for item in validation:
        try:
            zip_summary = inspect_zip_limits(Path(item["apk_path"]), limits)
            parsed = parse_one_isolated(item, limits)
            status = parsed["status"]
            result = {"sample_id": item["sample_id"], "label": item["label"],
                      "status": status, "apk_sha256": item["observed_sha256"],
                      "byte_size": item["byte_size"], "zip": zip_summary}
            if status == "COMPLETE":
                payload = parsed["payload"]
                result.update({k: v for k, v in payload.items() if k != "occurrences"})
                all_occurrences.extend(payload["occurrences"])
            else:
                result["error"] = parsed.get("error", {})
                failures.append({"sample_id": item["sample_id"], "label": item["label"],
                                 "status": status, "stage": "static-parse",
                                 "error_code": parsed.get("error", {}).get("limit_name") or
                                               parsed.get("error", {}).get("exception_type", status),
                                 "details": json.dumps(parsed.get("error", {}), sort_keys=True)})
            sample_results.append(result)
        except AuditLimitError as exc:
            error = {"limit_name": exc.limit_name, "maximum": exc.maximum,
                     "observed": exc.observed, "stage": exc.stage, "message": str(exc)}
            sample_results.append({"sample_id": item["sample_id"], "label": item["label"],
                                   "status": "AUDIT_LIMIT_EXCEEDED", "error": error})
            failures.append({"sample_id": item["sample_id"], "label": item["label"],
                             "status": "AUDIT_LIMIT_EXCEEDED", "stage": exc.stage,
                             "error_code": exc.limit_name, "details": json.dumps(error)})
        except Exception as exc:
            error = {"exception_type": type(exc).__name__, "message": str(exc)[:1000],
                     "stage": "zip-preflight"}
            sample_results.append({"sample_id": item["sample_id"], "label": item["label"],
                                   "status": "PARSER_ERROR", "error": error})
            failures.append({"sample_id": item["sample_id"], "label": item["label"],
                             "status": "PARSER_ERROR", "stage": "zip-preflight",
                             "error_code": type(exc).__name__, "details": json.dumps(error)})
    complete_counts = Counter(r["label"] for r in sample_results if r["status"] == "COMPLETE")
    manifest["status"] = "COMPLETE" if not failures else "COMPLETE_WITH_SAMPLE_FAILURES"
    manifest["input_summary"]["parser_complete_counts"] = dict(complete_counts)
    output.mkdir(parents=True, exist_ok=True)
    build_outputs(output, manifest, validation, sample_results, all_occurrences, failures, meta["sample_meta"])
    return (0 if not failures else 1), output

def _installed_version(package: str) -> str:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return "NOT_INSTALLED"

def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only, static-only APK DEX audit; never executes sample code.")
    parser.add_argument("--apk-root", type=Path, required=True,
                        help="Directory containing apks/malicious and apks/benign, or the apks directory itself")
    parser.add_argument("--selected-csv", type=Path, required=True)
    parser.add_argument("--plan-json", type=Path, required=True)
    parser.add_argument("--recovery-log", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="Parent directory for timestamped audit output")
    args = parser.parse_args()
    try:
        code, output = run_audit(args.apk_root, args.selected_csv, args.plan_json,
                                 args.recovery_log, args.output_dir)
    except InputContractError as exc:
        parser.error(str(exc))
    print(f"Audit exit={code}; output={output}")
    return code

if __name__ == "__main__":
    raise SystemExit(main())
