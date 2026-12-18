#!/usr/bin/env python3
"""Analysis-only, privacy-preserving DEX structure report. No APK code executes."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import multiprocessing
import os
from pathlib import Path
import re
import sys
import time
import zipfile
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

SOURCE_RUN = 50075222629
SAMPLE_RE = re.compile(r"^(?:fdroid-b|malware-m)\d{4}$")
INVOKE_RE = re.compile(r"(L[^;\s,]+;)->([^\s(,]+)\(([^)]*)\)(\S+)?")
STRING_RE = re.compile(r'"((?:\\.|[^"\\]){1,512})"')
GLOBAL_LIMITATIONS = [
    "static_call_graph_is_approximate",
    "no_register_level_taint_or_argument_dataflow_proof",
    "dynamic_dispatch_and_indirect_calls_may_be_unresolved",
    "reflection_target_resolution_uses_literal_name_matches_only",
    "native_code_and_jni_behavior_are_not_analyzed",
    "obfuscated_identifiers_can_reduce_semantic_recovery",
    "runtime_conditions_and_network_responses_are_not_observed",
]
FORBIDDEN_KEYS = {"apk_path", "dex_path", "sha256", "hash", "url", "domain", "ip",
                  "package_name", "class_name", "method_name", "descriptor", "raw_dex",
                  "raw_string", "literal", "file_path", "source_url", "bytes"}

def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def read_ids(path: Path) -> list[str]:
    ids = [x.strip() for x in path.read_text(encoding="utf-8").splitlines()
           if x.strip() and not x.lstrip().startswith("#")]
    if len(ids) != 35 or len(ids) != len(set(ids)) or any(not SAMPLE_RE.fullmatch(x) for x in ids):
        raise ValueError("subset_sample_id_contract_invalid")
    return ids

def load_plan(path: Path) -> dict[str, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("samples") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) != 300:
        raise ValueError("pinned_plan_must_contain_300_samples")
    counts = Counter(x.get("label") for x in rows)
    if counts != Counter({"benign": 200, "malicious": 100}):
        raise ValueError("pinned_plan_label_counts_invalid")
    result = {x["sample_id"]: x for x in rows}
    if len(result) != 300:
        raise ValueError("pinned_plan_ids_not_unique")
    return result


def load_android_status(path: Path, expected_ids: set[str]) -> dict[str, str]:
    """Load only sample IDs and coarse Android scan status from benchmark shards."""
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("samples") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError("android_status_schema_invalid")
    status_by_id = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("android_status_record_invalid")
        sid, status = row.get("sample_id"), row.get("android_status")
        if sid not in expected_ids or status not in ("FEATURES", "UNSCANNABLE") or sid in status_by_id:
            raise ValueError("android_status_record_invalid")
        status_by_id[sid] = status
    if set(status_by_id) != expected_ids:
        raise ValueError("android_status_inventory_mismatch")
    return status_by_id


def _indicator_values(sample: dict) -> dict[str, bool]:
    d = sample["dynamic_loading"]
    c = sample["capture_to_network"]
    o = sample["overlay"]
    e = sample["config_to_execution"]
    return {
        "loader_api_present": bool(d["loader_api_present"]),
        "reflection_api_present": bool(d["reflection_api_present"]),
        "reflection_literal_candidate": bool(d["reflection_target_literal_candidate_present"]),
        "reflection_targets_resolved": bool(d["reflection_targets_resolved"]),
        "remote_source_api_in_loader_component": d["source_category"] == "remote",
        "decoder_api_in_loader_component": bool(d["payload_decoded"]),
        "integrity_verification_in_loader_component": bool(d["integrity_verified"]),
        "capture_api_present": bool(c["capture_api_present"]),
        "network_sink_api_present": bool(c["sink_api_present"]),
        "approximate_capture_to_network_path": bool(c["reachable_path_approx"]),
        "overlay_creation_evidence": bool(o["overlay_created_evidence"]),
        "target_app_context": bool(o["target_app_context"]),
        "config_retrieval": bool(e["config_retrieval"]),
        "payload_write": bool(e["payload_write"]),
        "executable_load_or_install": bool(e["executable_load_or_install"]),
    }


def aggregate_prevalence(samples: list[dict]) -> dict:
    """Compute prevalence on COMPLETE parses only; retain attempted/error counts elsewhere."""
    complete = [x for x in samples if x.get("analysis_status") == "COMPLETE"]
    labels = ("benign", "malicious")
    statuses = ("FEATURES", "UNSCANNABLE")
    names = list(_indicator_values(_empty_findings()).keys())

    def rate(rows: list[dict], indicator: str) -> dict:
        positive = sum(_indicator_values(x)[indicator] for x in rows)
        n = len(rows)
        return {"positive": positive, "n": n,
                "pct": round(100.0 * positive / n, 2) if n else None}

    by_class = {
        name: {label: rate([x for x in complete if x["label"] == label], name)
               for label in labels}
        for name in names
    }
    by_status = {
        name: {status: rate([x for x in complete if x.get("android_status") == status], name)
               for status in statuses}
        for name in names
    }
    by_class_status = {
        name: {
            label: {
                status: rate([x for x in complete
                              if x["label"] == label and x.get("android_status") == status], name)
                for status in statuses
            }
            for label in labels
        }
        for name in names
    }
    return {
        "prevalence_denominator_policy": "COMPLETE parser results only; PARSER_ERROR records are excluded from indicator denominators.",
        "prevalence_by_class": by_class,
        "prevalence_by_android_status": by_status,
        "prevalence_by_class_and_android_status": by_class_status,
    }

def _api_flags(target: str) -> set[str]:
    s = target.lower()
    flags = set()
    def has(owner: str, *names: str) -> bool:
        return owner in s and any("->" + n.lower() + "(" in s for n in names)
    if any(x in s for x in ("ldalvik/system/dexclassloader;", "lpathclassloader;",
                              "linmemorydexclassloader;", "lbaseclassloader;")) or has(
                                  "ljava/lang/classloader;", "loadClass"):
        flags.add("loader")
    if has("ljava/lang/class;", "forName", "getDeclaredMethod", "getMethod") or \
       has("ljava/lang/reflect/method;", "invoke") or "getdeclaredmethod(" in s:
        flags.add("reflection")
    if has("landroid/content/res/assetmanager;", "open", "openFd", "openNonAsset") or \
       has("landroid/content/res/resources;", "openRawResource", "openRawResourceFd"):
        flags.add("source_assets")
    if has("landroid/content/context;", "getFilesDir", "getCacheDir", "openFileInput") or \
       "ljava/io/fileinputstream;" in s or "ljava/io/randomaccessfile;" in s:
        flags.add("source_local")
    if has("ljava/net/url;", "openConnection", "openStream") or \
       has("ljava/net/urlconnection;", "getInputStream") or \
       has("ljava/net/httpurlconnection;", "getInputStream", "connect") or \
       "lokhttp3/" in s and any("->"+n+"(" in s for n in ("execute","enqueue")):
        flags.add("source_remote")
    if any(x in s for x in ("lcipher;", "ljavax/crypto/cipher;")) and "->dofinal(" in s or \
       "->decode(" in s and any(x in s for x in ("base64","decoder")) or \
       any(x in s for x in ("linflater;", "lzipinputstream;", "lgzipinputstream;")):
        flags.add("decoder")
    if ("lsignature;" in s and "->verify(" in s) or \
       ("lmessagedigest;" in s and "->isequal(" in s) or \
       ("lcertificate;" in s and "->verify(" in s) or \
       ("lpackagemanager;" in s and "->checksignatures(" in s):
        flags.add("integrity")
    if any(x in s for x in ("lcameramanager;", "lcameradevice;", "lcamera;", "laudiorecord;",
                             "lmediaprojection;", "lclipboardmanager;")) or \
       ("laccessibilitynodeinfo;" in s and any("->"+n+"(" in s for n in ("getText","getContentDescription"))):
        flags.add("capture")
    if any(x in s for x in ("lsocket;", "ldatagramsocket;", "lhttpurlconnection;",
                             "lwebsocket;", "lokhttp3/")) and \
       any("->"+n+"(" in s for n in ("getOutputStream","send","execute","enqueue","writeTo")):
        flags.add("network_sink")
    if has("lwindowmanager;", "addView"):
        flags.add("overlay_create")
    if any(x in s for x in ("lpackagemanager;", "lactivitymanager;")) and \
       any("->"+n+"(" in s for n in ("getPackageInfo","getApplicationInfo","getInstalledPackages",
                                     "queryIntentActivities","getRunningTasks","getRunningAppProcesses")):
        flags.add("target_context")
    if ("laccessibilitynodeinfo;" in s and any("->"+n+"(" in s for n in ("getText","getContentDescription"))) or \
       "linputmethodmanager;" in s or "ltextwatcher;" in s:
        flags.add("credential_semantics")
    if any(x in s for x in ("lfileoutputstream;", "lrandomaccessfile;")) and \
       any("->"+n+"(" in s for n in ("<init>","write","writeBytes")):
        flags.add("payload_write")
    if any(x in s for x in ("lpackageinstaller;", "ldexclassloader;", "lpathclassloader;",
                             "linmemorydexclassloader;")) or "->loadclass(" in s:
        flags.add("executable_load")
    return flags

def _components(graph: dict[str, set[str]]) -> dict[str, int]:
    component, n = {}, 0
    for node in graph:
        if node in component:
            continue
        queue, component[node] = deque([node]), n
        while queue:
            cur = queue.popleft()
            for nxt in graph[cur]:
                if nxt not in component:
                    component[nxt] = n
                    queue.append(nxt)
        n += 1
    return component

def build_findings(records: list[dict], defined_names: set[str] | None = None) -> dict:
    defined_names = defined_names or set()
    by_key = {r["key"]: r for r in records}
    graph = {r["key"]: set() for r in records}
    for r in records:
        for dst in r["calls"]:
            if dst in graph:
                graph[r["key"]].add(dst)
                graph[dst].add(r["key"])
    components = _components(graph)
    all_flags = set().union(*(r["flags"] for r in records)) if records else set()
    literal_names = set().union(*(r["strings"] for r in records)) if records else set()
    reflection = "reflection" in all_flags
    loader = "loader" in all_flags
    def connected(left: list[str], right: list[str]) -> bool:
        return any(components.get(a) == components.get(b)
                   for a in left for b in right)

    loader_methods = [r["key"] for r in records if "loader" in r["flags"]]
    source_methods_by_category = {
        category: [r["key"] for r in records if category in r["flags"]]
        for category in ("source_assets", "source_local", "source_remote")
    }
    source_cats = {category for category, methods in source_methods_by_category.items()
                   if connected(loader_methods, methods)}
    if "source_remote" in source_cats:
        source = "remote"
    elif "source_assets" in source_cats:
        source = "assets"
    elif "source_local" in source_cats:
        source = "local_storage"
    else:
        source = "unknown"

    decoder_methods = [r["key"] for r in records if "decoder" in r["flags"]]
    integrity_methods = [r["key"] for r in records if "integrity" in r["flags"]]
    payload_decoded = connected(loader_methods, decoder_methods)
    integrity_verified = connected(loader_methods, integrity_methods)

    source_methods = [r["key"] for r in records if "capture" in r["flags"]]
    sink_methods = [r["key"] for r in records if "network_sink" in r["flags"]]
    reachable = connected(source_methods, sink_methods)
    config_methods = [r["key"] for r in records if "config_retrieval" in r["flags"]]
    write_methods = [r["key"] for r in records if "payload_write" in r["flags"]]
    exec_methods = [r["key"] for r in records if "executable_load" in r["flags"]]
    overlay_methods = [r["key"] for r in records if "overlay_create" in r["flags"]]
    target_methods = [r["key"] for r in records if "target_context" in r["flags"]]
    credential_methods = [r["key"] for r in records if "credential_semantics" in r["flags"]]
    config = bool(config_methods)
    write = bool(write_methods)
    execute = bool(exec_methods)
    overlay = bool(overlay_methods)
    target = bool(target_methods)
    creds = bool(credential_methods)
    overlay_semantics = any(components.get(a) == components.get(b) == components.get(c)
                            for a in overlay_methods for b in target_methods for c in credential_methods)
    config_chain = any(components.get(a) == components.get(b) == components.get(c)
                       for a in config_methods for b in write_methods for c in exec_methods)
    reflection_literals = set().union(*(r["strings"] for r in records if "reflection" in r["flags"])) if reflection else set()
    reflection_candidate = bool(reflection_literals & defined_names) if reflection else False
    reflection_resolved = False  # Requires register/argument data-flow, not a string intersection.
    confidence_path = "medium" if reachable else ("low" if source_methods and sink_methods else "low")
    return {
      "dynamic_loading": {
        "source_category": source,
        "source_categories_observed": sorted(source_cats),
        "loader_api_present": loader,
        "reflection_api_present": reflection,
        "reflection_targets_resolved": reflection_resolved,
        "reflection_target_literal_candidate_present": reflection_candidate,
        "payload_decoded": payload_decoded,
        "integrity_verified": integrity_verified,
        "confidence": "medium" if loader and source != "unknown" else ("low" if loader or reflection else "none"),
        "limitations": ["source_category_requires_loader_call_graph_component_but_does_not_verify_payload_origin",
                        "reflection_target_literal_candidate_is_not_register_level_resolution",
                        "reflection_target_resolution_requires_register_argument_dataflow"]
      },
      "capture_to_network": {
        "capture_api_present": "capture" in all_flags,
        "sink_api_present": "network_sink" in all_flags,
        "reachable_path_approx": reachable,
        "path_kind": "same_call_graph_component" if reachable else "not_observed",
        "confidence": confidence_path,
        "limitations": ["call_graph_component_does_not_prove_source_to_sink_dataflow",
                        "native_and_reflective_edges_may_be_missing"]
      },
      "overlay": {
        "overlay_created_evidence": overlay,
        "target_app_context": target,
        "credential_interception_semantics": overlay_semantics,
        "confidence": "medium" if overlay_semantics else ("low" if overlay else "none"),
        "limitations": ["api_presence_does_not_prove_visible_overlay_or_impersonation",
                       "target_application_identity_is_intentionally_not_exported"]
      },
      "config_to_execution": {
        "config_retrieval": config,
        "payload_write": write,
        "executable_load_or_install": execute,
        "confidence": "medium" if config_chain else ("low" if config or write or execute else "none"),
        "limitations": ["static_api_chain_is_not_proof_of_executed_payload"]
      },
      "structural_metrics": {
        "method_count": len(records),
        "internal_call_edge_count": sum(len(x) for x in graph.values()) // 2,
        "obfuscation_indicator": any(len(name) <= 2 for name in defined_names),
      },
      "limitations": list(GLOBAL_LIMITATIONS)
    }

def _empty_findings() -> dict:
    return build_findings([])

def _parse_worker(conn, apk_path: str):
    try:
        if os.name != "nt":
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_CPU, (120, 121))
                resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 * 1024 * 1024,
                                                        2 * 1024 * 1024 * 1024))
            except (ImportError, OSError, ValueError):
                pass
        try:
            import logging
            logging.getLogger("androguard").setLevel(logging.ERROR)
            from loguru import logger
            logger.remove()
            logger.add(sys.stderr, level="CRITICAL")
        except Exception:
            pass
        # Parse APK/DEX directly. AnalyzeAPK() also builds a full cross-reference
        # graph (Analysis.create_xref), which this report does not use and which
        # caused avoidable memory exhaustion on large samples.
        from androguard.core.apk import APK
        from androguard.core.dex import DEX
        apk = APK(apk_path)
        dex_names = list(apk.get_dex_names())
        if not apk.is_valid_APK() or not dex_names:
            _send_worker_result(conn, {"ok": False, "error": "apk_or_dex_invalid"})
            return
        records, defined = [], set()
        native = False
        with zipfile.ZipFile(apk_path) as z:
            native = any(x.filename.startswith("lib/") and x.filename.endswith(".so") for x in z.infolist())
        for dex_name in dex_names:
            dex = DEX(apk.get_file(dex_name), using_api=apk.get_target_sdk_version())
            for cls in dex.get_classes():
                owner = cls.get_name()
                defined.add(owner)
                for method in cls.get_methods():
                    name, desc = method.get_name(), method.get_descriptor()
                    defined.add(name)
                    key = owner + "->" + name + desc
                    row = {"key": key, "calls": set(), "flags": set(), "strings": set()}
                    try:
                        for ins in method.get_instructions():
                            op, out = ins.get_name(), ins.get_output() or ""
                            if op.startswith("invoke-"):
                                m = INVOKE_RE.search(out)
                                if m:
                                    target = m.group(1) + "->" + m.group(2) + "(" + m.group(3) + ")" + (m.group(4) or "")
                                    row["calls"].add(target)
                                    row["flags"].update(_api_flags(target))
                            if op.startswith("const-string"):
                                row["strings"].update(STRING_RE.findall(out))
                    except Exception:
                        pass
                    for literal in row["strings"]:
                        lower = literal.lower()
                        if lower.startswith(("https://", "http://")):
                            row["flags"].add("source_remote")
                    # Treat "config retrieval" as more than a generic input-stream API:
                    # require a remote source API and an in-method configuration hint.
                    config_hints = ("config", "configuration", "remoteconfig", "settings", "command")
                    if "source_remote" in row["flags"] and any(
                        hint in literal.lower() for literal in row["strings"] for hint in config_hints
                    ):
                        row["flags"].add("config_retrieval")
                    records.append(row)
            del dex
        # Add call edges only for methods defined in the same APK.
        keys = {x["key"] for x in records}
        for row in records:
            row["calls"] = {x for x in row["calls"] if x in keys}
        result = build_findings(records, defined)
        result["structural_metrics"]["native_library_present"] = native
        _send_worker_result(conn, {"ok": True, "findings": result})
    except MemoryError:
        _send_worker_result(conn, {"ok": False, "error": "memory_limit_exceeded"})
    except BaseException as exc:
        _send_worker_result(conn, {"ok": False, "error": type(exc).__name__})
    finally:
        conn.close()

def _send_worker_result(conn, payload: dict) -> None:
    """Best-effort tiny IPC message; a worker can die while under memory pressure."""
    try:
        conn.send(payload)
    except (BrokenPipeError, EOFError, OSError, MemoryError):
        pass

def _read_worker_result(conn) -> dict:
    """Convert an abruptly terminated child into an explicit per-sample parser error."""
    try:
        return conn.recv()
    except (EOFError, OSError):
        return {"ok": False, "error": "parser_worker_no_result"}

def parse_one(path: Path, timeout: int = 120) -> dict:
    parent, child = multiprocessing.Pipe(duplex=False)
    proc = multiprocessing.get_context("spawn").Process(target=_parse_worker, args=(child, str(path)))
    proc.start()
    child.close()
    start = time.monotonic()
    result = None
    while proc.is_alive():
        if parent.poll(0.1):
            result = _read_worker_result(parent)
            break
        if time.monotonic() - start > timeout:
            proc.terminate()
            result = {"ok": False, "error": "analysis_timeout"}
            break
    proc.join(timeout=2)
    if result is None and parent.poll():
        result = _read_worker_result(parent)
    parent.close()
    return result or {"ok": False, "error": "parser_worker_no_result"}

def privacy_check(value, key=""):
    if isinstance(value, dict):
        for k, v in value.items():
            if (k.lower() in FORBIDDEN_KEYS or "sha256" in k.lower() or
                    k.lower() in {"package_id", "package_identifier", "package_identifier_value"}):
                raise ValueError("privacy_forbidden_field")
            privacy_check(v, k)
    elif isinstance(value, list):
        for x in value:
            privacy_check(x, key)
    elif isinstance(value, str):
        if re.search(r"(?i)https?://|wss?://|[0-9a-f]{64}|L[a-zA-Z0-9_/$]+;->|(?:com|org|net)\.[A-Za-z0-9_.]{4,}", value):
            raise ValueError("privacy_sensitive_value_detected")

def run(args):
    if args.source_plan_run_id != SOURCE_RUN:
        raise ValueError("unexpected_source_plan_run_id")
    plan = load_plan(args.plan_json)
    all_samples = bool(getattr(args, "all_samples", False))
    if all_samples:
        ids = list(plan)
    else:
        if getattr(args, "sample_ids_file", None) is None:
            raise ValueError("sample_ids_file_required_for_subset")
        ids = read_ids(args.sample_ids_file)
    status_path = getattr(args, "android_status_json", None)
    status_by_id = load_android_status(status_path, set(plan)) if status_path else {}
    if all_samples and not status_by_id:
        raise ValueError("full_corpus_requires_android_status_map")

    selected = []
    for sid in ids:
        row = plan.get(sid)
        if not row:
            raise ValueError("selected_sample_missing_from_plan")
        label = row.get("label")
        if label not in ("benign", "malicious"):
            raise ValueError("selected_sample_label_invalid")
        path = args.apk_root / (sid + ".apk")
        if path.is_symlink() or not path.is_file():
            raise ValueError("selected_apk_missing_or_symlink")
        digest = _sha256(path)
        if digest != str(row.get("sha256", "")).lower():
            raise ValueError("pinned_apk_digest_mismatch")
        selected.append((sid, label, path))
    counts = Counter(x[1] for x in selected)
    if all_samples:
        if len(selected) != 300 or counts != Counter({"benign": 200, "malicious": 100}):
            raise ValueError("full_corpus_inventory_invalid")
    elif len(selected) != 35 or counts != Counter({"benign": 13, "malicious": 22}):
        raise ValueError("selected_sample_cohort_invalid")

    samples = []
    for sid, label, path in selected:
        parsed = parse_one(path)
        item = {"sample_id": sid, "label": label,
                "analysis_status": "COMPLETE" if parsed.get("ok") else "PARSER_ERROR"}
        if status_by_id:
            item["android_status"] = status_by_id[sid]
        if parsed.get("ok"):
            item.update(parsed["findings"])
        else:
            item.update(_empty_findings())
            item["analysis_error_code"] = parsed.get("error", "unknown")
        samples.append(item)

    parser_error_samples = [x for x in samples if x["analysis_status"] == "PARSER_ERROR"]
    parser_error_codes = Counter(x.get("analysis_error_code", "unknown")
                                 for x in parser_error_samples)
    android_status_counts = Counter(x.get("android_status") for x in samples
                                    if x.get("android_status"))
    android_status_by_label = {
        label: dict(Counter(x["android_status"] for x in samples
                            if x["label"] == label and x.get("android_status")))
        for label in ("benign", "malicious")
    }
    payload = {
        "schema_version": "1.1",
        "source_plan_run_id": args.source_plan_run_id,
        "diagnostic_run_id": args.diagnostic_run_id,
        "parser_version": importlib.metadata.version("androguard"),
        "selected_sample_count": len(samples),
        "samples_attempted": len(samples),
        "samples_parsed": len(samples) - len(parser_error_samples),
        "parser_errors": len(parser_error_samples),
        "parser_error_samples": [x["sample_id"] for x in parser_error_samples],
        "parser_error_counts_by_code": dict(parser_error_codes),
        "label_counts": dict(counts),
        "android_status_counts": dict(android_status_counts),
        "android_status_counts_by_label": android_status_by_label,
        "analysis_status": "COMPLETE" if not parser_error_samples else "COMPLETE_WITH_ERRORS",
        "privacy": {"apk_downloaded_to_ephemeral_runner": True, "apk_uploaded": False,
                    "raw_dex_uploaded": False, "hashes_exported": False,
                    "package_identifiers_exported": False, "raw_strings_or_method_names_exported": False,
                    "network_identifiers_exported": False, "user_data_collected": False,
                    "apk_installed_or_executed": False, "analyzer_network_access": False},
        "samples": samples
    }
    payload.update(aggregate_prevalence(samples))
    privacy_check(payload)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def fmt(rate: dict) -> str:
        return f'{rate["pct"]:.2f}% ({rate["positive"]}/{rate["n"]})' if rate["n"] else "N/A"

    lines = ["# DEX structural analysis — " +
             ("Phase 2 Option B (full 300-sample corpus)" if all_samples else "Phase 1 representative subset"), "",
             f"- Source plan run: {args.source_plan_run_id}",
             f"- Diagnostic run: {args.diagnostic_run_id}",
             f"- Samples attempted: {len(samples)} ({counts['benign']} benign, {counts['malicious']} malicious)",
             f"- Samples parsed: {payload['samples_parsed']}",
             f"- Parser errors: {payload['parser_errors']}",
             f"- Android status counts: {dict(android_status_counts)}",
             f"- Status by label: {android_status_by_label}",
             f"- Status: {payload['analysis_status']}", "",
             "Indicator prevalence uses successfully parsed samples only; parser errors are excluded from each denominator.", "",
             "## Prevalence by source label", "",
             "| Indicator | Benign | Malicious |",
             "|---|---:|---:|"]
    for name, by_label in payload["prevalence_by_class"].items():
        lines.append(f"| {name} | {fmt(by_label['benign'])} | {fmt(by_label['malicious'])} |")
    lines += ["", "## Prevalence by Android scan status", "",
              "| Indicator | FEATURES | UNSCANNABLE |",
              "|---|---:|---:|"]
    for name, by_status in payload["prevalence_by_android_status"].items():
        lines.append(f"| {name} | {fmt(by_status['FEATURES'])} | {fmt(by_status['UNSCANNABLE'])} |")
    lines += ["", "## Label × Android scan-status breakdown", "",
              "| Indicator | Benign FEATURES | Malicious FEATURES | Benign UNSCANNABLE | Malicious UNSCANNABLE |",
              "|---|---:|---:|---:|---:|"]
    for name, matrix in payload["prevalence_by_class_and_android_status"].items():
        lines.append("| " + name + " | " + " | ".join([
            fmt(matrix["benign"]["FEATURES"]),
            fmt(matrix["malicious"]["FEATURES"]),
            fmt(matrix["benign"]["UNSCANNABLE"]),
            fmt(matrix["malicious"]["UNSCANNABLE"]),
        ]) + " |")
    lines += ["", "## Sample-level normalized findings", "",
              "| Sample | Label | Android status | Parse | DEX loader | Remote source | Capture-to-network approx | Overlay evidence | Config retrieval |",
              "|---|---|---|---|---:|---|---:|---:|---:|"]
    for x in samples:
        d, c, o, e = x["dynamic_loading"], x["capture_to_network"], x["overlay"], x["config_to_execution"]
        lines.append(f"| {x['sample_id']} | {x['label']} | {x.get('android_status', 'not-supplied')} | {x['analysis_status']} | {d['loader_api_present']} | {d['source_category']} | {c['reachable_path_approx']} | {o['overlay_created_evidence']} | {e['config_retrieval']} |")
    if parser_error_samples:
        lines += ["", "## Parser errors", "",
                  "Unparsed normalized sample IDs: " + ", ".join(x["sample_id"] for x in parser_error_samples),
                  "Error codes: " + str(dict(parser_error_codes))]
    lines += ["", "## Interpretation limits", "",
              "A call-graph component is only an approximation; it is not register-level taint analysis and does not prove data reaches a network sink. Reflection, dynamic dispatch, native/JNI methods, obfuscation and runtime state can hide edges. Reflection resolution is literal-name comparison only. Corpus labels are source-derived and are not independently adjudicated ground truth.", "",
              "## Production boundary", "",
              "This report is research-only. No production YARA, hash database, ML guard, threshold or model flag is read or changed.", "",
              "APK acquisition uses network access only in the separate staging step. The analyzer itself has no network access; APKs are not installed or executed. Only this normalized JSON/Markdown report is uploaded."]
    args.output_markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return payload

def main():
    p = argparse.ArgumentParser(description="Static, normalized-only DEX analysis; never installs or executes APKs.")
    p.add_argument("--plan-json", type=Path, required=True)
    p.add_argument("--apk-root", type=Path, required=True)
    cohort = p.add_mutually_exclusive_group(required=True)
    cohort.add_argument("--sample-ids-file", type=Path)
    cohort.add_argument("--all-samples", action="store_true")
    p.add_argument("--android-status-json", type=Path)
    p.add_argument("--source-plan-run-id", type=int, required=True)
    p.add_argument("--diagnostic-run-id", type=int, required=True)
    p.add_argument("--output-json", type=Path, required=True)
    p.add_argument("--output-markdown", type=Path, required=True)
    args = p.parse_args()
    try:
        payload = run(args)
    except Exception as exc:
        print("SAFE STOP: " + (str(exc) if str(exc).isidentifier() else type(exc).__name__), file=sys.stderr)
        return 2
    print("Completed normalized DEX analysis for " + str(payload["selected_sample_count"]) + " samples; status=" + payload["analysis_status"])
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
