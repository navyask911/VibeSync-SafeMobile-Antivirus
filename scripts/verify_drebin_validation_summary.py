#!/usr/bin/env python3
"""Validate and print only the sanitized aggregate output from the Drebin device harness."""
from __future__ import annotations

import json
import sys
from pathlib import Path

EXPECTED_MODEL_SHA256 = "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061"
EXPECTED_SCHEMA_SHA256 = "ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac"
EXPECTED_MODEL_BYTES = 18_584


def fail(message: str) -> None:
    print(f"Drebin validation summary verification FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    if len(sys.argv) != 2:
        fail("Usage: verify_drebin_validation_summary.py <summary.json>")

    path = Path(sys.argv[1])
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"Cannot read summary file {path}: {error}")

    if not isinstance(report, dict):
        fail("Summary root must be a JSON object.")
    if report.get("report_version") != 1:
        fail("Unexpected summary report version.")
    if report.get("private_vectors_or_package_names_included") is not False:
        fail("Summary does not explicitly exclude private vectors and package names.")
    if "apk_results" in report:
        fail("Per-APK result records must never be exported as a CI summary.")
    if report.get("model_sha256") != EXPECTED_MODEL_SHA256:
        fail("Summary does not identify the approved v1.0.1-model digest.")
    if report.get("schema_sha256") != EXPECTED_SCHEMA_SHA256:
        fail("Summary does not identify the approved 215-feature schema digest.")
    if report.get("model_bytes") != EXPECTED_MODEL_BYTES:
        fail("Summary model size differs from the approved reference bundle.")

    app = report.get("android_app")
    if not isinstance(app, dict) or int(app.get("api_level", -1)) != 35:
        fail("Summary was not produced by the required API 35 emulator.")
    for key in ("benchmark", "apk_corpus", "contract_fixtures", "apk_parser_fixtures", "package_scanner_benchmark"):
        if key not in report:
            fail(f"Sanitized summary is missing required aggregate section: {key}.")

    allowed = {
        "api_level": app["api_level"],
        "model_sha256": report["model_sha256"],
        "schema_sha256": report["schema_sha256"],
        "contract_fixtures": report["contract_fixtures"],
        "apk_parser_fixtures": report["apk_parser_fixtures"],
        "benchmark": report["benchmark"],
        "apk_corpus": report["apk_corpus"],
        "package_scanner_benchmark": report["package_scanner_benchmark"],
    }
    print("Sanitized API 35 emulator summary:")
    print(json.dumps(allowed, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
