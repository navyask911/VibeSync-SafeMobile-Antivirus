#!/usr/bin/env python3
"""Verify the pinned model bytes and release-mode ML eligibility for an APK/AAB.

The static-yara-hash mode deliberately ships no ML protection contribution. The
ml-advisory mode is accepted only after the source is explicitly validated as
advisory and scanForProtection accepts that state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

MODEL_SHA256 = "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061"
SCHEMA_SHA256 = "ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac"
MODEL_SIZE = 18_584
SCANNER = Path(
    "app/src/main/java/com/vibesync/antivirus/core/engine/MachineLearningScanner.kt"
)
GRADLE = Path("app/build.gradle.kts")


def stop(message: str) -> None:
    raise SystemExit(f"SAFE STOP: {message}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--release-mode", choices=("static-yara-hash", "ml-advisory"), required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    args = parser.parse_args()

    if not args.artifact.is_file():
        stop(f"release artifact does not exist: {args.artifact}")
    if args.artifact.suffix.lower() == ".aab":
        prefix = "base/assets/"
    elif args.artifact.suffix.lower() == ".apk":
        prefix = "assets/"
    else:
        stop("artifact must be an .apk or .aab")

    model_name = prefix + "model.tflite"
    schema_name = prefix + "feature_schema.json"
    try:
        with zipfile.ZipFile(args.artifact) as artifact:
            names = set(artifact.namelist())
            missing = {model_name, schema_name} - names
            if missing:
                stop(f"model integrity assets are missing: {sorted(missing)}")
            model = artifact.read(model_name)
            schema_bytes = artifact.read(schema_name)
    except (OSError, zipfile.BadZipFile, KeyError) as error:
        stop(f"cannot read packaged model assets: {error}")

    if len(model) != MODEL_SIZE or hashlib.sha256(model).hexdigest() != MODEL_SHA256:
        stop("packaged v1.0.1 model failed its pinned size/SHA-256 integrity check")
    if hashlib.sha256(schema_bytes).hexdigest() != SCHEMA_SHA256:
        stop("packaged 215-feature schema failed its pinned SHA-256 integrity check")
    try:
        schema = json.loads(schema_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        stop(f"packaged feature schema is not valid JSON: {error}")
    if len(schema) != 215 or list(schema) != [str(index) for index in range(215)]:
        stop("packaged schema does not contain the exact ordered 215-feature contract")

    if not SCANNER.is_file() or not GRADLE.is_file():
        stop("scanner or Gradle release-mode source is missing")
    scanner = SCANNER.read_text(encoding="utf-8")
    gradle = GRADLE.read_text(encoding="utf-8")
    required_pins = (
        'private const val APPROVED_MODEL_SHA256 =',
        MODEL_SHA256,
        'private const val APPROVED_SCHEMA_SHA256 =',
        SCHEMA_SHA256,
        'private const val MODEL_TRAINED = true',
        'private const val MODEL_DUMMY_UNTRAINED = false',
    )
    if any(pin not in scanner for pin in required_pins):
        stop("MachineLearningScanner source no longer matches the pinned trained-model identity")
    if 'buildConfigField("String", "RELEASE_MODE", cfg(safeMobileReleaseMode))' not in gradle:
        stop("BuildConfig.RELEASE_MODE is not wired to the Gradle release-mode property")

    marker = "suspend fun scanForProtection(apks: List<File>): Prediction? ="
    if marker not in scanner:
        stop("MachineLearningScanner.scanForProtection entry point is missing")
    protection_entry = scanner.split(marker, 1)[1].split("suspend fun scan(", 1)[0]
    if "setOf(Availability.VALIDATED_ADVISORY, Availability.PRODUCTION)" not in protection_entry:
        stop("normal ML protection scoring must retain the validated-advisory/production allowlist")
    if "Availability.RESEARCH_CANDIDATE" in protection_entry:
        stop("research-candidate availability must never enter scanForProtection")

    if args.release_mode == "static-yara-hash":
        required_state = (
            'private const val MODEL_STATUS = "research_candidate"',
            "private const val MODEL_TRAINED = true",
            "private const val MODEL_VALIDATED = false",
            "private const val MODEL_PRODUCTION_READY = false",
            "private const val MODEL_DUMMY_UNTRAINED = false",
            'flags.status == "research_candidate"',
            "!flags.validated && !flags.productionReady",
        )
        if any(state not in scanner for state in required_state):
            stop("static-yara-hash requires the unchanged inactive research-candidate model lifecycle")
        print(
            f"static-yara-hash verified for {args.artifact}: pinned model/schema integrity only; "
            "research ML excluded from scanForProtection."
        )
    else:
        required_state = (
            'private const val MODEL_STATUS = "validated_advisory"',
            "private const val MODEL_TRAINED = true",
            "private const val MODEL_VALIDATED = true",
            "private const val MODEL_PRODUCTION_READY = false",
            "private const val MODEL_DUMMY_UNTRAINED = false",
            'flags.status == "validated_advisory"',
            "flags.validated && !flags.productionReady",
        )
        if any(state not in scanner for state in required_state):
            stop("ml-advisory requires an explicitly validated advisory model and matching availability resolver; candidate lifecycle is not eligible")
        print(
            f"ml-advisory verified for {args.artifact}: pinned model/schema integrity and validated-advisory "
            "eligibility checks passed."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
