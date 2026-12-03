#!/usr/bin/env python3
"""Fail builds when an APK/AAB omits the YARA-X JNI library for a required ABI."""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

REQUIRED_LIBRARY = "libyarax_android.so"
SUPPORTED_ABIS = {"arm64-v8a", "armeabi-v7a", "x86_64"}


def verify_artifact(path: Path, expected_abis: set[str]) -> list[str]:
    if not path.is_file():
        raise RuntimeError(f"Artifact not found: {path}")
    suffix = path.suffix.lower()
    if suffix not in {".apk", ".aab"}:
        raise RuntimeError(f"Unsupported Android artifact type: {path}")
    if not expected_abis or not expected_abis.issubset(SUPPORTED_ABIS):
        raise RuntimeError(f"Invalid required ABI set: {sorted(expected_abis)}")

    prefix = "lib" if suffix == ".apk" else "base/lib"
    verified = []
    try:
        with zipfile.ZipFile(path, "r") as archive:
            names = set(archive.namelist())
            for abi in sorted(expected_abis):
                entry = f"{prefix}/{abi}/{REQUIRED_LIBRARY}"
                if entry not in names:
                    found = sorted(
                        name for name in names
                        if name.endswith(f"/{REQUIRED_LIBRARY}")
                    )
                    raise RuntimeError(
                        f"{path}: missing {entry}; packaged YARA-X libraries: {found or 'none'}"
                    )
                if archive.getinfo(entry).file_size <= 0:
                    raise RuntimeError(f"{path}: {entry} is empty.")
                verified.append(entry)
    except zipfile.BadZipFile as error:
        raise RuntimeError(f"{path}: invalid APK/AAB ZIP container: {error}") from error

    print(f"YARA-X ABI payload verified: {path} ({', '.join(sorted(expected_abis))})")
    return verified


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--abis",
        required=True,
        help="Comma-separated required Android ABIs (arm64-v8a,armeabi-v7a,x86_64).",
    )
    parser.add_argument("--artifacts", nargs="+", required=True, type=Path)
    args = parser.parse_args()
    expected = {abi.strip() for abi in args.abis.split(",") if abi.strip()}
    try:
        for artifact in args.artifacts:
            verify_artifact(artifact, expected)
    except (OSError, RuntimeError) as error:
        print(f"YARA-X packaging validation FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
