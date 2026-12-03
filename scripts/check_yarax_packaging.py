#!/usr/bin/env python3
"""Fail builds whose final APK/AAB does not contain libyarax_android.so for required ABIs."""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

LIBRARY_NAME = "libyarax_android.so"
SUPPORTED_ABIS = {"arm64-v8a", "armeabi-v7a", "x86_64"}


def expected_entry(artifact: Path, abi: str) -> str:
    root = "base/lib" if artifact.suffix.lower() == ".aab" else "lib"
    return f"{root}/{abi}/{LIBRARY_NAME}"


def check_artifact(artifact: Path, expected_abis: set[str]) -> None:
    if artifact.suffix.lower() not in {".apk", ".aab"}:
        raise RuntimeError(f"{artifact}: expected an APK or AAB.")
    if not artifact.is_file():
        raise RuntimeError(f"{artifact}: artifact does not exist.")
    try:
        with zipfile.ZipFile(artifact) as archive:
            entries = set(archive.namelist())
    except zipfile.BadZipFile as error:
        raise RuntimeError(f"{artifact}: artifact is not a valid ZIP archive.") from error

    missing = [expected_entry(artifact, abi) for abi in sorted(expected_abis)
               if expected_entry(artifact, abi) not in entries]
    if missing:
        raise RuntimeError(
            f"{artifact}: missing {LIBRARY_NAME} for required ABI(s): " + ", ".join(missing)
        )
    print(f"Verified {LIBRARY_NAME} for {', '.join(sorted(expected_abis))}: {artifact}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--abis", required=True,
                        help="Comma-separated expected Android ABIs (arm64-v8a,armeabi-v7a,x86_64).")
    parser.add_argument("artifacts", nargs="+", type=Path)
    args = parser.parse_args()
    expected_abis = {value.strip() for value in args.abis.split(",") if value.strip()}
    if not expected_abis or not expected_abis <= SUPPORTED_ABIS:
        parser.error(f"--abis must be a non-empty subset of {sorted(SUPPORTED_ABIS)}")
    try:
        for artifact in args.artifacts:
            check_artifact(artifact, expected_abis)
    except (OSError, RuntimeError) as error:
        print(f"YARA-X packaging verification FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
