#!/usr/bin/env python3
"""Unit tests for the final YARA-X APK/AAB packaging verifier."""
from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_yarax_packaging import check_artifact


class YaraXPackagingCheckTest(unittest.TestCase):
    def archive(self, root: Path, suffix: str, entries: list[str]) -> Path:
        artifact = root / f"sample{suffix}"
        with zipfile.ZipFile(artifact, "w") as archive:
            for entry in entries:
                archive.writestr(entry, b"jni")
        return artifact

    def test_arm_apk_requires_both_arm_libraries(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.archive(Path(directory), ".apk", [
                "lib/arm64-v8a/libyarax_android.so",
                "lib/armeabi-v7a/libyarax_android.so",
            ])
            check_artifact(artifact, {"arm64-v8a", "armeabi-v7a"})

    def test_arm_app_bundle_uses_base_module_library_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.archive(Path(directory), ".aab", [
                "base/lib/arm64-v8a/libyarax_android.so",
                "base/lib/armeabi-v7a/libyarax_android.so",
            ])
            check_artifact(artifact, {"arm64-v8a", "armeabi-v7a"})

    def test_missing_abi_library_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.archive(Path(directory), ".apk", [
                "lib/arm64-v8a/libyarax_android.so",
            ])
            with self.assertRaisesRegex(RuntimeError, "armeabi-v7a"):
                check_artifact(artifact, {"arm64-v8a", "armeabi-v7a"})

    def test_x86_64_emulator_apk_is_checked_independently(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.archive(Path(directory), ".apk", [
                "lib/x86_64/libyarax_android.so",
            ])
            check_artifact(artifact, {"x86_64"})


if __name__ == "__main__":
    unittest.main()
