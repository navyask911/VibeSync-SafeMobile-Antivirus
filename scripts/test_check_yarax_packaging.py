#!/usr/bin/env python3
"""Regression tests for YARA-X ABI packaging validation."""
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_yarax_packaging import verify_artifact


class YaraXPackagingTest(unittest.TestCase):
    def make_artifact(self, root: Path, suffix: str, entries: list[str]) -> Path:
        artifact = root / f"test{suffix}"
        with zipfile.ZipFile(artifact, "w") as archive:
            for entry in entries:
                archive.writestr(entry, b"native-library")
        return artifact

    def test_arm_apk_requires_both_arm_abis(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.make_artifact(
                Path(directory), ".apk",
                [
                    "lib/arm64-v8a/libyarax_android.so",
                    "lib/armeabi-v7a/libyarax_android.so",
                ],
            )
            self.assertEqual(
                2, len(verify_artifact(artifact, {"arm64-v8a", "armeabi-v7a"}))
            )

    def test_arm_aab_uses_base_module_native_path(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.make_artifact(
                Path(directory), ".aab",
                [
                    "base/lib/arm64-v8a/libyarax_android.so",
                    "base/lib/armeabi-v7a/libyarax_android.so",
                ],
            )
            self.assertEqual(
                2, len(verify_artifact(artifact, {"arm64-v8a", "armeabi-v7a"}))
            )

    def test_missing_abi_fails_even_when_another_abi_is_present(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.make_artifact(
                Path(directory), ".apk",
                ["lib/arm64-v8a/libyarax_android.so"],
            )
            with self.assertRaisesRegex(RuntimeError, "armeabi-v7a"):
                verify_artifact(artifact, {"arm64-v8a", "armeabi-v7a"})

    def test_debug_apk_can_require_emulator_and_phone_abis_together(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = self.make_artifact(
                Path(directory), ".apk",
                [
                    "lib/arm64-v8a/libyarax_android.so",
                    "lib/armeabi-v7a/libyarax_android.so",
                    "lib/x86_64/libyarax_android.so",
                ],
            )
            self.assertEqual(
                3,
                len(verify_artifact(
                    artifact, {"arm64-v8a", "armeabi-v7a", "x86_64"}
                )),
            )


if __name__ == "__main__":
    unittest.main()
