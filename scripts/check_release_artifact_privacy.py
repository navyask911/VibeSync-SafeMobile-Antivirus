#!/usr/bin/env python3
"""Verify Play artifacts omit the signed hash database and unapproved analytics/crash SDKs."""
from pathlib import Path
import gzip
import os
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APK_ROOT = ROOT / "app" / "build" / "outputs" / "apk"
BUNDLE_ROOT = ROOT / "app" / "build" / "outputs" / "bundle"
BAD_MARKERS = (
    b"com/google/firebase",
    b"com/facebook/ads",
    b"com/facebook/appevents",
    b"com/facebook/analytics",
    b"com/segment/analytics",
    b"com/mixpanel/android",
    b"io/sentry",
    b"com/bugsnag",
)
FORBIDDEN_DB_ASSETS = (
    "safe-mobile-hashdb.bundle.zip",
    "hashes.hsb",
    "hashes.hsb.sig",
    "malware_hashes.hsb",
    "malware_hashes.sig",
)
PROTECTED_GZIP_ASSETS = (
    ("yara/safemobile_android_dex.yar.dat", "yara/safemobile_android_dex.yar"),
    ("offline-threat-definitions.json.dat", "offline-threat-definitions.json"),
    ("signatures/mock_signatures.hsb.dat", "signatures/mock_signatures.hsb"),
)

def fail(message):
    print("Release privacy check FAILED: " + message, file=sys.stderr)
    raise SystemExit(1)

if sys.argv[1:] not in ([], ["--offline-only"]):
    fail("Usage: check_release_artifact_privacy.py [--offline-only]")
offline_only = sys.argv[1:] == ["--offline-only"]

sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
aapt = shutil.which("aapt")
if not aapt and sdk:
    candidates = sorted((Path(sdk) / "build-tools").glob("*/aapt"))
    if candidates:
        aapt = str(candidates[-1])
if not aapt:
    fail("aapt was not found; cannot inspect APK manifests.")

offline_apks = list((APK_ROOT / "offline" / "release").glob("*.apk"))
feed_apks = list((APK_ROOT / "feed" / "release").glob("*.apk"))
# Production release outputs use the feed flavor so configured online sync is
# available when explicitly enabled. Local scanners and cached indicators remain
# usable without connectivity. --offline-only is retained for explicit offline
# development/fallback audits; it is not part of default release outputs.
release_apks = offline_apks if offline_only else feed_apks
release_variants = ("offlineRelease",) if offline_only else ("feedRelease",)
expected_aab_prefix = "app-offline-release" if offline_only else "app-feed-release"
release_bundles = sorted(
    artifact
    for variant in release_variants
    for artifact in (BUNDLE_ROOT / variant).glob("*.aab")
)
if not release_apks:
    if offline_only:
        fail("offline-only APK is missing; did assembleOfflineRelease run?")
    fail("live-feed release APK is missing; did assembleFeedRelease run?")
if not any(p.name.lower().startswith(expected_aab_prefix) for p in release_bundles):
    fail(("offline-only" if offline_only else "live-feed") + " release AAB is missing.")

def has_false_boolean_attribute(xmltree_dump, attribute):
    return re.search(
        rf"android:{re.escape(attribute)}\b[^\n]*?(?:\(type 0x12\)\s*0x0\b|=\s*false\b)",
        xmltree_dump, flags=re.IGNORECASE
    ) is not None

def inspect_artifact(path):
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            asset_roots = ("assets/", "base/assets/")
            for name in names:
                basename = name.rsplit("/", 1)[-1]
                if basename in FORBIDDEN_DB_ASSETS and name.startswith(asset_roots):
                    fail(path.name + " contains forbidden bundled database asset: " + name)

            # Protected threat-rule sources must be shipped only as GZIP assets.
            for compressed_path, raw_path in PROTECTED_GZIP_ASSETS:
                compressed_names = [root + compressed_path for root in asset_roots]
                raw_names = [root + raw_path for root in asset_roots]
                present_compressed = [name for name in compressed_names if name in names]
                present_raw = [name for name in raw_names if name in names]
                if len(present_compressed) != 1:
                    fail(path.name + " must package exactly one compressed security asset: " + compressed_path)
                if present_raw:
                    fail(path.name + " contains an uncompressed protected source asset: " + present_raw[0])
                try:
                    expanded = gzip.decompress(archive.read(present_compressed[0]))
                except (OSError, EOFError) as error:
                    fail(path.name + " contains an invalid GZIP security asset " + compressed_path + ": " + str(error))
                if not expanded:
                    fail(path.name + " contains an empty decompressed security asset: " + compressed_path)

            for name in names:
                if name.endswith(".dex"):
                    data = archive.read(name)
                    for marker in BAD_MARKERS:
                        if marker in data:
                            fail(path.name + " contains unapproved legacy ad/analytics/crash SDK marker " + marker.decode())
                    if b"mb-api.abuse.ch" in data or b"bazaar.abuse.ch" in data:
                        fail(path.name + " contains a direct MalwareBazaar runtime endpoint.")
    except zipfile.BadZipFile:
        fail("Cannot read release archive: " + str(path))

def check_permissions(apk):
    result = subprocess.run([aapt, "dump", "permissions", str(apk)], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        fail("aapt could not read " + apk.name + ": " + result.stderr.strip())
    if "android.permission.INTERNET" not in result.stdout:
        fail(apk.name + " must declare INTERNET for the GitHub Releases signed-database updater.")
    if "com.android.vending.BILLING" not in result.stdout:
        fail(apk.name + " must include Google Play Billing for the optional Pro purchase flow.")
    if any(permission in result.stdout for permission in (
            "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION")):
        fail(apk.name + " must not gain location permissions.")
    manifest = subprocess.run([aapt, "dump", "xmltree", str(apk), "AndroidManifest.xml"],
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if manifest.returncode:
        fail("aapt could not inspect the manifest for " + apk.name)
    for attribute in ("allowBackup", "fullBackupContent", "hasFragileUserData"):
        if not has_false_boolean_attribute(manifest.stdout, attribute):
            fail(apk.name + " must explicitly set android:" + attribute + "=false.")
    if "android:dataExtractionRules" not in manifest.stdout:
        fail(apk.name + " must reference dataExtractionRules.")
    if "com.google.android.play.billingclient.version" not in manifest.stdout or "9.1.0" not in manifest.stdout:
        fail(apk.name + " must contain the supported Play Billing 9.1.0 manifest metadata.")
    if "com.google.android.gms.ads.APPLICATION_ID" not in manifest.stdout:
        fail(apk.name + " must declare the AdMob APPLICATION_ID metadata.")

    # The manifest now references @string/admob_app_id. aapt's xmltree dump
    # therefore reports a compiled resource reference rather than embedding
    # the literal App ID in AndroidManifest.xml. Verify the packaged resource
    # table as well as the manifest metadata instead of searching the manifest
    # dump for the raw string.
    resources = subprocess.run([aapt, "dump", "--values", "resources", str(apk)], text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if resources.returncode:
        fail("aapt could not inspect resources in " + apk.name + ": " + resources.stderr.strip())
    if (
        "string/admob_app_id" not in resources.stdout
        or "ca-app-pub-4783826505860771~3262295335" not in resources.stdout
    ):
        fail(apk.name + " must package string/admob_app_id with the approved AdMob App ID.")
    if "com.google.android.gms.permission.AD_ID" not in result.stdout:
        fail(apk.name + " must declare the Advertising ID permission for its disclosed Free-tier ad SDK.")
    if "android.permission.MANAGE_EXTERNAL_STORAGE" in result.stdout or "android.permission.READ_EXTERNAL_STORAGE" in result.stdout:
        fail(apk.name + " declares broad/legacy storage access; use the SAF.")
    inspect_artifact(apk)

for artifact in release_apks:
    check_permissions(artifact)
for artifact in release_bundles:
    inspect_artifact(artifact)

if offline_only:
    print("Offline-only development artifact privacy checks passed: signed APK/AAB omit bundled databases and direct MalwareBazaar endpoints.")
else:
    print("Live-feed release privacy checks passed: the feed APK and AAB omit bundled databases and direct MalwareBazaar endpoints.")
