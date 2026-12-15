# Debug-only Drebin-215 package-group JSONL export

## Purpose

The debug Tools Hub exposes a visible, user-triggered **Research APK feature export**
action. It writes `android-groups.jsonl` through Android's document picker.
Each line is one installed third-party package group. The exporter is intended
for private Phase 1 Android/reference extractor parity work.

It reuses the same installed-package component resolver
(`resolveDrebinApkComponents`), `MachineLearningScanner.extractFeatureVector`,
frozen `DrebinFeatureContract` schema and `DrebinApkExtractor` used by the
package scan path. A group is passed as one complete ordered base APK plus all
declared split APK files. There is no separate Android extractor implementation.

The exporter does not call `scanResearchCandidate`, `scanForProtection`,
`TfliteInferenceEngine`, or any model probability API. It writes only static
Drebin feature vectors.

## Local/privacy boundary

- The entry is rendered only when `BuildConfig.DEBUG` is true.
- The exporter itself checks `BuildConfig.DEBUG` before doing any work.
- The user explicitly opens the tool, chooses a destination with
  `ACTION_CREATE_DOCUMENT`, and starts the export.
- It is not a worker, scheduled job, background observer, startup action,
  telemetry path, upload, or threat-feed operation.
- APKs are opened read-only for SHA-256 hashing and static ZIP/manifest/DEX
  parsing; they are never installed or executed.
- Package names, app labels, package IDs, filesystem paths, APK content,
  model bytes, predictions and probabilities are not exported.
- The only output is the user-selected JSONL document.

A debug build must include a valid 40-character source commit SHA. The build
resolves `safeMobileSourceCommit` Gradle property, then
`SAFE_MOBILE_SOURCE_COMMIT`, then `GITHUB_SHA`, then local
`git rev-parse HEAD`. Android CI sets `SAFE_MOBILE_SOURCE_COMMIT` to the
actual pull-request head SHA (or pushed commit SHA), avoiding GitHub's
synthetic pull-request merge SHA. Local detached builds can pass
`-PsafeMobileSourceCommit=<40-character-commit-sha>`.

## JSONL schema

Every non-empty line contains exactly these fields:

```json
{
  "sample_id": "fdroid-b0000",
  "apk_group_sha256": "64 lowercase hexadecimal characters",
  "android_app_commit": "40 lowercase hexadecimal characters",
  "android_api_level": 35,
  "android_status": "FEATURES",
  "android_vector": [0, 1],
  "android_reason": null
}
```

The abbreviated vector above is illustrative only. A `FEATURES` row always
contains exactly 215 integer values, each `0` or `1`, in canonical
`assets/feature_schema.json` key order `"0"` through `"214"`. Before
export, the app verifies the schema SHA-256 is
`ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac`
and that the 215 schema indices are complete and unique.

### Package-group digest

For each group, the exporter SHA-256 hashes each APK component independently.
It then sorts the lowercase `(component name, component SHA-256)` pairs by
component name and constructs the exact UTF-8 byte sequence
`name<TAB>digest<LF>` for every pair, including one trailing LF after the
last component. The SHA-256 of those bytes is `apk_group_sha256`.

The names match the independent reference manifest: `base` for the base APK
and `split_0`, `split_1`, etc. for installed split APKs. Staged benchmark
samples use the component name `base` while retaining physical files named
`b####.apk` or `m####.apk`. The digest is independent of package name,
install location and enumeration order. No partial group digest is emitted
when a component cannot be resolved or hashed.

### Unscannable rows

If package component metadata is absent/inconsistent, a component is unreadable,
hashing fails, the full base/split extraction fails, or the extractor returns a
bounded failure, the exporter writes `android_status="UNSCANNABLE"`,
`android_vector=null` and a non-empty `android_reason`. If every component
can be hashed but extraction fails, the complete group digest is still
included. If any component cannot be hashed or resolved, group digest is null.
There are never partial vectors from only the base APK or only a subset of
splits.

## Local pilot bounds

A single export processes at most 400 third-party package groups and at most
400 total APK components, with at most 129 components in one group (the
extractor's 1 base + 128 split bound). If the component cap is reached, the
summary reports truncation. This leaves sufficient capacity for 100+ ordinary
base-only or small-split groups while keeping the operation bounded. Larger
installations can be collected in separate controlled test-device states.

The installed-package UI path continues to use deterministic opaque ordinal
IDs (`opaque-pilot-0001`, etc.). The benchmark path preserves supplied IDs:
F-Droid `b####` maps to `fdroid-b####`, and malware-candidate `m####`
maps to `malware-m####`. These IDs are shared by the pinned plan, the
`component-groups.jsonl` reference manifest and the Android feature
`android-groups.jsonl`. The benchmark runs export before removing the
app-private staged APK files, then pulls the JSONL from the device runner.
Use `apk_group_sha256` as the privacy-preserving join key between Android
and reference vectors.

## ML/release guardrails

This tool does not change model lifecycle state or release approval. The
pinned `v1.0.1-model` TFLite asset and its SHA-256
`8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061`,
the frozen feature schema, `approve_release=false`,
`MODEL_STATUS="research_candidate"`, `MODEL_VALIDATED=false`, and
`MODEL_PRODUCTION_READY=false` remain unchanged. Feature-vector export is
parity evidence only; it is not model validation, detection efficacy evidence,
or permission to activate ML.
