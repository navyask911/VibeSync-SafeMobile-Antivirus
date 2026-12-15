# Debug-only Drebin-215 package-group JSONL export

## Purpose

The debug Tools Hub exposes a visible, user-triggered **Research APK feature export**
action. It writes `android-groups.jsonl` through Android's document picker.
Each line is one APK package group. The installed-package UI path emits opaque
ordinal IDs; the benchmark path accepts the exact supplied sample ID and named
APK files from the benchmark's app-private staging directory. Both paths use
the same frozen Android extractor for private Phase 1 reference parity work.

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

Every non-empty line contains exactly these eight fields:

```json
{
  "sample_id": "opaque-pilot-0001",
  "apk_group_sha256": "64 lowercase hexadecimal characters",
  "component_group_hash": "64 lowercase hexadecimal characters",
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

### Package-group digests

For each group, the exporter hashes the bytes of every APK component
independently. The existing `apk_group_sha256` is preserved: sort the
lowercase component SHA-256 strings lexicographically, join them with LF
separators and include one trailing LF byte, then SHA-256 that UTF-8 byte
sequence.

The additional `component_group_hash` follows the reference component-record
contract. Sort records lexicographically by safe component filename, encode
each record as `component_name + TAB + lowercase_component_sha256`, join
records with LF separators and do not add a trailing LF, then SHA-256 the
UTF-8 bytes. For the benchmark's base-only input, the component name is the
staged filename (for example, `b0000.apk`). Component names are inputs to the
digest only; neither names nor paths are serialized.

Both hashes are null when a component cannot be resolved or hashed. When the
components are all available and hashed, both hashes are retained even if
static feature extraction returns an unscannable result.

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

The installed-package UI export uses deterministic opaque ordinal IDs
(`opaque-pilot-0001`, etc.). The benchmark export preserves the sample IDs
supplied in `batch.json` (for example `b0000` or `m0000`) and reads the
corresponding named `.apk` files in the same app-private directory used by
`IndustryBenchmarkInstrumentedTest`. The benchmark invokes parity export
before it deletes each batch. Its per-shard artifact contains the Android
JSONL plus scan-result metadata, not APK binaries. The pinned plan preserves
the sample IDs, source URLs and SHA-256 values so the reference workflow can
re-download and verify the exact input bytes. Pair rows by `sample_id` and
compare `component_group_hash`; `apk_group_sha256` remains a separate,
backward-compatible digest.

## ML/release guardrails

This tool does not change model lifecycle state or release approval. The
pinned `v1.0.1-model` TFLite asset and its SHA-256
`8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061`,
the frozen feature schema, `approve_release=false`,
`MODEL_STATUS="research_candidate"`, `MODEL_VALIDATED=false`, and
`MODEL_PRODUCTION_READY=false` remain unchanged. Feature-vector export is
parity evidence only; it is not model validation, detection efficacy evidence,
or permission to activate ML.
