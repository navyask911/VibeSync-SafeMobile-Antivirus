# Drebin-215 research model and activation gates

## Current status

- **Runtime role:** local research/advisory probability only; not an independently validated production classifier.
- **Metadata gate:** `trained=true`, `validated=false`, `production_ready=false`, `dummy_untrained=false`, `status=research_candidate`.
- **Production ML readiness:** **NOT APPROVED**. The Android production-readiness gate in `MachineLearningScanner` remains closed. Its explicit research path may be used for controlled validation only.
- **Current app behavior:** `PackageScanner` obtains ML evidence only through `MachineLearningScanner.scanForProtection()`. That central entry point accepts validated-advisory or production availability only; the current research candidate is not used in normal package scans. Controlled benchmark callers use the separate research-only API. Exact hash and conclusive YARA detections retain precedence. In validated-advisory mode, ML alone can only produce `SUSPICIOUS`; a `THREAT` requires both the higher ML score and qualifying independent YARA evidence.

A verified SHA-256, a valid TFLite flatbuffer, and a matching tensor shape establish **artifact integrity and runtime compatibility only**. They do not establish feature-extractor parity, classifier quality on contemporary APKs, calibration, or production readiness.

## Immutable Android handoff contract

- Source repository: [SafeMobile ML research repository](https://github.com/navyask911/safemobile-Antivirus-Trained-ML-Data-of-Android-malware).
- Pinned release: [`v1.0.1-model`](https://github.com/navyask911/safemobile-Antivirus-Trained-ML-Data-of-Android-malware/releases/tag/v1.0.1-model), tag commit `2ba34602a344183313ac9fb8b6fe2f9060a1b7a6`.
- Model asset: `malware_model.tflite`, **18,584 bytes**, SHA-256 `8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061`.
- Schema asset: `feature_schema.json`, **215 ordered features** keyed `"0"` through `"214"`, SHA-256 `ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac`.
- Tensor contract: **[1, 215] FLOAT32 input → [1, 1] FLOAT32 output**.
- The model report's threshold is **0.5**. This is publisher metadata, not the app's final verdict threshold. The validated-advisory ensemble uses **0.50** as its ML-only `SUSPICIOUS` review floor and requires a score **>=0.85 plus qualifying YARA evidence** for ensemble `THREAT`.
- Gradle downloads the two assets into the ignored local `app/src/main/assets/` workspace and verifies size, TFL3 header, and both SHA-256 pins before `preBuild`. The binaries are not committed to this Android repository.

## Historical result and current promotion gate

The published bundle reports **97.450034% historical accuracy** on its Drebin holdout. That figure is a dataset-specific research result; it is not SafeMobile's measured TPR/FPR, modern Android malware accuracy, independent certification, or evidence of zero-day detection.

The ML repository's merged PR #40 now requires accuracy >=95.0%, recall >=90.0%, and FPR <=1.0% for advisory eligibility (<=0.5% for production-metric eligibility), plus explicit approve_release=true before a release. The prior 96.8298% Drebin candidate had no calibration-selected threshold meeting FPR and recall together. The latest published Android asset remains the immutable v1.0.1-model release; the merged quality-gate tooling alone does not set Android validation flags.

The rejected 19,768-byte candidate is not the Android handoff and must not replace the pinned 18,584-byte `v1.0.1-model` bundle. The published tag, model bytes and feature schema remain the immutable research reference. The current app exposes this bundle only to controlled research/benchmark callers; normal PackageScanner scans discard research-candidate scores. No new model was promoted by that run.

## Production-readiness blockers

Do not set `MODEL_VALIDATED=true`, `MODEL_PRODUCTION_READY=true`, or `production_ready=true` until all required evidence is reviewed and approved:

1. **Threshold-aware ML repository gate:** a candidate must meet accuracy >=95.0%, recall >=90.0%, and FPR <=1.0% for advisory or <=0.5% for production-metric eligibility at a threshold selected on calibration data, then pass independent fixed-holdout evaluation. The ML repository's merged PR #40 also requires explicit `approve_release=true` before publication. The historical 96.8298% candidate had no eligible calibration threshold meeting both advisory FPR and recall; a numeric accuracy pass alone is insufficient.
2. **Extractor parity:** Android's manifest/DEX extractor must be compared feature-by-feature with the training extractor on a fixed, reproducible APK fixture corpus. The 215-key schema pin and unit tests do not prove extractor parity.
3. **Device performance:** representative live Android device measurements must establish end-to-end inference latency, peak memory, stability and timeout behavior across supported API levels and relevant OEMs. CI emulator tensor compatibility is not a substitute.
4. **Independent evaluation:** contemporary and appropriately separated datasets, per-family results, false-positive analysis, threshold calibration and confidence intervals must be reviewed before any production claim.

Until then, keep the model labelled `research_candidate`, `validated=false`, and `production_ready=false`. Existing hash matching, YARA detection, scan completion semantics, and fail-closed model fallbacks remain authoritative.


## Explicit runtime lifecycle states

\`MachineLearningScanner.availability()\` verifies lifecycle metadata and the
pinned model/schema bytes, then returns one state:

| State | Required metadata | Normal PackageScanner scoring |
|---|---|---|
| \`UNAVAILABLE\` | Missing/invalid assets, untrained/dummy model or inconsistent metadata | No |
| \`RESEARCH_CANDIDATE\` | trained, not validated, not production-ready, status \`research_candidate\` | No; controlled research API only |
| \`VALIDATED_ADVISORY\` | trained, validated, not production-ready, status \`validated_advisory\` | Yes; advisory fusion only |
| \`PRODUCTION\` | trained, validated, production-ready, status \`active\` | Yes; production-approved fusion |

The validated-advisory state intentionally does **not** require
\`MODEL_PRODUCTION_READY=true\`. Setting only \`MODEL_VALIDATED=true\` or only
\`MODEL_PRODUCTION_READY=true\` does not activate a scoring mode. Unknown or
contradictory flag/status combinations fail closed.

The app currently remains:
\`MODEL_STATUS="research_candidate"\`,
\`MODEL_TRAINED=true\`,
\`MODEL_VALIDATED=false\`,
\`MODEL_PRODUCTION_READY=false\`,
\`MODEL_DUMMY_UNTRAINED=false\`.
The merged ML repository PR #40 introduces the 95.0% accuracy, 90.0%
recall, FPR <=1.0% advisory / <=0.5% production-metric gates and the manual
\`approve_release=true\` publication guard. That tooling does not validate the
pinned Android asset or change these app flags.

\`ThreatEnsembleEvaluator\` receives the central scanner availability token and
discards probabilities not tagged validated-advisory or production. The
advisory review floor is 0.50; the higher 0.85 threshold still requires
qualifying independent YARA evidence for \`THREAT\`. ML alone never produces a
standalone \`THREAT\`.

## Reproduce and verify the build-time download

From the Android repository root:

```bash
./gradlew --no-daemon :app:downloadMlAssets

sha256sum app/src/main/assets/model.tflite
# expected: 8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061

sha256sum app/src/main/assets/feature_schema.json
# expected: ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac

./gradlew --no-daemon clean assembleDebug
```

The build-time bridge verifies the pinned assets and input/output contract. It does not certify the model as production-ready.
