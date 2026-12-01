# Detection metrics

**Detection efficacy status: NOT MEASURED.** The application now has on-device Drebin-215 TFLite inference and YARA-X rule execution wired into the package scan path, but no legally verified contemporary APK corpus has been run end-to-end on a representative device matrix. Do not infer TPR, FPR, precision, recall or accuracy from the presence of the model, a valid FlatBuffer, the EICAR fixture, or synthetic parser tests.

Last implementation review: 2026-11-29.

## Runtime wiring status

| Engine / output | Implementation status | Runtime behavior / limit |
|---|---|---|
| Drebin-215 feature extraction | WIRED | Parses manifest permissions, intent actions, declared app components, classes*.dex, method references/calls and DEX strings. Installed package analysis uses the base APK plus available splits atomically. Invalid/incomplete extraction returns an explicit unscannable result, not a zero vector. |
| TFLite model | WIRED — ADVISORY | The app verifies the immutable v1.0.1-model baseline size, TFL3 header, SHA-256, and [1,215] FLOAT32 -> [1,1] FLOAT32 tensor contract. The asset is memory-mapped and the interpreter is reused. The model remains research_candidate, not independently validated or production-ready. |
| ML score | EXPOSED | Probability is retained in ScanResult.mlProbability and the risk report. Values are local diagnostics; no sample vectors or scores are uploaded. |
| ML-only verdict | REVIEW ONLY | 0.50 <= ML probability <= 1.00 may produce SUSPICIOUS. ML alone, including scores above 0.85, cannot create THREAT. |
| YARA-X | WIRED | The native YARA-X engine compiles the compressed production source yara/safemobile_android_dex.yar.dat (five DEX-focused heuristic rules). The placeholder YARA source is not used. These rules are heuristic signals, not independently validated signatures. |
| Ensemble THREAT threshold | CORROBORATED ONLY | A qualifying YARA-X signal plus ML probability >= 0.85 may produce THREAT. Exact hash and conclusive YARA detections retain their established precedence. |
| Bundled offline definitions | WIRED | Loader reads Gradle's compressed offline-threat-definitions.json.dat asset. The currently bundled raw definition is the EICAR test SHA-256 fixture, not a broad production malware feed. |
| Bundled mock hash file | TEST FIXTURE ONLY | signatures/mock_signatures.hsb contains the EICAR test SHA-256 record. It must not be described as a representative or production threat database. Signed hash-database capability is a separate feature. |

## Measured detection metrics

| Metric | Value | Interpretation |
|---|---|---|
| Contemporary APK malware TPR / recall | NOT MEASURED | No approved, labeled contemporary malware APK corpus has been paired and evaluated end-to-end. |
| Benign APK FPR | NOT MEASURED | No approved representative benign APK corpus has been run through the full production scan pipeline. |
| Precision / F1 | NOT MEASURED | Requires the same paired labeled APK evaluation. |
| Candidate model fixed-holdout accuracy | 97.450034% (historical research result) | The ML repository reports 1,414 / 1,451 on the fixed Drebin holdout. This is not Android APK parity, modern malware efficacy, or a production validation result. |
| TFLite probability latency / memory | NOT MEASURED HERE | Must be recorded on physical devices using the benchmark harness and exact model SHA. |
| YARA-X TPR / FPR | NOT MEASURED | Rule compilation and execution do not establish effectiveness. |
| EICAR regression | FIXTURE ONLY | The pinned EICAR test hash/payload verifies a harmless test signature path, not malware detection performance. |

## Model and schema provenance

- Runtime bundle: immutable ML repository release v1.0.1-model.
- Model: 18,584 bytes, SHA-256 8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061.
- Schema: 215 ordered names at JSON keys "0" through "214", SHA-256 ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac.
- Tensor contract: [1, 215] FLOAT32 -> [1, 1] FLOAT32.
- MODEL_STATUS="research_candidate", MODEL_VALIDATED=false, MODEL_PRODUCTION_READY=false. Artifact integrity and runtime compatibility are not validation.

## Asset provenance and offline boundary

- Production YARA-X rules are reviewed under app/src/main/raw_assets/yara/safemobile_android_dex.yar and packaged as the generated GZIP asset yara/safemobile_android_dex.yar.dat.
- Offline threat definitions are reviewed under app/src/main/raw_assets/offline-threat-definitions.json and packaged as offline-threat-definitions.json.dat.
- The local mock HSB file is a single EICAR test fixture, not a production signature set.
- APK extraction, TFLite inference and YARA scanning run locally. No background telemetry or passive sample upload is part of these paths.
- The signed hash database is a separate verified-data source; do not infer its readiness or coverage from the mock HSB asset.

## Benchmark procedure

Use the private Drebin device-validation instrumentation harness with a legally authorized APK corpus. Record:
1. At least 100 benign and 100 malware-source APKs, with stable sample IDs, source provenance, SHA-256, and labels held outside Git.
2. Android/reference extractor vector parity for each exact APK SHA, including multidex and base+split package groups.
3. Candidate/baseline model SHA, tensor contract, probability, end-to-end extraction/inference latency, p50/p95/p99, and PSS/native/Java memory.
4. At least three cooled physical-device repetitions across API 26, API 33/34 and API 36, including ColorOS/Oplus and Pixel-class devices.
5. Confusion matrix and per-family TPR/FPR/precision/recall with corpus revision, exact app commit, model SHA and confidence intervals.

Emulator tensor tests and the historical fixed holdout are useful integration evidence but do not substitute for this benchmark. With no verified corpus or physical run, detection metrics remain NOT MEASURED and regression thresholds must not be fabricated.
