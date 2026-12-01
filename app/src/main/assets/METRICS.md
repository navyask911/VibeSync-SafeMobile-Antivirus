# Detection metrics

**Runtime status:** TFLite Drebin-215 inference and the bundled YARA-X DEX heuristic rules are wired into the on-device package scan path. Runtime availability is not classifier validation or an efficacy claim. The baseline model remains labelled research_candidate; no independent real-APK parity or representative physical-device validation has been approved.

**Empirical effectiveness status:** NOT MEASURED for a validated production corpus. There is no approved, independently adjudicated malware APK split and no >=1,000-sample benign APK corpus for a product-level TPR/FPR claim. The checked-in research dataset is a hash manifest, not an APK binary corpus. CI must not infer effectiveness values from EICAR or synthetic parser fixtures.

Last documentation review: 2026-11-29.
Code snapshot: updated by validation branch fix/2026-11-29-saf-sentinel-ml-runtime; this is a code-review reference, not a benchmark run.

| Metric | Value | Reason / interpretation |
|---|---|---|
| Malware true-positive rate (TPR / recall) | NOT MEASURED | No legally approved labeled APK malware test split and production signature database; no inference of efficacy from hash computation alone. |
| Benign false-positive rate (FPR) | NOT MEASURED | No approved corpus of at least 1,000 benign F-Droid APK binaries has been placed in CI; heuristics have not been evaluated against that corpus. |
| Precision | NOT MEASURED | No paired labeled malware/benign end-to-end corpus run. |
| Per-sample latency | NOT MEASURED | The Phase F harness and reference emulator run have not completed. |
| Peak RSS / additional ML memory | NOT MEASURED | The model is packaged and runtime inference is wired, but no representative physical-device/corpus memory benchmark has been approved. |
| TFLite runtime | WIRED — RESEARCH CANDIDATE | PackageScanner extracts the ordered 215-bit Drebin vector, runs the SHA-256-pinned baseline TFLite model, retains a mapped Interpreter, and attaches the bounded probability to ScanResult / RiskReport. Production validation remains closed. |
| TFLite accuracy / TPR / FPR / precision / recall | NOT MEASURED | The model's historical fixed holdout result is not an app-parity or contemporary APK efficacy measurement. No real paired APK corpus or representative physical-device validation has been approved. |
| YARA-X runtime | WIRED — REVIEW HEURISTICS | PackageScanner uses the bundled, GZIP-protected DEX rule pack generated from the reviewed MIT-licensed source. Matches are advisory/suspicious heuristics; they are not individually declared confirmed malware. |
| YARA TPR / FPR | NOT MEASURED | Rule loading and synthetic smoke tests prove wiring only; no independently labelled product corpus measurement is available. |
| Bundled hash signatures | TEST FIXTURE ONLY | The bundled legacy HSB contains the EICAR test digest; it is not a representative production malware signature corpus. The app can separately restore an authenticated signed hash database when provisioned. |
| Signed hash database TPR / FPR | NOT MEASURED | No representative independently labelled corpus measurement is available; provisioning and activation of a verified signed database is separate from this runtime wiring. |

## Runtime wiring and verdict policy

- Model asset: build-time download of immutable v1.0.1-model, 18,584 bytes, SHA-256 8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061; schema SHA-256 ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac; tensor contract [1,215] FLOAT32 -> [1,1] FLOAT32. The asset is memory-mapped and the Interpreter is reused by the package scanner.
- ML probability threshold: 0.50 raises an advisory SUSPICIOUS result. A score of 0.85 or greater can contribute to THREAT only with qualifying YARA corroboration. ML-only scores remain advisory while independent extractor parity and physical-device validation remain incomplete.
- YARA-X compiles assets/yara/safemobile_android_dex.yar.dat, the compressed copy of the reviewed DEX rule source. The former placeholder YARA-X rule is not shipped as an active rule. The rule pack is a constrained heuristic set, not a broad malware signature database.
- Bundled offline threat definitions are loaded from the generated GZIP asset offline-threat-definitions.json.dat; plain JSON is used only as a compatibility fallback when the compressed asset is absent.
- All inference and rule evaluation are on-device and offline. No new background telemetry or passive contribution path is introduced.

The historical docs/BENCHMARK_REPORT.md is a separate recorded run. It reported zero ML samples scored; these code/runtime changes do not retroactively change that benchmark or authorize replacing its measurements. Re-run the offline benchmark harness on the exact build/device/corpus before publishing any new metric.

## Benchmark provenance

- Malware research dataset identified in `docs/THREAT_DATASET_ATTRIBUTION.md`: Mendeley Data version 1, title “A 200K Malware Hash Dataset with Experimental Splits for Machine Learning Classification”, DOI `10.17632/xv84w8cc72.1`, publisher-declared CC BY 4.0. It is a manifest of hash records, not APK binaries; it is not treated as an operational threat feed or used to claim TPR.
- Benign APK corpus: NOT OBTAINED / NOT MEASURED. No APK binary corpus was bundled into Git or CI.
- Reference device/emulator: NOT MEASURED for the detection benchmark.
- Commit SHA/date for empirical metrics: NOT APPLICABLE UNTIL A BENCHMARK RUN COMPLETES. The snapshot SHA above does not attach any measured metric to itself.

## Regression-gate policy

Phase F will record JSON benchmark output. If legal sample corpora and a verified signature set are supplied to the offline harness, the measured values can be reported with dataset revision, corpus manifest hashes, device/emulator spec, and exact commit SHA. On the first real run, a baseline will be established; regression gates activate after the baseline exists. With missing corpora, metrics remain explicitly NOT MEASURED and no numbers or fake baseline will be emitted.