# Candidate model sidecar and split APK validation

> This is a standalone, instrumentation-only validation change targeting `main` (PR #89). It does not depend on PR #90 or PR #91; those runtime changes are reviewed and merged separately after this validation harness.

## Safety boundary

This branch changes instrumentation-only validation. It does not change MachineLearningScanner, production model selection, Gradle asset pins, the offline scanner, AndroidManifest.xml, the published baseline or any activation flags.

The API 35 harness continues to load the pinned v1.0.1-model baseline from app assets. An optional candidate sidecar is loaded separately from the app-scoped external files directory:

- drebin-validation/models/candidate/model.tflite
- Expected size: 18,584 bytes
- Expected SHA-256: 14a85fdd9b2099bcfe08f5513ca45976a94874171b6eaa95b5fbc50bbf948d63
- Expected tensor contract: [1, 215] FLOAT32 -> [1, 1] FLOAT32

Pass the instrumentation argument requireCandidateModel=true to make the sidecar mandatory. A missing file, unexpected size, digest mismatch, tensor mismatch or invalid inference fails the test. Whenever a sidecar is supplied, any failed or out-of-range corpus inference also fails the harness instead of being reported as a successful validation. Candidate inference runs only inside the instrumentation harness, using the same successfully extracted APK or package-group vectors as the baseline probe. It does not call the production scanner.

When the sidecar is not staged, the optional probe reports NOT_SUPPLIED. If only the zero-vector compatibility probe ran, it reports a tensor-only status rather than a corpus pass. A candidate inference pass is not an efficacy or activation gate.

## Base and split package groups

The harness optionally reads drebin-validation/component-groups.jsonl. Each JSONL record describes one package sample:

{"sample_id":"benign-0001","components":[{"component":"base","file":"benign-0001_base.apk","apk_sha256":"<64-hex>"},{"component":"split_config.arm64_v8a","file":"benign-0001_split_config.arm64_v8a.apk","apk_sha256":"<64-hex>"}]}

The component set must contain exactly one base and zero or more split_* entries. Filenames must be safe basenames under drebin-validation/apks; every component is re-hashed before extraction. The group is extracted atomically with DrebinApkExtractor.extract(List<File>, schema); a missing or malformed component makes the package group unscannable, never a partial vector. The JSONL file is bounded to 32 MiB, each record to 128 KiB, and the run to 400 groups / 400 declared APK components. Standalone and split APK files must be non-empty and no larger than 512 MiB before hashing or extraction.

The component-group digest is SHA-256 of UTF-8 records sorted by component name, each encoded as:
component-name, TAB, lowercase APK SHA-256, LF.
The private device report includes component_group_results, each group's digest, exact component hashes, Android status/vector and optional candidate probability. The sanitized summary contains only manifest digest and aggregate group/component counts. Do not upload the full report, vectors, sample identifiers or APK files to CI.

The corpus sample cap is 400 APK components, allowing a 100+ benign and 100+ malware-source pilot with split components. All APKs are statically parsed only; they are never installed or executed.

## Reproduce on Windows PowerShell 5.1

Build/install the offline debug target and instrumentation APK using the Gradle wrapper. Stage the approved candidate artifact at the path above and verify its size and SHA-256 on the workstation before pushing it with ADB. Stage corpus APK components in the app-scoped drebin-validation/apks directory and the JSONL file at drebin-validation/component-groups.jsonl.

Run AndroidJUnitRunner with:
- appCommit=<exact 40-character source commit>
- requireCandidateModel=true
- additionalTestOutputDir=<app-scoped output directory>

The full local report is written to drebin-validation/results/drebin-device-validation.json. The sanitized runner summary is written to the provided additionalTestOutputDir. Pull both with ADB; use only the full local report for the private parity merge.

See the companion ML repository validation guide for the corresponding Androguard 4.1.4 component-group input format, merge and aggregate checks. The PowerShell runbook supplied with this validation task covers APK inventory generation, manifest probe diagnostics, ADB staging, repeated physical-device measurements, memory, thermal and battery snapshots.

## Production readiness remains closed

The model readiness constants remain research_candidate / trained=true / validated=false / production_ready=false / dummy_untrained=false. This branch does not promote the candidate, replace v1.0.1-model, change MIN_ACCURACY=0.9745, modify tags, publish a release or enable telemetry.
