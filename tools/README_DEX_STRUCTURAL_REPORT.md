# DEX structural report — Phase 1

This is a research-only utility outside all Android application source sets.
It is not imported by Gradle, production scanners, YARA, hash database, ML
inference or app runtime. It uses the existing pinned Androguard 4.1.4 and
psutil 7.0.0 private-analysis dependency set.

## Normalized schema

Every sample record contains sample_id, source label, analysis_status and:

- dynamic_loading: source_category (assets/local_storage/remote/unknown),
  source_categories_observed, loader_api_present, reflection_api_present,
  reflection_targets_resolved, payload_decoded, integrity_verified,
  confidence and limitations.
- capture_to_network: capture_api_present, sink_api_present,
  reachable_path_approx, path_kind, confidence and limitations.
- overlay: overlay_created_evidence, target_app_context,
  credential_interception_semantics, confidence and limitations.
- config_to_execution: config_retrieval, payload_write,
  executable_load_or_install, confidence and limitations.
- structural_metrics: method count, internal call-edge count, native-library
  presence and an obfuscation indicator.
- limitations: dynamic dispatch, reflection, native/JNI behavior, obfuscation,
  runtime state, network responses and lack of register-level data-flow proof.

The call graph is built from static invoke instructions. Source categories,
decoder indicators and integrity indicators count only when their methods
share an undirected internal call-graph component with a loader API. This is
still approximate and does not verify actual payload origin. The
reachable_path_approx field similarly means capture and sink methods share a
component; it is not taint analysis and does not prove captured content reaches
a network sink. Literal reflection-name overlap is reported only as a
candidate: reflection_targets_resolved remains false unless register/argument
data-flow is implemented. Confidence labels describe static evidence strength,
not malware verdict confidence.

## Run locally

Install the isolated dependencies:

    python -m pip install -r tools/requirements-static-dex-audit.txt

Supply the pinned source plan and only the selected locally staged APKs:

    python tools/dex_structural_report.py \
      --plan-json <private>/plan.json \
      --apk-root <private>/apks \
      --sample-ids-file tools/dex_structural_subset.sample_ids.txt \
      --source-plan-run-id 50075222629 \
      --diagnostic-run-id <run-id> \
      --output-json <private-output>/dex-structural-report.json \
      --output-markdown <private-output>/DEX_STRUCTURAL_REPORT.md

The runner does not download samples or access a network endpoint. It verifies
the selected APK SHA-256 values against the immutable plan in memory, then
exports no digest values.

## CI subset

The diagnostic workflow stages 35 samples (13 benign, 22 malicious) from the
pinned 300-APK source plan: ten benign DCL hits, twenty malicious DCL hits,
three additional benign RAT hits and five malicious RAT hits. The three
overlapping malicious records are deduplicated. Only normalized JSON and
Markdown are uploaded; source plan and APKs are deleted from the ephemeral
runner in an always-run cleanup step.

## Privacy and production boundary

Reports contain only benchmark sample IDs, source labels, categorical
findings, booleans, confidence, limitations and aggregate counts. They exclude
APK/DEX bytes, hashes, package identifiers, class/method names, descriptors,
raw DEX strings, URLs/domains/IPs, manifest component names, file paths and
user data. APKs are never installed or executed. No YARA rules are generated
or modified. This tool is not part of production scanning or ML inference.
Corpus labels are not independently adjudicated ground truth.


## Phase 2 Option B — full 300-sample corpus

The dedicated workflow
.github/workflows/dex-structural-phase2-option-b.yml runs the pinned
300-sample inventory from source plan run 50075222629 (200 benign F-Droid
samples and 100 source-derived malware candidates). It stages all APKs in an
ephemeral runner, validates each digest against the plan, and parses every DEX
locally with the same isolated analyzer. It also downloads the ten existing
benchmark shard artifacts and reduces their Android metadata to only
sample_id and the categorical FEATURES / UNSCANNABLE status. Hashes,
feature vectors and other shard fields are discarded from that map.

The pinned benchmark shards currently report 204 FEATURES and 96
UNSCANNABLE samples (benign: 112 / 88; malicious: 92 / 8). This is the
measured split for source plan run 50075222629; it is not assumed to be
207 / 93. Prevalence tables include source-label, Android-status and
label-by-status breakdowns. Denominators include only successfully parsed
samples; parser errors and sample IDs are listed separately.

Run the full corpus with:

    python tools/dex_structural_report.py \
      --plan-json <private>/plan.json \
      --apk-root <private>/apks \
      --all-samples \
      --android-status-json <private>/android-status.json \
      --source-plan-run-id 50075222629 \
      --diagnostic-run-id <run-id> \
      --output-json <private-output>/dex-structural-report.json \
      --output-markdown <private-output>/DEX_STRUCTURAL_REPORT.md

Network access is used only by the separate APK/artifact staging steps. The
analyzer itself has no network access, and APKs are never installed or
executed. Only normalized JSON and Markdown reports are uploaded. The workflow
is research-only and does not modify production YARA, the hash database, ML
guards, thresholds or model flags.
