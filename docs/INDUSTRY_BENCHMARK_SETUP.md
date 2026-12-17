# Phase F — 200–400-APK cloud benchmark

The pilot runs entirely on GitHub Actions in the existing SafeMobile repository. The owner's computer does not need to download malware or run an emulator.

## Set up the sample API secret

Open **Repository Settings → Secrets and variables → Actions → Secrets → New repository secret**. Add the secret named **MALWAREBAZAAR_AUTH_KEY**, obtained from the [official MalwareBazaar API portal](https://bazaar.abuse.ch/api/). Do not paste the key in a commit or public workflow log. MalwareBazaar applies fair-use terms, authentication requirements and daily download limits.

The workflow retrieves a list of up to 1,000 APK candidates through the authenticated get_file_type API, selects 100 distinct SHA-256 hashes and downloads each sample as an encrypted ZIP, using the documented archive password. It verifies every unpacked APK against the manifest and checks ZIP/APK structure. F-Droid supplies a configurable 100, 200 or 300 benign-labelled APK cohort with signed-index hashes. The existing 50001028238 baseline used 200 benign APKs and yielded 112 Android `FEATURES` vectors; choosing 300 increases the available benign cohort to 300 without changing the feature extractor.

**Important:** These are MalwareBazaar/F-Droid source labels, not independent malware adjudication. All malware APKs stay in temporary GitHub runner/emulator storage, are never installed or executed, and are deleted after each batch. No APKs are committed or uploaded in Actions artifacts.

## Run

1. Open [SafeMobile GitHub Actions](https://github.com/navyask911/VibeSync-SafeMobile-Antivirus/actions).
2. Select **Industry Benchmark (200-400 real APKs)**.
3. Select **Run workflow**, branch **main**, and set `fdroid_target` to `100`, `200`, or `300` (default `200`); then confirm. `300` runs 300 benign + 100 malware candidates (400 total).
4. On success, download the **industry-benchmark-report** artifact. A separate publish job commits the verified aggregate Markdown report to main.

The first merge of the updated benchmark workflow to main also triggers the pilot automatically; the action does not run on ordinary source changes.

HTTP 429, quota denial, unavailable APKs, decompression errors, digest mismatches or missing samples are treated as **incomplete**, with clear messages and **no published numeric detection claim**. The workflow uses ten deterministic emulator shards. Each shard processes its share of the F-Droid cohort (10, 20 or 30 benign APKs) plus 10 malware candidates, in separate class batches. At `fdroid_target=300`, each shard handles 30 benign + 10 malware candidates (40 total).

## Interpretation

Confirmed TPR = 100 malware candidates with THREAT / 100. Confirmed FPR = benign-labelled THREAT / 100. SUSPICIOUS is reported separately for triage. Average latency is the mean measured per-file scanner duration on the CI emulator. No fake percentages are allowed.

The app pins an 18,584-byte, 215-feature Drebin TFLite research candidate from the separate ML repository. It is integrity-checked and available to controlled research/benchmark callers, but normal PackageScanner scans do not consume its score while `MODEL_STATUS="research_candidate"` and `MODEL_VALIDATED=false`. A validated-advisory state will permit advisory scoring without setting `MODEL_PRODUCTION_READY=true`; production remains a separate approval. The ML repository's merged quality gate requires accuracy >=95.0%, recall >=90.0%, FPR <=1.0% advisory / <=0.5% production-metric and an explicit release approval. The historical 97.45% Drebin holdout figure is not a SafeMobile APK detection benchmark measurement.

The hidden Settings card is available after seven taps on the version label. It reads a report embedded at build time; install a later version to display subsequently published benchmark results.

## Experimental 215-feature model in this pilot

The 18,584-byte Drebin research model is fetched and checksum verified **at build time**; no network is used for device inference. The app's 215-feature extractor runs on the archived APK, and research-only probabilities are recorded separately. This does **not** activate research predictions in production threat verdicts. The published TPR/FPR from PackageScanner are the current scanner's live results; the report also includes research-only ML coverage and, only if every sample gets a valid research probability, separate ML-only sensitivity/false-positive values. A partial research model evaluation cannot be misrepresented as full-cohort ML efficacy.
