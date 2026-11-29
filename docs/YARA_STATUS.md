# YARA-X status and rule provenance

**Production package-scan path: WIRED.** PackageScanner uses the native YARA-X scanner (Compiler -> Rules -> Scanner) for APK DEX/component content. The production scanner compiles the generated compressed asset at:

- Source reviewed in: app/src/main/raw_assets/yara/safemobile_android_dex.yar
- Packaged asset: assets/yara/safemobile_android_dex.yar.dat
- Packaging: packageProtectedSecurityAssets GZIP-compresses the raw source during the Android build.
- Runtime: YaraRuleManager GZIP-decodes this asset, validates UTF-8 and size, and compiles it once per process.
- The obsolete yara_rules/placeholder.yar is not loaded and has been removed.

The shipped bundle currently contains five DEX-focused advisory heuristics adapted from the MIT-licensed Takopii detection rules (source revision documented in NOTICE and docs/THIRD_PARTY_LICENSES.md). Each rule sets metadata classification=suspicious and a low/medium/high severity. A YARA heuristic alone contributes SUSPICIOUS, not a definitive THREAT. YARA plus ML probability >= 0.85 can contribute an ENSEMBLE THREAT under ThreatEnsembleEvaluator; exact hash and conclusive signals retain precedence.

## Runtime limits and evidence

- Native YARA-X rules parse and execute locally; no network access is performed.
- APK ZIP/DEX extraction is bounded and runs on scan dispatchers.
- Missing or invalid rule assets, parser/compile errors, native library failures and scan errors are represented as DISABLED or NOT_SCANNED, never silently treated as a clean match.
- The synthetic DEX instrumentation test exercises the compressed production asset via YaraScanner.scanComponent and verifies a suspicious result.
- Five heuristic rules are not a broad or independently validated malware signature corpus. TPR, FPR, precision, recall and family coverage are NOT MEASURED without authorized APK corpora and physical-device runs.

## Other YARA-related paths

BundledYaraEngine remains a legacy local capability/smoke-test path and also reads the compressed raw asset. It is not the YARA-X compiler used by PackageScanner.

User-selected YARA imports are stored under app-private no-backup storage as PENDING / NOT EXECUTED. Imported text is not loaded into the production scanner or executed. Bundled rules are authenticated as part of the signed APK; there is no separate hot-update rule feed.

## Provenance

The five bundled rules are adapted from MIT-licensed Takopii rules (banker-shape, dynamic DEX loader anti-forensics, RAT capability combination, TOTP scraping and dropper configuration patterns). Preserve MIT attribution and warranty text in NOTICE and docs/THIRD_PARTY_LICENSES.md. These are heuristic behavior patterns, not verified family-specific signatures.

The offline definition bundle is separately packaged as assets/offline-threat-definitions.json.dat; its current raw content is the EICAR test SHA-256 fixture. The mock HSB bundle is separately packaged as assets/signatures/mock_signatures.hsb.dat and is also a single EICAR fixture. Neither is a representative production threat database. A signed production hash database is a distinct data source and must be evaluated independently.
