# SafeMobile Industry Benchmark Report

Read-only Android emulator APK scans (samples NEVER installed/executed). THREAT counts as a confirmed detection; SUSPICIOUS counts only for triage.

## Benchmark result

~~~json
{
  "benign_apps": 200,
  "fpr_percent": 0.0,
  "malicious_apps": 100,
  "mean_latency_ms": 256.0,
  "ml_samples_scored": 0,
  "not_scanned": 0,
  "plan_sha256": "f241cd05c77cfac5e7ecd46b25cd962bbfa573ba3114358545b3f9769fcd8bb6",
  "provenance": {
    "byte_validated_malware_apks": 100,
    "commit": "3c574777b70ffda9253de435190e5384b6e8619f",
    "fdroid_benign_target": 200,
    "fdroid_index_sha256": "c58c02c338239f577b52717c44260ddf6d8965ca1d35bb9f0fff67aaa9e2d974",
    "label_limitations": "GitHub malware corpus/F-Droid source labels are not independently validated ground truth",
    "malware_license": "Research-only, source-derived labels; binary redistribution prohibited",
    "malware_manifest_sha256": "4423780703567161f95c9f6589c1e5d0eff56805bd18cbfed074090becb62508",
    "malware_name": "500 GitHub-hosted Android malware research candidates",
    "malware_revision": "Pinned source commit cf802c63baf8d435e8d4e663a24187056be3918a",
    "malware_source": "https://github.com/MalwareSamples/Android-Malware-Samples",
    "malware_source_commit": "cf802c63baf8d435e8d4e663a24187056be3918a",
    "rejected_malware_candidates": 0
  },
  "research_ml_fpr_percent": null,
  "research_ml_samples_scored": 207,
  "research_ml_threshold": 0.5,
  "research_ml_tpr_percent": null,
  "status": "MEASURED",
  "timestamp_utc": "2026-12-16T16:40:28.967588+00:00",
  "total_apps": 300,
  "tpr_percent": 0.0,
  "triage_fpr_percent": 9.0,
  "triage_tpr_percent": 13.0,
  "yara_states": [
    "MATCHES",
    "NO_MATCH"
  ]
}
~~~

Research ML scores are independent of production threat verdicts; ML-only rates are shown only if every benchmark sample was scored. Models/definitions not active in the scanned build cannot contribute to measured efficacy. Results apply only to this corpus, emulator and commit.
