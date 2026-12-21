# SafeMobile Industry Benchmark Report

Read-only Android emulator APK scans (samples NEVER installed/executed). THREAT counts as a confirmed detection; SUSPICIOUS counts only for triage.

## Benchmark result

~~~json
{
  "benign_apps": 200,
  "fpr_percent": 0.0,
  "malicious_apps": 100,
  "mean_latency_ms": 244.24,
  "ml_samples_scored": 0,
  "not_scanned": 0,
  "plan_sha256": "64e8d1083e19ed4a0dd47060e6c3f35faa39767eab2bfbbb5225bb4608571db3",
  "provenance": {
    "byte_validated_malware_apks": 100,
    "commit": "dcfc968730a795fb2545f95ad920e4cdc8c014d0",
    "fdroid_benign_target": 200,
    "fdroid_index_sha256": "20a10e6c511f89f964f086752a296cd2dc318fca104d95c4d152c52fdb567882",
    "label_limitations": "GitHub malware corpus/F-Droid source labels are not independently validated ground truth",
    "malware_license": "Research-only, source-derived labels; binary redistribution prohibited",
    "malware_manifest_sha256": "2bcd312f557dd41e6cb4744a11904f6bdf561b163db78841e86a6ca8fe9df0cc",
    "malware_name": "500 GitHub-hosted Android malware research candidates",
    "malware_revision": "Pinned source commit cf802c63baf8d435e8d4e663a24187056be3918a",
    "malware_source": "https://github.com/MalwareSamples/Android-Malware-Samples",
    "malware_source_commit": "cf802c63baf8d435e8d4e663a24187056be3918a",
    "rejected_malware_candidates": 0
  },
  "research_ml_fpr_percent": null,
  "research_ml_samples_scored": 201,
  "research_ml_threshold": 0.5,
  "research_ml_tpr_percent": null,
  "status": "MEASURED",
  "timestamp_utc": "2026-12-21T11:35:48.524221+00:00",
  "total_apps": 300,
  "tpr_percent": 0.0,
  "triage_fpr_percent": 11.5,
  "triage_tpr_percent": 13.0,
  "yara_states": [
    "MATCHES",
    "NO_MATCH"
  ]
}
~~~

Research ML scores are independent of production threat verdicts; ML-only rates are shown only if every benchmark sample was scored. Models/definitions not active in the scanned build cannot contribute to measured efficacy. Results apply only to this corpus, emulator and commit.
