# SafeMobile Industry Benchmark Report

Read-only Android emulator APK scans (samples NEVER installed/executed). THREAT counts as a confirmed detection; SUSPICIOUS counts only for triage.

## Benchmark result

~~~json
{
  "benign_apps": 200,
  "fpr_percent": 0.0,
  "malicious_apps": 100,
  "mean_latency_ms": 271.7,
  "ml_samples_scored": 0,
  "not_scanned": 0,
  "plan_sha256": "d7b55263189945bf12d1b5a9c78a8a0ae063ae66d6275f45e39f510ab7deb655",
  "provenance": {
    "byte_validated_malware_apks": 100,
    "commit": "27eb19e7bffed151f378e1db9edd8fa07da97466",
    "fdroid_benign_target": 200,
    "fdroid_index_sha256": "7581d5fb0c07948bd0b25a502657632a134bc224de0b825317beaff04610748d",
    "label_limitations": "GitHub malware corpus/F-Droid source labels are not independently validated ground truth",
    "malware_license": "Research-only, source-derived labels; binary redistribution prohibited",
    "malware_manifest_sha256": "661e491d7e4ac05fddfac4c78fbc6ffd446a111709b553c773de716ae2247c40",
    "malware_name": "500 GitHub-hosted Android malware research candidates",
    "malware_revision": "Pinned source commit cf802c63baf8d435e8d4e663a24187056be3918a",
    "malware_source": "https://github.com/MalwareSamples/Android-Malware-Samples",
    "malware_source_commit": "cf802c63baf8d435e8d4e663a24187056be3918a",
    "rejected_malware_candidates": 0
  },
  "research_ml_fpr_percent": null,
  "research_ml_samples_scored": 202,
  "research_ml_threshold": 0.5,
  "research_ml_tpr_percent": null,
  "status": "MEASURED",
  "timestamp_utc": "2026-12-28T11:33:33.398678+00:00",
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
