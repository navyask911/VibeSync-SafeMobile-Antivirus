# SafeMobile Industry Benchmark Report

Read-only Android emulator APK scans (samples NEVER installed/executed). THREAT counts as a confirmed detection; SUSPICIOUS counts only for triage.

## Benchmark result

~~~json
{
  "benign_apps": 200,
  "fpr_percent": 0.0,
  "malicious_apps": 100,
  "mean_latency_ms": 271.12,
  "ml_samples_scored": 0,
  "not_scanned": 0,
  "plan_sha256": "5170804a31f9926ef5251fc0dd188319578cc2f567e44e29bc112f84e5d04e7f",
  "provenance": {
    "byte_validated_malware_apks": 100,
    "commit": "3ece69a4d690b9a7f8dd648fe30967a652c4d700",
    "fdroid_benign_target": 200,
    "fdroid_index_sha256": "4e754498c50dd5a04ccdfc229a1e73a081f1ddfb55f89d1fb1924559e6a840a6",
    "label_limitations": "GitHub malware corpus/F-Droid source labels are not independently validated ground truth",
    "malware_license": "Research-only, source-derived labels; binary redistribution prohibited",
    "malware_manifest_sha256": "240d84ef141df1bb1a2115f075726cb3a7f0812ca38112b9174ebbee543184e9",
    "malware_name": "500 GitHub-hosted Android malware research candidates",
    "malware_revision": "Pinned source commit cf802c63baf8d435e8d4e663a24187056be3918a",
    "malware_source": "https://github.com/MalwareSamples/Android-Malware-Samples",
    "malware_source_commit": "cf802c63baf8d435e8d4e663a24187056be3918a",
    "rejected_malware_candidates": 0
  },
  "research_ml_fpr_percent": null,
  "research_ml_samples_scored": 204,
  "research_ml_threshold": 0.5,
  "research_ml_tpr_percent": null,
  "status": "MEASURED",
  "timestamp_utc": "2026-12-17T15:10:29.448987+00:00",
  "total_apps": 300,
  "tpr_percent": 0.0,
  "triage_fpr_percent": 11.0,
  "triage_tpr_percent": 13.0,
  "yara_states": [
    "MATCHES",
    "NO_MATCH"
  ]
}
~~~

Research ML scores are independent of production threat verdicts; ML-only rates are shown only if every benchmark sample was scored. Models/definitions not active in the scanned build cannot contribute to measured efficacy. Results apply only to this corpus, emulator and commit.
