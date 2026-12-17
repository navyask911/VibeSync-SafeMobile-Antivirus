# SafeMobile Industry Benchmark Report

Read-only Android emulator APK scans (samples NEVER installed/executed). THREAT counts as a confirmed detection; SUSPICIOUS counts only for triage.

## Benchmark result

~~~json
{
  "benign_apps": 200,
  "fpr_percent": 0.0,
  "malicious_apps": 100,
  "mean_latency_ms": 282.77,
  "ml_samples_scored": 0,
  "not_scanned": 0,
  "plan_sha256": "c48726dbb764c79743464ad4358209646e8308a3f567c806d8864dbae63286c8",
  "provenance": {
    "byte_validated_malware_apks": 100,
    "commit": "c72685867f6f2722de4371dd0ad2eaf288e8798a",
    "fdroid_benign_target": 200,
    "fdroid_index_sha256": "4e754498c50dd5a04ccdfc229a1e73a081f1ddfb55f89d1fb1924559e6a840a6",
    "label_limitations": "GitHub malware corpus/F-Droid source labels are not independently validated ground truth",
    "malware_license": "Research-only, source-derived labels; binary redistribution prohibited",
    "malware_manifest_sha256": "d60f659f749b94ebbb2fb5fda3dd14aeb9b41709b9db7b98f93919fc9b74423e",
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
  "timestamp_utc": "2026-12-17T08:32:43.571390+00:00",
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
