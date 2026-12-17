# Private static DEX audit runner

This is a research-only tooling utility. It is not imported by the Android app,
Gradle, runtime scanners, YARA, hash database, or ML pipeline.

## Install in an isolated local environment

Python 3.11 is recommended. From the repository root:

    python -m venv .venv-dex-audit
    .venv-dex-audit\Scripts\python -m pip install -r tools/requirements-static-dex-audit.txt

On Linux/macOS, activate the virtual environment using its bin directory.

## Input contract

The APK root must contain:

    apks/malicious/<sample_id>.apk
    apks/benign/<sample_id>.apk

Supply the original selected CSV, plan.json and recovery_log.csv. The recovery
log must carry all fields documented in A30. Every APK is re-hashed locally;
all 60 records must validate before any parser is launched.

## Run

    python tools/audit_static_dex.py \
      --apk-root "C:\SafeMobilePrivate\DEX-Audit-50001028238\input" \
      --selected-csv "C:\SafeMobilePrivate\DEX-Audit-50001028238\input\A28_SELECTED_AUDIT_SAMPLES.csv" \
      --plan-json "C:\SafeMobilePrivate\DEX-Audit-50001028238\input\plan.json" \
      --recovery-log "C:\SafeMobilePrivate\DEX-Audit-50001028238\input\recovery_log.csv" \
      --output-dir "C:\SafeMobilePrivate\DEX-Audit-50001028238\output"

The command reads only local files. It does not download samples or access a
network endpoint. Each APK is parsed in a separate worker process, one at a
time, with a 120-second wall timeout and a 2 GiB RSS watchdog.

## Outputs

A timestamped directory contains the nine A30 artifacts. Only COMPLETE samples
contribute to prevalence denominators. Hash mismatch and unavailable input
reject the entire cohort before parsing; per-sample parser errors and audit
limit breaches are explicit and excluded from prevalence calculations.

## Safety boundary

Never install, execute, emulate, upload, or commit APKs. Keep APKs, DEX data,
recovery logs, and raw evidence outside Git. No YARA rules are generated or
modified. This tool only emits research indicators and candidate combinations
for human review and held-out validation.
