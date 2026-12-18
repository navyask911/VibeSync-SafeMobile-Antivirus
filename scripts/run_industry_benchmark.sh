#!/usr/bin/env bash
# Up to 400 real APK files are staged by ADB in /data/local/tmp. The runner then
# copies SHA-256-verified bytes into debug-app-private files via adb run-as,
# keeping production permissions and application assets unchanged.
set -euo pipefail
root="${RUNNER_TEMP:?}/industry"
app_id="com.vibesync.antivirus.debug"
handoff="/data/local/tmp/industry-benchmark"
private="/data/user/0/$app_id/files/industry-benchmark"
mkdir -p "$root/results"

adb install -r app/build/outputs/apk/offline/debug/app-offline-debug.apk
test_apk="$(find app/build/outputs/apk/androidTest -name '*androidTest.apk' -print -quit)"
test -s "$test_apk"
adb install -r "$test_apk"

cleanup() {
  rm -rf "$root/corpus"
  adb shell rm -rf "$handoff" || true
  adb shell run-as "$app_id" rm -rf "$private" || true
}
trap cleanup EXIT

adb shell mkdir -p "$handoff"
adb shell run-as "$app_id" mkdir -p "$private"
# App-private write/read preflight with exact bytes.
probe="$(mktemp)"
printf 'SafeMobile bounded APK private-app handoff\n' > "$probe"
adb shell -T "run-as $app_id sh -c 'cat > $private/permission-probe.txt'" < "$probe"
adb exec-out run-as "$app_id" cat "$private/permission-probe.txt" | cmp - "$probe"
rm -f "$probe"
adb shell run-as "$app_id" rm -f "$private/permission-probe.txt"
echo "Verified /data/local/tmp -> app-private handoff setup."

stage_as_app_uid() {
  local host_file="$1"
  local name="${host_file##*/}"
  [[ "$name" == "batch.json" || "$name" =~ ^[bm][0-9]{4}\.apk$ ]] || {
    echo "SAFE STOP: Unexpected staged filename: $name" >&2
    return 1
  }
  # The shell can read /data/local/tmp; app-private files are written with
  # run-as and are only readable by SafeMobile's own debug UID.
  adb push "$host_file" "$handoff/$name" >/dev/null
  adb exec-out cat "$handoff/$name" |
    adb shell -T "run-as $app_id sh -c 'cat > $private/$name'"
  local expected actual
  expected="$(sha256sum "$host_file" | cut -d' ' -f1)"
  actual="$(adb exec-out run-as "$app_id" sha256sum "$private/$name" | tr -d '\r' | cut -d' ' -f1)"
  if [[ "$actual" != "$expected" ]]; then
    echo "SAFE STOP: app-private APK SHA-256 does not match pinned host copy: $name" >&2
    return 1
  fi
  echo "Verified app-private staged file: $name ($actual)"
}

# APK download occurs on the host only. The device's scanner has no network.
adb shell svc wifi disable || true
adb shell svc data disable || true

# Each matrix job evaluates up to 40 APKs across two class-specific
# batches, and never processes any other matrix shard's APKs.
: "${BENCHMARK_SHARD:?BENCHMARK_SHARD must be set from the GitHub Actions matrix}"
[[ "$BENCHMARK_SHARD" =~ ^([0-9])$ ]] || {
  echo "SAFE STOP: BENCHMARK_SHARD must be an integer from 0 to 9" >&2
  exit 1
}
for label in benign malicious; do
  python3 scripts/industry_benchmark.py stage --plan "$root/plan.json" --root "$root/corpus" \
    --shard "$BENCHMARK_SHARD" --label "$label"
  adb shell mkdir -p "$handoff"
  adb shell run-as "$app_id" mkdir -p "$private"
  for file in "$root/corpus/"*; do
    [[ -f "$file" ]] || { echo "SAFE STOP: Missing APK/manifest" >&2; exit 1; }
    stage_as_app_uid "$file"
  done

  adb shell am instrument -w -r -e class \
    com.vibesync.antivirus.core.engine.IndustryBenchmarkInstrumentedTest#scanBatch \
    com.vibesync.antivirus.debug.test/androidx.test.runner.AndroidJUnitRunner > "$root/scan.log"
  if ! grep -q 'OK (1 test)' "$root/scan.log" ||
     ! grep -q 'INSTRUMENTATION_CODE: -1' "$root/scan.log"; then
    cat "$root/scan.log" >&2
    echo "SAFE STOP: Benchmark instrumentation failed." >&2
    exit 1
  fi
  adb exec-out run-as "$app_id" cat "$private/batch-results.json" > "$root/results/batch-$label.json"
  # Candidate telemetry is sample-ID/component/rule/matched-pattern and bounded offset/length metadata only.
  adb exec-out run-as "$app_id" cat "$private/candidate-yara-results.json" > "$root/results/candidate-yara-$label.json"
  # Keep the feature-only JSONL for reference parity; APKs remain private and are never uploaded.
  adb exec-out run-as "$app_id" cat "$private/android-groups.jsonl" > "$root/results/android-groups-$label.jsonl"
  test -s "$root/results/android-groups-$label.jsonl"
  test -s "$root/results/candidate-yara-$label.json"
  python3 - "$root/plan.json" "$root/results/batch-$label.json" "$root/results/candidate-yara-$label.json" "$label" "$BENCHMARK_SHARD" <<'PY'
import json,sys
from pathlib import Path
plan=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
rows=json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")).get("samples")
candidate=json.loads(Path(sys.argv[3]).read_text(encoding="utf-8")).get("samples")
label,shard=sys.argv[4],int(sys.argv[5])
prefix="fdroid-b" if label=="benign" else "malware-m"
ordered=[x for x in plan["samples"] if x.get("label")==label]
assert len(ordered)>=10 and len(ordered)%10==0, "Invalid per-label plan size"
per_shard=len(ordered)//10
expected=[f"{prefix}{i:04d}" for i in range(shard*per_shard,(shard+1)*per_shard)]
assert isinstance(rows,list) and len(rows)==per_shard, "Incomplete on-device batch"
assert [r.get("sample_id") for r in rows]==expected, "Unexpected shard or APK order"
assert all(isinstance(x,dict) and x.get("sha256") and
           x.get("verdict") in ("THREAT","SUSPICIOUS","NO_MATCH","NOT_SCANNED") and
           isinstance(x.get("duration_ms"),(int,float)) and x["duration_ms"]>=0
           for x in rows), "Invalid on-device scan records"
assert isinstance(candidate,list) and len(candidate)==per_shard, "Incomplete candidate YARA telemetry"
assert [r.get("sample_id") for r in candidate]==expected, "Candidate telemetry sample order mismatch"
allowed_rules={"Takopii_Overlay_Banker_DEX","Takopii_RAT_Composite_DEX",
               "Takopii_DCL_Reflection_Indicator","Takopii_Dropper_Config_DEX"}
for row in candidate:
    assert set(row)=={"sample_id","label","android_status","candidate_yara_state","candidate_yara_rule_matches","candidate_yara_string_presence"}
    assert row["label"]==label and row["android_status"] in ("FEATURES","UNSCANNABLE")
    assert row["candidate_yara_state"] in ("MATCHES","NO_MATCH")
    matches=row["candidate_yara_rule_matches"]
    assert isinstance(matches,list)
    assert (row["candidate_yara_state"]=="MATCHES")==bool(matches)
    presence=row["candidate_yara_string_presence"]
    assert isinstance(presence,dict) and set(presence)==allowed_rules
    for rule_id,pattern_map in presence.items():
        assert isinstance(pattern_map,dict) and pattern_map
        assert all(isinstance(pid,str) and pid.startswith("$") and type(value) is bool
                   for pid,value in pattern_map.items())
    for match in matches:
        assert set(match)=={"rule_id","component_name","matched_patterns"}
        assert match["rule_id"] in allowed_rules
        assert match["component_name"]=="AndroidManifest.xml" or (
            isinstance(match["component_name"],str) and
            __import__("re").fullmatch(r"classes(?:[0-9]+)?\.dex",match["component_name"]))
        patterns=match["matched_patterns"]
        assert isinstance(patterns,list) and patterns
        seen_patterns=set()
        for pattern in patterns:
            assert set(pattern)=={"pattern_id","match_count","locations"}
            pattern_id=pattern["pattern_id"]
            assert isinstance(pattern_id,str) and pattern_id.startswith("$")
            assert pattern_id not in seen_patterns
            seen_patterns.add(pattern_id)
            assert presence[match["rule_id"]][pattern_id] is True
            match_count=pattern["match_count"]
            assert isinstance(match_count,int) and not isinstance(match_count,bool) and 1 <= match_count <= 32
            locations=pattern["locations"]
            assert isinstance(locations,list) and 1 <= len(locations) <= min(match_count,8)
            for location in locations:
                assert set(location)=={"offset","length"}
                offset,length=location["offset"],location["length"]
                assert isinstance(offset,int) and not isinstance(offset,bool) and 0 <= offset < 64 * 1024 * 1024
                assert isinstance(length,int) and not isinstance(length,bool) and 1 <= length <= 4096
                assert offset + length <= 64 * 1024 * 1024
print(f"Verified 10 on-device {label} scans and candidate YARA telemetry in shard {shard}",flush=True)
PY
  rm -rf "$root/corpus"
  adb shell rm -rf "$handoff"
  adb shell run-as "$app_id" rm -rf "$private"
done
test "$(find "$root/results" -maxdepth 1 -name 'batch-*.json' -type f | wc -l)" -eq 2
echo "Verified shard $BENCHMARK_SHARD: plan-sized benign + malware batches"
