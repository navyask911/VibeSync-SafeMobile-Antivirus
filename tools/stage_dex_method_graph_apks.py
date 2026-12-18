#!/usr/bin/env python3
"""Stage only the approved method-graph subset; verify pinned SHA-256 in memory."""
import argparse
import concurrent.futures
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

SOURCE_RUN = 50075222629
SAMPLE_RE = re.compile(r"^(?:fdroid-b|malware-m)\d{4}$")
F_DROID_PREFIX = "https://f-droid.org/repo/"
MALWARE_PREFIX = "https://raw.githubusercontent.com/MalwareSamples/Android-Malware-Samples/cf802c63baf8d435e8d4e663a24187056be3918a/"


def stage_one(row, output):
    sid = row["sample_id"]
    url = row["url"]
    expected = row["sha256"].lower()
    if not SAMPLE_RE.fullmatch(sid) or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("sample_plan_record_invalid")
    if not (url.startswith(F_DROID_PREFIX) or url.startswith(MALWARE_PREFIX)):
        raise ValueError("sample_plan_source_not_allowlisted")
    target = output / (sid + ".apk")
    partial = output / ("." + sid + ".partial")
    last_error = "network_error"
    for attempt in range(7):
        digest, total = hashlib.sha256(), 0
        request = urllib.request.Request(url, headers={"User-Agent": "SafeMobile-Dex-Method-Audit/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as stream:
                if response.status != 200:
                    raise RuntimeError("http_status_invalid")
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    if total > 100 * 1024 * 1024:
                        raise RuntimeError("apk_size_limit_exceeded")
                    digest.update(block)
                    stream.write(block)
            if digest.hexdigest() != expected:
                partial.unlink(missing_ok=True)
                raise RuntimeError("pinned_digest_mismatch")
            partial.replace(target)
            return total
        except Exception as exc:
            partial.unlink(missing_ok=True)
            if isinstance(exc, RuntimeError) and str(exc) in (
                "pinned_digest_mismatch", "apk_size_limit_exceeded", "http_status_invalid"
            ):
                raise
            if isinstance(exc, urllib.error.HTTPError) and exc.code not in (408, 425, 429, 500, 502, 503, 504):
                raise RuntimeError("sample_download_permanent_http_error") from None
            last_error = type(exc).__name__
            if attempt == 6:
                break
            time.sleep(min(2 ** (attempt + 1), 64))
    raise RuntimeError("sample_download_failed_" + last_error)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-json", type=Path, required=True)
    parser.add_argument("--sample-ids-file", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--source-plan-run-id", type=int, required=True)
    args = parser.parse_args()
    if args.source_plan_run_id != SOURCE_RUN:
        raise SystemExit("SAFE STOP: unexpected_source_plan_run_id")
    doc = json.loads(args.plan_json.read_text(encoding="utf-8"))
    rows = doc.get("samples")
    if not isinstance(rows, list) or len(rows) != 300:
        raise SystemExit("SAFE STOP: pinned_plan_must_contain_300_samples")
    by_id = {x["sample_id"]: x for x in rows}
    ids = [x.strip() for x in args.sample_ids_file.read_text(encoding="utf-8").splitlines()
           if x.strip() and not x.lstrip().startswith("#")]
    if len(ids) not in (27, 300) or len(set(ids)) != len(ids) or any(x not in by_id for x in ids):
        raise SystemExit("SAFE STOP: selected_sample_inventory_invalid")
    expected_counts = {"benign": 6, "malicious": 21} if len(ids) == 27 else {"benign": 200, "malicious": 100}
    counts = {label: sum(by_id[x]["label"] == label for x in ids) for label in ("benign", "malicious")}
    if counts != expected_counts:
        raise SystemExit("SAFE STOP: selected_sample_label_counts_invalid")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for size in pool.map(lambda sid: stage_one(by_id[sid], args.output_dir), ids):
            total += size
            if total > 8 * 1024 * 1024 * 1024:
                raise SystemExit("SAFE STOP: selected_apk_total_size_limit_exceeded")
    if len(list(args.output_dir.glob("*.apk"))) != len(ids):
        raise SystemExit("SAFE STOP: staged_apk_count_mismatch")
    print(f"Verified and staged {len(ids)} exact-plan APKs ({counts['benign']} benign + {counts['malicious']} malicious); binaries remain ephemeral.")


if __name__ == "__main__":
    main()
