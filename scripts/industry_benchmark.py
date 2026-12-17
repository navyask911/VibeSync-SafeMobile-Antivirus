#!/usr/bin/env python3
"""Download pinned APKs in ephemeral CI, validate real scanner results, never invent metrics."""
import argparse, datetime, hashlib, io, json, os, re, shutil, statistics, sys, time, urllib.error, urllib.parse, urllib.request, zipfile
import generate_benchmark_manifest as malwarebazaar
from benchmark_apk_validation import InvalidAndroidAPK, validate_apk_bytes
from pathlib import Path
INDEX="https://f-droid.org/repo/index-v1.json"
HEX=re.compile(r"^[a-f0-9]{64}$")
MAX_APK=75*1024*1024

def bad(s): raise ValueError(s)
def digest(data): return hashlib.sha256(data).hexdigest()
def save(path, obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n",encoding="utf8")
def fetch(url,limit):
    p=urllib.parse.urlsplit(url)
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.hostname in ("localhost","127.0.0.1"):
        bad("Expected public HTTPS URL without credentials")
    req=urllib.request.Request(url,headers={"User-Agent":"SafeMobileIndustryBenchmark/1.0"})
    retryable={408,425,429,500,502,503,504}
    raw=None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req,timeout=120) as res:
                if urllib.parse.urlsplit(res.url).scheme!="https": bad("Unsafe redirect")
                if int(res.headers.get("Content-Length","0"))>limit: bad("File too large")
                raw=res.read(limit+1)
            break
        except urllib.error.HTTPError as error:
            if error.code not in retryable or attempt==3:
                raise
            retry_after=error.headers.get("Retry-After") if error.headers else None
            try:
                delay=min(30.0,max(0.0,float(retry_after))) if retry_after else float(2**attempt)
            except (TypeError,ValueError):
                delay=float(2**attempt)
            print(f"Transient HTTP {error.code} downloading pinned APK; retry {attempt+1}/3 in {delay:g}s",
                  file=sys.stderr,flush=True)
            time.sleep(delay)
        except urllib.error.URLError as error:
            if attempt==3:
                raise
            delay=float(2**attempt)
            print(f"Transient URL error downloading pinned APK; retry {attempt+1}/3 in {delay:g}s",
                  file=sys.stderr,flush=True)
            time.sleep(delay)
        except (TimeoutError,ConnectionError) as error:
            if attempt==3:
                raise
            delay=float(2**attempt)
            print(f"Transient network error downloading pinned APK; retry {attempt+1}/3 in {delay:g}s",
                  file=sys.stderr,flush=True)
            time.sleep(delay)
    if raw is None:
        bad("Download failed without a response")
    if len(raw)>limit: bad("Download exceeded size limit")
    return raw

def select_fdroid_candidates(index, target):
    if target not in (100,200,300):
        bad("F-Droid benign target must be 100, 200 or 300")
    if not isinstance(index,dict):
        bad("F-Droid index format unexpected")
    benign=[]
    for _package,versions in sorted(index.items()):
        if not isinstance(versions,list): continue
        valid=[v for v in versions if isinstance(v,dict) and
               HEX.fullmatch(str(v.get("hash","")).lower()) and
               isinstance(v.get("size"),int) and 0<v["size"]<=MAX_APK and
               re.fullmatch(r"[A-Za-z0-9_.+-]+\.apk",str(v.get("apkName","")))]
        if valid:
            v=max(valid,key=lambda x:int(x.get("versionCode",0)))
            benign.append({"label":"benign","sha256":v["hash"].lower(),
                           "url":"https://f-droid.org/repo/"+v["apkName"]})
    benign.sort(key=lambda x:hashlib.sha256(x["url"].encode()).hexdigest())
    selected=benign[:target]
    if len(selected)!=target:
        bad(f"F-Droid index contains only {len(selected)} valid APKs; target is {target}")
    return selected


def prepare(a):
    if not a.malware_manifest.is_file():
        bad("No MalwareBazaar candidate manifest available; refusing a partial benchmark.")
    raw=a.malware_manifest.read_bytes()
    manifest=json.loads(raw)
    if (manifest.get("schema_version")!=1 or len(manifest.get("samples",[]))!=100
            or manifest.get("verified_apk_count")!=100):
        bad("Expected exactly 100 byte-verified APK candidates.")
    for field in ("name","revision","license","source"):
        if not isinstance(manifest.get(field),str) or not manifest[field].strip():
            bad("Missing candidate provenance field "+field)
    malicious=[]
    for i,row in enumerate(manifest["samples"]):
        sha=str(row.get("sha256","")).lower()
        if (row.get("provider")!="github-malware-samples" or not HEX.fullmatch(sha)
                or row.get("url")!=malwarebazaar.sample_url(sha)
                or manifest.get("source_commit")!=malwarebazaar.SOURCE_COMMIT):
            bad("Malware candidate must have valid provider and SHA-256")
        malicious.append({"sample_id":"malware-m%04d"%i,"label":"malicious","provider":"malwarebazaar",
                          "sha256":sha,"source_filename":row.get("source_filename",""),
                          "url":row["url"],"relative_path":"m%04d.apk"%i})
    index_raw=fetch(INDEX,125*1024*1024)
    index=json.loads(index_raw).get("packages")
    fdroid_target=getattr(a,"fdroid_target",100)
    benign=select_fdroid_candidates(index,fdroid_target)
    for i,row in enumerate(benign):
        row["sample_id"]="fdroid-b%04d"%i
        row["relative_path"]="b%04d.apk"%i
    expected_total=fdroid_target+100
    if len(benign)!=fdroid_target or len(set(x["sha256"] for x in benign+malicious))!=expected_total:
        bad(f"Exactly {fdroid_target} distinct F-Droid APKs and 100 distinct malware candidate hashes required")
    save(a.plan,{"schema_version":1,"samples":benign+malicious,"provenance":{
        "fdroid_benign_target":fdroid_target,
        "fdroid_index_sha256":digest(index_raw),"malware_manifest_sha256":digest(raw),
        "malware_name":manifest["name"],"malware_revision":manifest["revision"],
        "malware_license":manifest["license"],"malware_source":manifest["source"],
        "byte_validated_malware_apks":manifest["verified_apk_count"],
        "malware_source_commit":manifest["source_commit"],
        "rejected_malware_candidates":manifest.get("rejected_candidate_count",0),
        "label_limitations":"GitHub malware corpus/F-Droid source labels are not independently validated ground truth",
        "commit":os.environ.get("GITHUB_SHA","unknown")}})
    print(f"Prepared exactly {fdroid_target} F-Droid + 100 MalwareBazaar-pinned candidate APK hashes")


def shard_samples(plan, shard, label):
    """Partition each class evenly across ten deterministic, disjoint shards."""
    if not isinstance(shard,int) or not 0<=shard<10:
        bad("Shard index must be 0..9")
    if label not in ("benign","malicious"):
        bad("Shard label must be benign or malicious")
    samples=plan.get("samples")
    if not isinstance(samples,list):
        bad("Shard plan samples must be a list")
    ordered=[s for s in samples if s.get("label")==label]
    if len(ordered)<10 or len(ordered)%10:
        bad(f"Shard requires at least ten {label} samples evenly divisible by ten")
    prefix="fdroid-b" if label=="benign" else "malware-m"
    expected_ids=[f"{prefix}{i:04d}" for i in range(len(ordered))]
    if [s.get("sample_id") for s in ordered]!=expected_ids:
        bad("Shard expected deterministic privacy-safe sample ID order")
    per_shard=len(ordered)//10
    return ordered[shard*per_shard:(shard+1)*per_shard]


def stage(a):
    plan=json.loads(a.plan.read_text(encoding="utf8"))
    if a.shard is not None:
        if a.offset is not None:
            bad("Use either --shard/--label or --offset")
        selected=shard_samples(plan,a.shard,a.label)
        description=f"shard {a.shard} {a.label}"
    else:
        if a.offset is None or a.label is not None:
            bad("Require --offset or the paired --shard and --label arguments")
        selected=plan["samples"][a.offset:a.offset+10]
        description=f"offset {a.offset}"
    if not selected or len(selected)>30: bad("Incomplete or oversized batch (maximum 30 samples)")
    shutil.rmtree(a.root,ignore_errors=True);a.root.mkdir(parents=True)
    for s in selected:
        if s.get("provider")=="github-malware-samples":
            if s["url"]!=malwarebazaar.sample_url(s["sha256"]):
                bad("Pinned malware source URL changed")
            raw=malwarebazaar.download_and_validate(s["sha256"])
        else:
            raw=fetch(s["url"],MAX_APK)
        validate_apk_bytes(raw,s["sha256"])
        target=a.root/s["relative_path"];target.write_bytes(raw)
    save(a.root/"batch.json",dict(samples=[{"sample_id":s["sample_id"],"label":s["label"],
        "sha256":s["sha256"],"apk_filename":s["relative_path"]} for s in selected]))
    print("Staged ten pinned APKs for "+description,flush=True)


def merge(a):
    """Fail closed if any artifact, class, sample, digest or scan is absent."""
    plan=json.loads(a.plan.read_text(encoding="utf8"))
    if not isinstance(a.run_id,str) or not a.run_id.isdigit():
        bad("Missing numeric GitHub run ID for shard artifact provenance")
    a.results.mkdir(parents=True,exist_ok=True)
    expected_dirs={f"industry-benchmark-shard-{i}-{a.run_id}" for i in range(10)}
    found_dirs={p.name for p in a.shards.iterdir() if p.is_dir()}
    if found_dirs!=expected_dirs:
        bad("Expected exactly ten shard artifact directories, found: "+repr(sorted(found_dirs)))
    if list(a.results.iterdir()):
        bad("Aggregator destination must start empty (never merge with stale output)")
    for shard in range(10):
        folder=a.shards/f"industry-benchmark-shard-{shard}-{a.run_id}"
        expected_files={
            "batch-benign.json",
            "batch-malicious.json",
            "android-groups-benign.jsonl",
            "android-groups-malicious.jsonl",
        }
        actual_files={p.name for p in folder.iterdir() if p.is_file()}
        if actual_files!=expected_files:
            bad(f"Shard {shard} missing/extra results: {sorted(actual_files)}")
        for label in ("benign","malicious"):
            expected=shard_samples(plan,shard,label)
            path=folder/f"batch-{label}.json"
            batch=json.loads(path.read_text(encoding="utf8"))
            actual=batch.get("samples") if isinstance(batch,dict) else None
            if not isinstance(actual,list) or len(actual)!=len(expected):
                bad(f"Shard {shard} {label}: expected exactly {len(expected)} scan records")
            for recorded,planned in zip(actual,expected):
                if not isinstance(recorded,dict) or any(recorded.get(k)!=planned.get(k)
                    for k in ("sample_id","label","sha256")):
                    bad(f"Shard {shard} {label}: unexpected or out-of-order sample")
                if recorded.get("verdict") not in ("THREAT","SUSPICIOUS","NO_MATCH","NOT_SCANNED"):
                    bad("Unrecognized real-device scan verdict")
                duration=recorded.get("duration_ms")
                if isinstance(duration,bool) or not isinstance(duration,(int,float)) or (
                    not __import__("math").isfinite(duration)) or duration<0:
                    bad("Invalid real-device scan time")
            group_path=folder/f"android-groups-{label}.jsonl"
            try:
                group_rows=[json.loads(line) for line in group_path.read_text(encoding="utf8").splitlines() if line.strip()]
            except (json.JSONDecodeError,UnicodeError) as error:
                bad(f"Shard {shard} {label}: invalid Android JSONL: {error}")
            fields={"sample_id","apk_group_sha256","android_app_commit","android_api_level",
                    "android_status","android_vector","android_reason"}
            if len(group_rows)!=len(expected):
                bad(f"Shard {shard} {label}: expected exactly {len(expected)} feature rows")
            for row,planned in zip(group_rows,expected):
                if not isinstance(row,dict) or set(row)!=fields or row.get("sample_id")!=planned["sample_id"]:
                    bad(f"Shard {shard} {label}: unexpected Android feature record or field set")
                if not HEX.fullmatch(str(row.get("apk_group_sha256",""))):
                    bad("Android feature row has an invalid apk_group_sha256")
                if not re.fullmatch(r"[a-f0-9]{40}",str(row.get("android_app_commit",""))):
                    bad("Android feature row has an invalid android_app_commit")
                api=row.get("android_api_level")
                if isinstance(api,bool) or not isinstance(api,int) or api<26:
                    bad("Android feature row has an invalid API level")
                status=row.get("android_status")
                vector=row.get("android_vector")
                reason=row.get("android_reason")
                if status=="FEATURES":
                    if not isinstance(vector,list) or len(vector)!=215 or any(
                        isinstance(bit,bool) or not isinstance(bit,int) or bit not in (0,1) for bit in vector
                    ) or reason is not None:
                        bad("Malformed FEATURES vector or reason")
                elif status=="UNSCANNABLE":
                    if vector is not None or not isinstance(reason,str) or not reason.strip():
                        bad("Malformed UNSCANNABLE feature row")
                else:
                    bad("Unknown Android feature extraction status")
            shutil.copyfile(path,a.results/f"batch-{shard}-{label}.json")
            shutil.copyfile(group_path,a.results/f"android-groups-{shard}-{label}.jsonl")
        print(f"Verified shard {shard}: {len(shard_samples(plan,shard,'benign'))} benign + "
              f"{len(shard_samples(plan,shard,'malicious'))} malicious Android scan records",flush=True)
    print("Strict merge complete: 10 artifacts with scan JSON and feature JSONL",flush=True)

def summarize(a):
    plan_bytes=a.plan.read_bytes();plan=json.loads(plan_bytes)
    refs={s["sample_id"]:s for s in plan["samples"]}
    results={}
    for path in sorted(a.results.glob("batch-*.json")):
        for s in json.loads(path.read_text())["samples"]:
            sid=s["sample_id"]
            if sid not in refs or sid in results: bad("Unexpected or duplicate result")
            if s["label"]!=refs[sid]["label"] or s["sha256"]!=refs[sid]["sha256"]:
                bad("Device-reported digest or label differs from pinned corpus")
            if s["verdict"] not in ("THREAT","SUSPICIOUS","NO_MATCH","NOT_SCANNED"):
                bad("Unknown verdict")
            if not isinstance(s.get("duration_ms"),(int,float)) or s["duration_ms"]<0:bad("Invalid elapsed time")
            results[sid]=s
    expected_benign=sum(s.get("label")=="benign" for s in refs.values())
    expected_malicious=sum(s.get("label")=="malicious" for s in refs.values())
    if len(results)!=len(refs) or set(results)!=set(refs):
        bad("Benchmark incomplete: %d/%d actual scans"%(len(results),len(refs)))
    if sum(s.get("label")=="benign" for s in results.values())!=expected_benign or sum(
            s.get("label")=="malicious" for s in results.values())!=expected_malicious:
        bad("Actual scan counts differ from the pinned plan")
    b=[x for x in results.values() if x["label"]=="benign"]
    m=[x for x in results.values() if x["label"]=="malicious"]
    unread=sum(x["verdict"]=="NOT_SCANNED" for x in results.values())
    good=unread==0
    pct=lambda xs,flags:round(100*sum(x["verdict"] in flags for x in xs)/len(xs),3)
    research=[x for x in results.values() if isinstance(x.get("research_ml_probability"),(int,float))
        and not isinstance(x.get("research_ml_probability"),bool)
        and 0<=x["research_ml_probability"]<=1]
    research_valid=len(research)==len(results)
    research_detected=lambda subset:round(100*sum(x["research_ml_probability"]>=0.5 for x in subset)/len(subset),3)
    output=dict(status="MEASURED" if good else "INCOMPLETE",
        timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        total_apps=len(results),benign_apps=len(b),malicious_apps=len(m),not_scanned=unread,
        tpr_percent=pct(m,("THREAT",)) if good else None,
        fpr_percent=pct(b,("THREAT",)) if good else None,
        triage_tpr_percent=pct(m,("THREAT","SUSPICIOUS")) if good else None,
        triage_fpr_percent=pct(b,("THREAT","SUSPICIOUS")) if good else None,
        mean_latency_ms=round(statistics.fmean(x["duration_ms"] for x in results.values()),2) if good else None,
        ml_samples_scored=sum(x.get("ml_scored",False) for x in results.values()),
        research_ml_samples_scored=len(research),
        research_ml_tpr_percent=research_detected([x for x in research if x["label"]=="malicious"]) if research_valid else None,
        research_ml_fpr_percent=research_detected([x for x in research if x["label"]=="benign"]) if research_valid else None,
        research_ml_threshold=0.5,
        yara_states=sorted(set(x.get("yara_state","UNKNOWN") for x in results.values())),
        plan_sha256=digest(plan_bytes),provenance=plan["provenance"])
    save(a.output_json,output)
    report="# SafeMobile Industry Benchmark Report\n\n"
    report+="Read-only Android emulator APK scans (samples NEVER installed/executed). "
    report+="THREAT counts as a confirmed detection; SUSPICIOUS counts only for triage.\n\n"
    report+="## Benchmark result\n\n~~~json\n"+json.dumps(output,indent=2,sort_keys=True)+"\n~~~\n\n"
    report+="Research ML scores are independent of production threat verdicts; ML-only rates are shown only if every benchmark sample was scored. "
    report+="Models/definitions not active in the scanned build cannot contribute to measured efficacy. "
    report+="Results apply only to this corpus, emulator and commit.\n"
    a.output_markdown.parent.mkdir(parents=True,exist_ok=True)
    a.output_markdown.write_text(report)
    if not good: bad("%d actual scans returned NOT_SCANNED; report marked INCOMPLETE"%unread)
    print(f"Completed {len(results)} verified read-only APK scans; aggregate metrics generated")

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="mode",required=True)
    q=sub.add_parser("prepare");q.add_argument("--plan",type=Path,required=True);q.add_argument("--malware-manifest",type=Path,required=True);q.add_argument("--fdroid-target",type=int,choices=(100,200,300),default=100)
    q=sub.add_parser("stage");q.add_argument("--plan",type=Path,required=True);q.add_argument("--root",type=Path,required=True);q.add_argument("--offset",type=int);q.add_argument("--shard",type=int);q.add_argument("--label",choices=("benign","malicious"))
    q=sub.add_parser("merge");q.add_argument("--plan",type=Path,required=True);q.add_argument("--shards",type=Path,required=True);q.add_argument("--results",type=Path,required=True);q.add_argument("--run-id",required=True)
    q=sub.add_parser("summarize");q.add_argument("--plan",type=Path,required=True);q.add_argument("--results",type=Path,required=True)
    q.add_argument("--output-json",type=Path,required=True);q.add_argument("--output-markdown",type=Path,required=True)
    a=p.parse_args()
    try: globals()[a.mode](a)
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as e: sys.exit("Benchmark cannot publish metrics: "+str(e))
if __name__=="__main__":main()
