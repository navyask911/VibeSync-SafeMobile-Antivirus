"""Harmless offline fixtures for the benchmark's fail-closed reporting rules."""
import json
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch
import industry_benchmark as bench

class IndustryBenchmarkTests(unittest.TestCase):
    def test_unapproved_malware_manifest_fails_without_network(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "No MalwareBazaar"):
                bench.prepare(types.SimpleNamespace(plan=Path(tmp)/"plan.json", malware_manifest=Path(tmp)/"missing.json"))

    def test_fetch_retries_transient_http_502_and_preserves_response_validation(self):
        class Response:
            url="https://f-droid.org/repo/example.apk"
            headers={"Content-Length":"4"}
            def __enter__(self): return self
            def __exit__(self,*args): return False
            def read(self,limit): return b"APK!"

        error=bench.urllib.error.HTTPError(
            "https://f-droid.org/repo/example.apk",502,"Bad Gateway",
            {"Retry-After":"0"},None)
        with patch("industry_benchmark.urllib.request.urlopen",side_effect=[error,Response()]) as urlopen:
            with patch("industry_benchmark.time.sleep") as sleep:
                self.assertEqual(bench.fetch("https://f-droid.org/repo/example.apk",16),b"APK!")
                self.assertEqual(urlopen.call_count,2)
                sleep.assert_called_once_with(0.0)

    def test_fetch_does_not_retry_permanent_http_404(self):
        error=bench.urllib.error.HTTPError(
            "https://f-droid.org/repo/missing.apk",404,"Not Found",{},None)
        with patch("industry_benchmark.urllib.request.urlopen",side_effect=error) as urlopen:
            with patch("industry_benchmark.time.sleep") as sleep:
                with self.assertRaises(bench.urllib.error.HTTPError):
                    bench.fetch("https://f-droid.org/repo/missing.apk",16)
                self.assertEqual(urlopen.call_count,1)
                sleep.assert_not_called()

    def test_fetch_retries_transient_url_error(self):
        class Response:
            url="https://f-droid.org/repo/example.apk"
            headers={"Content-Length":"4"}
            def __enter__(self): return self
            def __exit__(self,*args): return False
            def read(self,limit): return b"APK!"

        error=bench.urllib.error.URLError("temporary DNS resolution failure")
        with patch("industry_benchmark.urllib.request.urlopen",side_effect=[error,Response()]) as urlopen:
            with patch("industry_benchmark.time.sleep") as sleep:
                self.assertEqual(bench.fetch("https://f-droid.org/repo/example.apk",16),b"APK!")
                self.assertEqual(urlopen.call_count,2)
                sleep.assert_called_once_with(1.0)

    def test_fdroid_selection_supports_100_200_and_300(self):
        index={}
        for i in range(320):
            package=f"org.example.app{i:03d}"
            index[package]=[{
                "hash":f"{i+1:064x}",
                "size":4096+i,
                "apkName":f"{package}_{i+1}.apk",
                "versionCode":i+1
            }]
        hundred=bench.select_fdroid_candidates(index,100)
        two_hundred=bench.select_fdroid_candidates(index,200)
        three_hundred=bench.select_fdroid_candidates(index,300)
        self.assertEqual(len(hundred),100)
        self.assertEqual(len(two_hundred),200)
        self.assertEqual(len(three_hundred),300)
        self.assertEqual(three_hundred[:200],two_hundred)
        self.assertEqual(two_hundred[:100],hundred)
        self.assertTrue(all(x["url"].startswith("https://f-droid.org/repo/") for x in three_hundred))
        with self.assertRaisesRegex(ValueError,"100, 200 or 300"):
            bench.select_fdroid_candidates(index,150)

    def test_missing_device_scans_cannot_generate_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            bench.save(root/"plan.json",{"samples":[{"sample_id":"fdroid-b0000","label":"benign","sha256":"0"*64}]})
            (root/"results").mkdir()
            a=types.SimpleNamespace(plan=root/"plan.json",results=root/"results",
                output_json=root/"metrics.json",output_markdown=root/"report.md")
            with self.assertRaisesRegex(ValueError,"incomplete"):
                bench.summarize(a)
            self.assertFalse(a.output_json.exists())

    def test_synthetic_fixture_math_not_a_published_benchmark(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);results=root/"results";results.mkdir()
            source=[];out=[]
            for label,prefix in (("benign","b"),("malicious","m")):
                for i in range(100):
                    sid=("fdroid-b%04d" if prefix=="b" else "malware-m%04d")%i;sha=("%064x"%(i+1+(100 if prefix=="m" else 0)))
                    source.append({"sample_id":sid,"label":label,"sha256":sha})
                    verdict=("THREAT" if (label=="malicious" and i<10) or (label=="benign" and i<5) else "NO_MATCH")
                    out.append(dict(sample_id=sid,label=label,sha256=sha,verdict=verdict,duration_ms=7,ml_scored=False))
            bench.save(root/"plan.json",dict(samples=source,provenance={"commit":"synthetic-unit-test-only"}))
            bench.save(results/"batch-0.json",dict(samples=out))
            a=types.SimpleNamespace(plan=root/"plan.json",results=results,
                output_json=root/"metrics.json",output_markdown=root/"report.md")
            bench.summarize(a)
            result=json.loads(a.output_json.read_text())
            self.assertEqual(result["tpr_percent"],10.0)
            self.assertEqual(result["fpr_percent"],5.0)
            self.assertEqual(result["mean_latency_ms"],7.0)
            self.assertEqual(result["ml_samples_scored"],0)
            # Temp fixtures are intentionally never committed or published.
            self.assertIn("MEASURED",a.output_markdown.read_text())


    def test_ten_matrix_shards_partition_300_benign_and_100_malicious(self):
        samples=[]
        samples.extend(dict(sample_id=f"fdroid-b{i:04d}",label="benign",sha256=f"{i+1:064x}")
            for i in range(300))
        samples.extend(dict(sample_id=f"malware-m{i:04d}",label="malicious",sha256=f"{i+1001:064x}")
            for i in range(100))
        plan={"samples":samples}
        self.assertEqual("fdroid-b0000", samples[0]["sample_id"])
        self.assertEqual("malware-m0000", samples[300]["sample_id"])
        self.assertGreaterEqual(len(samples[0]["sample_id"]), 8)
        seen=set()
        for shard in range(10):
            benign=bench.shard_samples(plan,shard,"benign")
            malicious=bench.shard_samples(plan,shard,"malicious")
            self.assertEqual(len(benign),30)
            self.assertEqual(len(malicious),10)
            self.assertFalse(set(x["sample_id"] for x in benign+malicious)&seen)
            seen.update(x["sample_id"] for x in benign+malicious)
        self.assertEqual(seen,set(x["sample_id"] for x in samples))
        with self.assertRaisesRegex(ValueError,"0..9"):
            bench.shard_samples(plan,10,"benign")

    def test_merge_requires_all_ten_correct_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);shards=root/"shards";shards.mkdir()
            plan=[]
            plan.extend(dict(sample_id=f"fdroid-b{i:04d}",label="benign",sha256=f"{i+1:064x}")
                for i in range(300))
            plan.extend(dict(sample_id=f"malware-m{i:04d}",label="malicious",sha256=f"{i+1001:064x}")
                for i in range(100))
            bench.save(root/"plan.json",{"samples":plan,"provenance":{"commit":"synthetic-tests"}})
            params=types.SimpleNamespace(shards=shards,plan=root/"plan.json",results=root/"results",run_id="12345")
            with self.assertRaisesRegex(ValueError,"ten shard"):
                bench.merge(params)
            for shard in range(10):
                part=shards/f"industry-benchmark-shard-{shard}-12345";part.mkdir()
                for label in ("benign","malicious"):
                    selected=bench.shard_samples({"samples":plan},shard,label)
                    rows=[dict(**s,verdict="NO_MATCH",duration_ms=3) for s in selected]
                    bench.save(part/f"batch-{label}.json",{"samples":rows})
                    group_rows=[]
                    for sample in selected:
                        group_rows.append({
                            "sample_id":sample["sample_id"],
                            "apk_group_sha256":"a"*64,
                            "android_app_commit":"1"*40,
                            "android_api_level":33,
                            "android_status":"UNSCANNABLE",
                            "android_vector":None,
                            "android_reason":"LIMIT_EXCEEDED"
                        })
                    (part/f"android-groups-{label}.jsonl").write_text(
                        "".join(json.dumps(row)+"\n" for row in group_rows),encoding="utf8")
            bench.merge(params)
            self.assertEqual(len(list(params.results.glob("batch-*.json"))),20)
            a=types.SimpleNamespace(plan=params.plan,results=params.results,
                output_json=root/"metrics.json",output_markdown=root/"report.md")
            bench.summarize(a)
            metrics=json.loads(a.output_json.read_text())
            self.assertEqual(metrics["status"],"MEASURED")
            self.assertEqual(metrics["total_apps"],400)
            self.assertEqual(metrics["mean_latency_ms"],3.0)
            # The new four-file layout is accepted, but unknown files remain fatal.
            extra=shards/"industry-benchmark-shard-9-12345"/"unexpected.txt"
            extra.write_text("not part of the shard contract",encoding="utf8")
            with self.assertRaisesRegex(ValueError,"missing/extra"):
                bench.merge(types.SimpleNamespace(shards=shards,plan=params.plan,
                    results=root/"results-extra",run_id="12345"))
            extra.unlink()

            # Every one of the four contracted files is mandatory.
            (shards/"industry-benchmark-shard-9-12345"/"android-groups-malicious.jsonl").unlink()
            with self.assertRaisesRegex(ValueError,"missing/extra"):
                bench.merge(types.SimpleNamespace(shards=shards,plan=params.plan,
                    results=root/"results-missing-jsonl",run_id="12345"))
            (shards/"industry-benchmark-shard-9-12345"/"android-groups-malicious.jsonl").write_text(
                '{"test_fixture":true}\n',encoding="utf8")

            # Missing scan batch records must also remain fatal.
            (shards/"industry-benchmark-shard-9-12345"/"batch-malicious.json").unlink()
            with self.assertRaisesRegex(ValueError,"missing/extra"):
                bench.merge(types.SimpleNamespace(shards=shards,plan=params.plan,
                    results=root/"results-missing-batch",run_id="12345"))

if __name__=="__main__":
    unittest.main()
