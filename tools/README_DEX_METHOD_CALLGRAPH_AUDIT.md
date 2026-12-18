# Debug method-level DEX and call-graph audit

This is a research-only static-analysis tool under `tools/`. It is not in an
Android Gradle source set and is not imported by the production scanner,
YARA, hash database, ML inference, or normal scan path. It does not install or
execute APKs.

## Selected cohort

The workflow uses the immutable 300-sample plan from benchmark run
`50075222629` and now runs across the complete 300-sample plan using SHA-256-verified APKs. The original 27-sample inventory remains as a focused regression cohort:

- Six historic benign RAT examples: `fdroid-b0016`, `fdroid-b0028`,
  `fdroid-b0103`, `fdroid-b0126`, `fdroid-b0165`, `fdroid-b0183`.
- Five malicious FEATURES samples with the DCL pattern and a failed DCL
  conjunction: `malware-m0020`, `malware-m0022`, `malware-m0052`,
  `malware-m0056`, `malware-m0067`.
- Five additional malicious FEATURES partial-conjunction samples with
  `$http_upload_method`: `malware-m0001`, `malware-m0002`, `malware-m0008`,
  `malware-m0009`, `malware-m0011`.
- Eleven malicious FEATURES samples with no candidate indicator in the
  preceding whole-DEX candidate telemetry: `malware-m0004`, `malware-m0005`,
  `malware-m0016`, `malware-m0018`, `malware-m0034`, `malware-m0040`,
  `malware-m0042`, `malware-m0057`, `malware-m0058`, `malware-m0065`,
  `malware-m0099`.

The workflow also reduces the original ten benchmark shards to sample ID and
Android status only. It verifies the original 204 FEATURES / 96 UNSCANNABLE
split (112/88 benign and 92/8 malicious) before analysis.

## What is measured

For each selected APK, the analyzer parses DEX class/method definitions and
static invoke instructions. For each approved candidate pattern ID, it records
method-level references discovered in `const-string`, invoke targets, and
class/type instructions. If a pattern appears in the DEX string pool without
a corresponding method-level instruction reference, it is separately
reported as a string-pool-only occurrence.

Structural hashes identify defining class/method nodes without exporting raw
class descriptors, package names, method names, or DEX string literals. The
report labels each method as app-namespace or bundled non-app namespace and
as reachable/unreachable from the approximate manifest-component entrypoint
roots. `bundled_non_app_namespace` does not prove third-party provenance;
`unreached_bundled_library_code` does not prove unused code because reflection,
framework entrypoints, and dynamic dispatch may be missing.

Capture API sites and network sink API sites are joined through directed
static call-graph paths. Socket connect/construct, HTTP connect/request-method
configuration, and WebSocket connect are retained as endpoint/configuration
sites but are not counted as data sinks. Output distinguishes same-method,
one-edge, and transitive paths to output-stream writes, socket sends, HTTP
output-stream acquisition, WebSocket sends, and selected request-execution
APIs. These are reachability observations, not register-level taint proof and
do not prove captured content reaches a network sink.

For DCL, the audit identifies `DexClassLoader`, `InMemoryDexClassLoader`,
`PathClassLoader`, and `ClassLoader.loadClass` invocations. It identifies
`Class.forName`, `getDeclaredMethod`, `getMethod`, and `Method.invoke`. A
reflective target is exposed only as hashed class/method IDs when bounded
in-method register tracking ties a literal class/method argument to a
`Method.invoke`; this still does not prove the call executed at runtime.

The eleven zero-indicator samples receive the same class/method, call-edge,
native-library, API-category, and reachability profile even when none of the
candidate pattern strings are present.

## YARA-X sufficiency

YARA-X can match byte strings and combine their presence conditions in a DEX
file. It cannot, by itself, reliably bind those bytes to DEX method definitions,
resolve caller/callee edges, distinguish reachable app code from bundled
library code, or prove a capture-to-network data-flow relationship. A
separate DEX structural analyzer is required for these questions. Any future
YARA condition based on same-method/co-occurrence would need generated
structural features or a custom module, not just the current flat string rule.

## Run locally

Install pinned audit dependencies:

```powershell
py -3.11 -m pip install -r tools/requirements-static-dex-audit.txt
```

Download the immutable `industry-benchmark-plan-50075222629` artifact and
original benchmark status shards, stage only the listed sample IDs after
SHA-256 verification, then run:

```powershell
py -3.11 tools/dex_method_callgraph_audit.py `
  --plan-json <private>\plan.json `
  --apk-root <private>\apks `
  --sample-ids-file tools\dex_method_callgraph_subset.sample_ids.txt `
  --android-status-json <private>\android-status.json `
  --rules-source app\src\androidTest\assets\yara\safemobile_android_dex_candidate.yar `
  --source-plan-run-id 50075222629 `
  --diagnostic-run-id <run-id> `
  --output-json <private-output>\dex-method-callgraph-audit.json `
  --output-markdown <private-output>\DEX_METHOD_CALLGRAPH_AUDIT.md
```

The automated workflow performs staging, provenance validation, analysis,
privacy checks, and private-file cleanup. APKs are not uploaded.

## Privacy and production boundary

Only sample IDs, labels/status, approved rule/pattern IDs, categorical API
and reachability states, structural hashes, bounded counts, and booleans are
exported. No raw package identifiers, class/method names, DEX strings, APK or
DEX bytes, APK hashes, paths, URLs, signer/certificate details, or user data
are exported. APKs remain in ephemeral runner storage and are removed in an
always-run cleanup step.

No production YARA rule, production scanner verdict, hash database, ML guard,
threshold, model flag, or normal scan path is changed. No ML repository is
accessed. The 200 benign / 100 malicious labels remain source-derived and are
not independently adjudicated ground truth.

## Expanded 300-sample structural telemetry

The expanded workflow stages all 300 samples from plan run 50075222629. It
validates the status split before analysis: 204 FEATURES (112 benign, 92
malicious) and 96 UNSCANNABLE (88 benign, 8 malicious). FEATURES samples are
the FP/TP denominators. UNSCANNABLE samples are summarized separately and
are never scored as structural negatives.

The full cohort inventory is pinned in
tools/dex_method_callgraph_full.sample_ids.txt. The original 27-sample list
remains available for focused diagnostic regression.

The expanded schema adds:
- Stable keyed owner and method IDs; owner categories app, library,
  platform, or unknown.
- Method reachability state (reachable, unreachable, unknown) and
  categorical reasons: missing roots, unresolved internal invokes,
  reflection, virtual/interface dispatch, native boundary, and runtime
  loading.
- Sensitive source categories (capture, accessibility, clipboard,
  location, other) and sink categories (http_request_body,
  socket_write, file_write, process_exec, config_endpoint).
- Per-site and per-path resolution-confidence labels. Call-graph reachability
  is never described as proof of payload transfer.
- Loader constructor/factory counts, DEX-path I/O candidate counts,
  loadClass sites, reflection lookups/invokes, statically resolved target
  candidates, and unresolved reflection cases.
- DEX count, class/method totals, internal and unresolved internal edges,
  reflection/native counts, instruction parse errors, and parser completeness.

## Predeclared condition evaluation and holdout

Four diagnostic conditions are fixed in the tooling before the cohort run:
whole-DEX candidate-literal presence; reachable app-owned source plus
reachable app-owned sink; a reachable app-owned loader constructor/factory
linked by the static call graph to loadClass or reflection invocation; and
a reachable app-owned sensitive-source-to-sink call-graph path.

A deterministic 80/20 split groups samples by a hash derived privately from
the APK manifest package identifier. Only the keyed group hash is exported.
All samples sharing the same package hash remain in the same split. No
condition or threshold is tuned from this benchmark, and the held-out subset
is not used for tuning. Full-cohort metrics and split-specific metrics are
reported separately.

The benchmark plan contains no family labels. Manifest package grouping
reduces same-package leakage but does not guarantee malware-family grouping;
this limitation is explicitly retained in the report. Structural results are
diagnostic associations, not validated production detection conditions.
