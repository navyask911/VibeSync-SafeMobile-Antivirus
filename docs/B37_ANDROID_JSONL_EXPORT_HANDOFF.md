# B37 Android expanded-143 vector export handoff

This runbook produces the private host-side JSONL artifact **android-groups-expanded-143-pr119.jsonl** using the merged A48/A49 Android extractor. Keep APK inputs, component manifest, full report and JSONL output private. The sample APKs are statically parsed; they are not installed or executed.

## Pinned source and identifiers

- Android source commit: **7e102f880bf95006bf6419ab854821f1767270df** (PR #119 merge commit)
- PR #119 head: **86c2e5c99f5451b5c1c201fd4aff5690de6cb6f4**
- Extractor ID: **com.vibesync.antivirus.core.engine.DrebinApkExtractor**
- Parity marker: **A48_TYPE_IDS_AND_METHOD_IDS**
- Frozen schema SHA-256: **ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac**

Build from the exact merge commit. Do not use a moving branch head. The build embeds the source SHA through the safeMobileSourceCommit Gradle property; the instrumentation harness receives the same SHA through appCommit.

## Input manifest

Use the exact B37-approved component-groups.jsonl bytes and the same APK components used by reference and ML. One JSON object per line:

~~~json
{"sample_id":"fdroid-b0000","components":[{"component":"base","file":"b0000.apk","apk_sha256":"<64-lowercase-hex>"},{"component":"split_0","file":"b0000-split.apk","apk_sha256":"<64-lowercase-hex>"}]}
~~~

Each sample ID must be stable and unique. Each group must contain exactly one base and zero or more uniquely named split_* components. Each file is a safe basename under drebin-validation/apks. APK hashes must be lowercase SHA-256 of the exact file bytes. Keep component names and bytes identical across the three extractors.

## Run the Android harness (Windows PowerShell)

Set the local input paths, then run this from a clean checkout at the merge SHA:

~~~powershell
$ErrorActionPreference = 'Stop'
$Serial = 'REPLACE_WITH_ADB_SERIAL'
$AppCommit = '7e102f880bf95006bf6419ab854821f1767270df'
$PrivateRoot = 'D:\SafeMobile-B37'
$ApkDir = Join-Path $PrivateRoot 'apks'
$ManifestPath = Join-Path $PrivateRoot 'component-groups.jsonl'
$OutDir = Join-Path $PrivateRoot 'android-output'
$Base = '/sdcard/Android/data/com.vibesync.antivirus.debug/files/drebin-validation'
$Runner = 'com.vibesync.antivirus.debug.test/androidx.test.runner.AndroidJUnitRunner'

if ((git rev-parse HEAD).Trim() -ne $AppCommit) { throw 'Wrong Android source commit.' }
if (git status --porcelain) { throw 'Use a clean checkout.' }
if (!(Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { throw 'Missing component manifest.' }
if (!(Test-Path -LiteralPath $ApkDir -PathType Container)) { throw 'Missing APK directory.' }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$ManifestSha = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ManifestRows = @(Get-Content -LiteralPath $ManifestPath | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
if ($ManifestRows.Count -eq 0) { throw 'Manifest has no sample groups.' }
if (@($ManifestRows.sample_id | Select-Object -Unique).Count -ne $ManifestRows.Count) { throw 'Duplicate sample IDs.' }

$ApkByName = @{}
foreach ($Group in $ManifestRows) {
    if (@($Group.components | Where-Object { $_.component -eq 'base' }).Count -ne 1) { throw "Expected exactly one base for $($Group.sample_id)" }
    if (@($Group.components.component | Select-Object -Unique).Count -ne @($Group.components).Count) { throw "Duplicate component names for $($Group.sample_id)" }
    foreach ($Component in $Group.components) {
        if ($Component.file -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,180}\.apk$') { throw 'Unsafe APK basename.' }
        if ($Component.component -ne 'base' -and $Component.component -notmatch '^split_[A-Za-z0-9._-]+$') { throw 'Component must be base or split_*.' }
        if ($Component.apk_sha256 -notmatch '^[0-9a-f]{64}$') { throw 'Invalid component SHA-256.' }
        $LocalApk = Join-Path $ApkDir $Component.file
        if (!(Test-Path -LiteralPath $LocalApk -PathType Leaf)) { throw "Missing $($Component.file)" }
        $ActualSha = (Get-FileHash -LiteralPath $LocalApk -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualSha -ne $Component.apk_sha256) { throw "Host APK hash mismatch: $($Component.file)" }
        $ApkByName[$Component.file] = $LocalApk
    }
}

.\gradlew.bat --no-daemon "-PsafeMobileSourceCommit=$AppCommit" :app:assembleOfflineDebug :app:assembleOfflineDebugAndroidTest
if ($LASTEXITCODE -ne 0) { throw 'Debug build failed.' }
$AppApk = 'app\build\outputs\apk\offline\debug\app-offline-debug.apk'
$TestApk = 'app\build\outputs\apk\androidTest\offline\debug\app-offline-debug-androidTest.apk'
if (!(Test-Path $AppApk) -or !(Test-Path $TestApk)) { throw 'Expected APK output missing.' }

adb.exe -s $Serial install -r $AppApk
if ($LASTEXITCODE -ne 0) { throw 'App install failed.' }
adb.exe -s $Serial install -r $TestApk
if ($LASTEXITCODE -ne 0) { throw 'Instrumentation APK install failed.' }

adb.exe -s $Serial shell rm -rf "$Base/apks" "$Base/results" "$Base/utp-output"
adb.exe -s $Serial shell mkdir -p "$Base/apks" "$Base/results" "$Base/utp-output"
foreach ($Name in $ApkByName.Keys) {
    adb.exe -s $Serial push $ApkByName[$Name] "$Base/apks/$Name"
    if ($LASTEXITCODE -ne 0) { throw "Stage failed: $Name" }
    $DeviceSha = ((& adb.exe -s $Serial shell sha256sum "$Base/apks/$Name") -split '\s+')[0].Trim().ToLowerInvariant()
    $HostSha = (Get-FileHash -LiteralPath $ApkByName[$Name] -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($DeviceSha -ne $HostSha) { throw "Device APK hash mismatch: $Name" }
}
adb.exe -s $Serial push $ManifestPath "$Base/component-groups.jsonl"
if ($LASTEXITCODE -ne 0) { throw 'Manifest stage failed.' }
$DeviceManifestSha = ((& adb.exe -s $Serial shell sha256sum "$Base/component-groups.jsonl") -split '\s+')[0].Trim().ToLowerInvariant()
if ($DeviceManifestSha -ne $ManifestSha) { throw 'Device manifest hash mismatch.' }

& adb.exe -s $Serial shell am instrument -w -r -e class 'com.vibesync.antivirus.validation.DrebinDeviceValidationHarnessTest#exportPairedVectorsAndMeasureInference' -e appCommit $AppCommit -e additionalTestOutputDir "$Base/utp-output" $Runner
if ($LASTEXITCODE -ne 0) { throw 'Drebin device harness failed.' }

$ReportPath = Join-Path $OutDir 'drebin-device-validation.json'
adb.exe -s $Serial pull "$Base/results/drebin-device-validation.json" $ReportPath
if ($LASTEXITCODE -ne 0) { throw 'Android report pull failed.' }
~~~

The complete vectors are in the private report at results/drebin-device-validation.json. The harness also records schema_sha256, android_app.commit, android_app.api_level and component_group_summary.manifest_sha256.

## Convert to android-groups-expanded-143-pr119.jsonl

The following host-side conversion checks the manifest digest, frozen schema digest, exact Android commit, sample count, component hashes, group hashes and binary vector shape. It refuses to emit a parity JSONL if any group is UNSCANNABLE or incomplete.

~~~powershell
$Report = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
$ExpectedSchemaSha = 'ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac'
if ($Report.schema_sha256 -ne $ExpectedSchemaSha) { throw 'Frozen schema SHA mismatch.' }
if ($Report.android_app.commit -ne $AppCommit) { throw 'Android commit mismatch.' }
if ($Report.component_group_summary.manifest_sha256 -ne $ManifestSha) { throw 'Manifest SHA mismatch.' }
if ($Report.component_group_summary.group_count -ne $ManifestRows.Count) { throw 'Android group count mismatch.' }
if ($Report.component_group_summary.unscannable -ne 0) { throw 'UNSCANNABLE groups exist; do not coerce or drop them.' }

function Get-CanonicalGroupSha256($Components) {
    $Parts = @($Components | ForEach-Object { ("{0}{1}{2}{3}" -f $_.component, [char]9, $_.apk_sha256.ToLowerInvariant(), [char]10) })
    [Array]::Sort($Parts, [StringComparer]::Ordinal)
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes([string]::Concat($Parts))
    $Hash = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($Hash.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $Hash.Dispose() }
}

$ManifestById = @{}
foreach ($Group in $ManifestRows) { $ManifestById[[string]$Group.sample_id] = $Group }
$Groups = @($Report.component_group_results)
if ($Groups.Count -ne $ManifestRows.Count) { throw 'Android report row count mismatch.' }

$Lines = foreach ($Group in $Groups) {
    $Id = [string]$Group.sample_id
    if (!$ManifestById.ContainsKey($Id)) { throw "Unexpected sample ID: $Id" }
    $InputGroup = $ManifestById[$Id]
    $ExpectedGroupSha = Get-CanonicalGroupSha256 $InputGroup.components
    if ($Group.component_group_sha256 -ne $ExpectedGroupSha) { throw "Group digest mismatch: $Id" }

    $ExpectedComponents = @($InputGroup.components | ForEach-Object { [pscustomobject]@{ component = [string]$_.component; apk_sha256 = [string]$_.apk_sha256 } } | Sort-Object component)
    $ActualComponents = @($Group.component_apk_hashes | ForEach-Object { [pscustomobject]@{ component = [string]$_.component; apk_sha256 = [string]$_.apk_sha256 } } | Sort-Object component)
    if ((ConvertTo-Json -InputObject $ExpectedComponents -Compress) -ne (ConvertTo-Json -InputObject $ActualComponents -Compress)) { throw "Component hash mismatch: $Id" }

    if ($Group.android_status -ne 'FEATURES') { throw "Sample $Id is $($Group.android_status): $($Group.android_reason)" }
    $Bits = @($Group.android_vector)
    if ($Bits.Count -ne 215 -or @($Bits | Where-Object { ($_ -ne 0) -and ($_ -ne 1) }).Count -ne 0) { throw "Invalid 215-bit vector: $Id" }

    $Row = [ordered]@{
        sample_id                       = $Id
        component_group_sha256          = [string]$Group.component_group_sha256
        apk_group_sha256                = [string]$Group.component_group_sha256
        component_apk_hashes            = $ActualComponents
        manifest_sha256                 = $ManifestSha
        schema_sha256                   = [string]$Report.schema_sha256
        android_vector_length           = 215
        android_status                  = 'FEATURES'
        android_reason                  = $null
        android_vector                  = $Bits
        android_extractor_id            = 'com.vibesync.antivirus.core.engine.DrebinApkExtractor'
        android_extractor_parity_marker = 'A48_TYPE_IDS_AND_METHOD_IDS'
        android_app_commit              = [string]$Report.android_app.commit
        android_api_level               = [int]$Report.android_app.api_level
    }
    ConvertTo-Json -InputObject $Row -Depth 16 -Compress
}

$OutputPath = Join-Path $OutDir 'android-groups-expanded-143-pr119.jsonl'
[System.IO.File]::WriteAllLines($OutputPath, [string[]]$Lines, [System.Text.UTF8Encoding]::new($false))
if ((Get-Content -LiteralPath $OutputPath).Count -ne $ManifestRows.Count) { throw 'JSONL count mismatch.' }
Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256
Write-Host "Created private B37 export: $OutputPath"
~~~

## Exact B37 JSONL provenance fields

Each FEATURES line contains:

| Field | Origin | Verification requirement |
|---|---|---|
| sample_id | Android report, joined against manifest | Exact stable identifier; also present in reference and ML |
| component_group_sha256 | Android report | Equals independent digest from component names and individual APK hashes; equals reference and ML |
| apk_group_sha256 | Host alias | Must equal component_group_sha256 exactly |
| component_apk_hashes | Android report, checked against manifest | Same component names and APK SHA-256 values |
| manifest_sha256 | Host hash of exact manifest bytes; compared to Android summary | Must match reference-side manifest digest |
| schema_sha256 | Android report | Exactly the frozen Drebin-215 schema hash above |
| android_vector_length | Host-derived from vector | Exactly 215 |
| android_status | Android report | FEATURES for a parity row |
| android_reason | Android report | Null for FEATURES; preserve reason for failures |
| android_vector | Android report | Exactly 215 integer bits, each 0 or 1, canonical schema order |
| android_extractor_id | Host annotation | com.vibesync.antivirus.core.engine.DrebinApkExtractor |
| android_extractor_parity_marker | Host annotation | A48_TYPE_IDS_AND_METHOD_IDS |
| android_app_commit | Android report | 7e102f880bf95006bf6419ab854821f1767270df |
| android_api_level | Android report, Build.VERSION.SDK_INT | Actual API per device/run; do not infer from model |

The canonical group digest is SHA-256 of UTF-8 bytes formed by sorting component names ordinally and concatenating, for each component, component-name + TAB + lowercase APK SHA-256 + LF. Every component record, including the last, has a trailing LF. The manifest digest is the SHA-256 of the exact raw component-groups.jsonl bytes, not normalized JSON.

B37 must join reference, ML and Android rows by sample_id and require matching component-group digest, individual component hashes, manifest digest and schema digest before bitwise comparison. Validate 215-bit shape, binary values, parity marker, app commit and API metadata. Keep mismatches and UNSCANNABLE outcomes explicit.

## Change boundary

This handoff is documentation-only. It does not change DrebinFeatureContract.kt, model files or flags, YARA rules, hash databases, scanner verdict policy, production code, CI/release workflows or the ML repository. PR #118 remains open draft and unmerged. Step 5 remains blocked until the ML agent confirms B37 three-way ID/hash/schema/vector checks pass.
