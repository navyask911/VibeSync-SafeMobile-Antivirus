# B37 Android expanded-143 vector export handoff

This runbook produces the private host-side JSONL artifact **android-groups-expanded-143-pr119.jsonl** using the merged A48/A49 Android extractor. Keep APK inputs, component manifest, full report, JSONL output and provenance sidecar private. Sample APKs are statically parsed; they are not installed or executed.

## Pinned source and identifiers

- Android source commit: **7e102f880bf95006bf6419ab854821f1767270df** (PR #119 merge commit)
- PR #119 head: **86c2e5c99f5451b5c1c201fd4aff5690de6cb6f4**
- Android extractor ID (sidecar only): **com.vibesync.antivirus.core.engine.DrebinApkExtractor**
- Android parity marker (sidecar only): **A48_TYPE_IDS_AND_METHOD_IDS**
- Frozen feature schema SHA-256: **ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac**

Build from the exact merge commit. Do not use a moving branch head. The build embeds the source SHA through the safeMobileSourceCommit Gradle property; the instrumentation harness receives the same SHA through appCommit.

## Input manifest

Use the exact B37-approved component-groups.jsonl bytes and the same APK components used by reference and ML. One JSON object per line:

~~~json
{"sample_id":"fdroid-b0000","components":[{"component":"base","file":"b0000.apk","apk_sha256":"<64-lowercase-hex>"},{"component":"split_0","file":"b0000-split.apk","apk_sha256":"<64-lowercase-hex>"}]}
~~~

Each sample ID must be stable and unique. Each group must contain exactly one base and zero or more uniquely named split_* components. Each file is a safe basename under drebin-validation/apks. APK hashes must be lowercase SHA-256 of the exact file bytes. Keep component names and bytes identical across the reference, ML and Android runs. This export is intended for 143 groups; the PowerShell run below rejects any other count.

## Run the Android harness (Windows PowerShell 5.1)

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
if ($ManifestRows.Count -ne 143) { throw "Expected exactly 143 groups; found $($ManifestRows.Count)." }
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

### Minimal device invocation after build and staging

When the app and instrumentation APKs are installed, and all manifest-referenced APKs plus component-groups.jsonl are staged at Base, run:

~~~powershell
$AppCommit = '7e102f880bf95006bf6419ab854821f1767270df'
$Base = '/sdcard/Android/data/com.vibesync.antivirus.debug/files/drebin-validation'
$Runner = 'com.vibesync.antivirus.debug.test/androidx.test.runner.AndroidJUnitRunner'
adb.exe -s $Serial shell am instrument -w -r -e class 'com.vibesync.antivirus.validation.DrebinDeviceValidationHarnessTest#exportPairedVectorsAndMeasureInference' -e appCommit $AppCommit -e additionalTestOutputDir "$Base/utp-output" $Runner
if ($LASTEXITCODE -ne 0) { throw 'Drebin device harness failed.' }
adb.exe -s $Serial pull "$Base/results/drebin-device-validation.json" (Join-Path $OutDir 'drebin-device-validation.json')
if ($LASTEXITCODE -ne 0) { throw 'Android report pull failed.' }
~~~

The complete vectors are in the private report at results/drebin-device-validation.json. Android report metadata includes schema_sha256, android_app.commit, android_app.api_level and component_group_summary.manifest_sha256.

## Convert to android-groups-expanded-143-pr119.jsonl

**B38 Android row schema:** use exactly seven keys per JSONL record:

- sample_id
- apk_group_sha256
- android_app_commit
- android_api_level
- android_status
- android_vector
- android_reason

This exact shape is enforced by the Android instrumentation test and JSONL readers in the Android repo. Do not add aliases or host diagnostic fields to Android JSONL rows. Keep component hashes, input-manifest/schema hashes, extractor ID and A48 marker in the companion provenance sidecar. Reference-only fields extractor_id and feature_mapping_status stay on reference rows; do not fabricate them on Android rows.

~~~powershell
$Report = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
$ExpectedSchemaSha = 'ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac'
if ($Report.schema_sha256 -ne $ExpectedSchemaSha) { throw 'Frozen schema SHA mismatch.' }
if ($Report.android_app.commit -ne $AppCommit) { throw 'Android commit mismatch.' }
if ([int]$Report.android_app.api_level -lt 26) { throw 'Android API level must be >= 26.' }
if ($Report.component_group_summary.manifest_sha256 -ne $ManifestSha) { throw 'Manifest SHA mismatch.' }
if ($Report.component_group_summary.group_count -ne 143 -or $ManifestRows.Count -ne 143) { throw 'Expected 143 complete Android groups.' }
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
if ($Groups.Count -ne 143) { throw 'Android report row count mismatch.' }

$Lines = New-Object 'System.Collections.Generic.List[string]'
$ProvenanceGroups = New-Object 'System.Collections.Generic.List[object]'
foreach ($Group in $Groups) {
    $Id = [string]$Group.sample_id
    if (!$ManifestById.ContainsKey($Id)) { throw "Unexpected sample ID: $Id" }
    $InputGroup = $ManifestById[$Id]
    $ExpectedGroupSha = Get-CanonicalGroupSha256 $InputGroup.components
    if ($Group.component_group_sha256 -ne $ExpectedGroupSha) { throw "Group digest mismatch: $Id" }

    $ExpectedComponents = @($InputGroup.components | ForEach-Object { [pscustomobject]@{ component = [string]$_.component; apk_sha256 = [string]$_.apk_sha256 } } | Sort-Object component)
    $ActualComponents = @($Group.component_apk_hashes | ForEach-Object { [pscustomobject]@{ component = [string]$_.component; apk_sha256 = [string]$_.apk_sha256 } } | Sort-Object component)
    if ((ConvertTo-Json -InputObject $ExpectedComponents -Compress) -ne (ConvertTo-Json -InputObject $ActualComponents -Compress)) { throw "Component hash mismatch: $Id" }

    if ($Group.android_status -ne 'FEATURES') { throw "Sample $Id is $($Group.android_status): $($Group.android_reason)" }
    if ($null -ne $Group.android_reason) { throw "FEATURES row has non-null reason: $Id" }
    $Bits = @($Group.android_vector)
    $InvalidBits = @($Bits | Where-Object {
        ($_ -is [bool]) -or
        (-not (($_ -is [int]) -or ($_ -is [long]))) -or
        (($_ -ne 0) -and ($_ -ne 1))
    })
    if ($Bits.Count -ne 215 -or $InvalidBits.Count -ne 0) { throw "Invalid 215-bit integer vector: $Id" }

    $Row = [ordered]@{
        sample_id          = $Id
        apk_group_sha256   = [string]$Group.component_group_sha256
        android_app_commit = [string]$Report.android_app.commit
        android_api_level  = [int]$Report.android_app.api_level
        android_status     = 'FEATURES'
        android_vector     = $Bits
        android_reason     = $null
    }
    $JsonLine = ConvertTo-Json -InputObject $Row -Depth 8 -Compress
    $ParsedLine = $JsonLine | ConvertFrom-Json
    $ExpectedKeys = @('sample_id','apk_group_sha256','android_app_commit','android_api_level','android_status','android_vector','android_reason')
    $ActualKeys = @($ParsedLine.PSObject.Properties.Name | Sort-Object)
    $SortedExpectedKeys = @($ExpectedKeys | Sort-Object)
    if ((Compare-Object -ReferenceObject $SortedExpectedKeys -DifferenceObject $ActualKeys).Count -ne 0) {
        throw "Unexpected Android JSONL row schema: $Id"
    }
    $Lines.Add($JsonLine)

    $ProvenanceGroups.Add([pscustomobject][ordered]@{
        sample_id = $Id
        apk_group_sha256 = [string]$Group.component_group_sha256
        component_apk_hashes = $ActualComponents
    })
}

$OutputPath = Join-Path $OutDir 'android-groups-expanded-143-pr119.jsonl'
[System.IO.File]::WriteAllLines($OutputPath, $Lines.ToArray(), [System.Text.UTF8Encoding]::new($false))
if ((Get-Content -LiteralPath $OutputPath).Count -ne 143) { throw 'JSONL must contain exactly 143 rows.' }

# Run-level provenance and component hashes stay outside the strict seven-key rows.
$Provenance = [ordered]@{
    artifact_name = 'android-groups-expanded-143-pr119.jsonl'
    android_app_commit = [string]$Report.android_app.commit
    android_api_level = [int]$Report.android_app.api_level
    android_component_manifest_sha256 = $ManifestSha
    feature_schema_sha256 = [string]$Report.schema_sha256
    android_extractor_id = 'com.vibesync.antivirus.core.engine.DrebinApkExtractor'
    android_extractor_parity_marker = 'A48_TYPE_IDS_AND_METHOD_IDS'
    sample_count = 143
    groups = $ProvenanceGroups.ToArray()
}
$ProvenancePath = Join-Path $OutDir 'android-groups-expanded-143-pr119.provenance.json'
$Provenance | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $ProvenancePath -Encoding UTF8

Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256
Get-FileHash -LiteralPath $ProvenancePath -Algorithm SHA256
Write-Host "Created private B38 Android JSONL: $OutputPath"
Write-Host "Created private host provenance sidecar: $ProvenancePath"
~~~

## Companion provenance and reference-side metadata

The companion file android-groups-expanded-143-pr119.provenance.json preserves details without changing the strict Android JSONL schema:

- android_component_manifest_sha256: SHA-256 of the exact raw component-groups.jsonl bytes staged to Android.
- feature_schema_sha256: SHA-256 of the frozen feature_schema.json bytes verified by the Android harness.
- android_extractor_id and android_extractor_parity_marker: identify the Android extractor implementation and A48 change.
- Per sample: apk_group_sha256 and each named component's individual APK SHA-256.

Reference rows retain their own fields, including extractor_id, feature_mapping_status, dataset_manifest_sha256 and feature_schema_sha256. Do not copy reference extractor_id or feature_mapping_status values into Android rows. Do not relabel android_component_manifest_sha256 as dataset_manifest_sha256 unless the reference dataset manifest is the exact same byte-for-byte file. If it is identical, B37 can verify the hashes; otherwise keep the provenance values distinct.

## B37/B38 acceptance boundary

B38 should validate the exact seven-key Android row schema, join all three sources by sample_id, verify apk_group_sha256 equality, require Android status FEATURES and null reason, validate exactly 215 binary bits, confirm the pinned Android commit and API >=26, then compare vectors. Use the companion sidecar and reference-side dataset/schema fields for additional manifest/schema provenance checks. Keep mismatches and UNSCANNABLE outcomes explicit; never coerce failures into zero vectors.

This export is parity evidence only. It does not validate model efficacy, change a model flag or authorize Step 5. Step 5 remains BLOCKED until the ML agent confirms B37/B38 three-way ID/hash/schema/vector checks pass.

## Change boundary

This handoff is documentation-only. It does not change DrebinFeatureContract.kt, model files or flags, YARA rules, hash databases, scanner verdict policy, production code, CI/release workflows or the ML repository. PR #118 remains open draft and unmerged.
