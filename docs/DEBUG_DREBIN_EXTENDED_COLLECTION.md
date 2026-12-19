# A42 debug-only full DEX reference collection

This diagnostic is deliberately isolated from production.

- Implementation: `app/src/debug/java/com/vibesync/antivirus/core/engine/DebugDrebinExtendedExtractor.kt`
- Optional runner: `app/src/androidTest/java/com/vibesync/antivirus/core/engine/DebugDrebinExtendedExtractorTest.kt`
- No release source, production scanner path, production YARA rule, hash database, or model guard is changed.
- The ordinary vector is produced by the unchanged `DrebinApkExtractor.extract`.
- The extended vector is a second diagnostic vector using the same schema and observations plus every dexlib2 `ReferenceType.METHOD` and `ReferenceType.TYPE` entry.

## Stage local samples on a connected Android emulator

The `offlineDebug` variant uses application ID `com.vibesync.antivirus.debug` (the debug build type appends `.debug`). The test obtains its directory from `getExternalFilesDir(null)`, so the staging directory must use that application ID.

PowerShell 5.1:

```powershell
$Repo = 'C:\src\VibeSync-SafeMobile-Antivirus'
Set-Location $Repo

# Install the debug app first so its app-specific external directory exists.
.\gradlew :app:installOfflineDebug

$SampleRoot = 'C:\Users\Admin\Downloads\SafeMobile-Step1-143-Pair\step1-recovered-apks-20261218T122903Z'
$PairRoot = Split-Path -Parent $SampleRoot
$DeviceDir = '/sdcard/Android/data/com.vibesync.antivirus.debug/files/a42-dex-refs'

adb shell "mkdir -p $DeviceDir"

foreach ($name in @('b0000.apk', 'b0003.apk', 'b0018.apk')) {
    $source = Join-Path $SampleRoot $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Missing sample APK: $source"
    }
    adb push "$source" "$DeviceDir/$name"
    if ($LASTEXITCODE -ne 0) { throw "adb push failed for $name" }
}

# The reference file is in the parent SafeMobile-Step1-143-Pair directory.
$Reference = Join-Path $PairRoot 'reference-groups-expanded.jsonl'
if (Test-Path -LiteralPath $Reference -PathType Leaf) {
    adb push "$Reference" "$DeviceDir/reference-groups-expanded.jsonl"
    if ($LASTEXITCODE -ne 0) { throw 'adb push failed for reference JSONL.' }
} else {
    Write-Warning "Reference JSONL not found: $Reference (baseline/extended vectors still run, but reference comparisons will be null)."
}

# Run only the A42 diagnostic instrumentation class.
.\gradlew :app:connectedOfflineDebugAndroidTest `
  '-Pandroid.testInstrumentationRunnerArguments.class=com.vibesync.antivirus.core.engine.DebugDrebinExtendedExtractorTest'

# Pull the local JSON report back to the repository working directory.
$Output = Join-Path $PWD 'a42-extended-dex-diagnostics.json'
adb pull "$DeviceDir/a42-extended-dex-diagnostics.json" "$Output"
if ($LASTEXITCODE -ne 0) { throw 'Could not retrieve the A42 diagnostic JSON.' }
Get-Item -LiteralPath $Output
```

The optional test skips when the three sample APKs are not staged. It does not install, launch, or execute those sample APKs; it only reads their ZIP manifests and DEX entries. Only the SafeMobile app and its AndroidJUnitRunner are installed.

## Output

The JSON report contains, for each sample:

- Baseline and extended 215-bit vectors.
- Reference vector when one unique 215-element binary vector can be identified in that sample's JSONL record.
- Exact slot numbers changed from 0 to 1 and any unexpected 1-to-0 changes.
- Per-slot baseline, extended, and reference values for the 20 A39 mismatch slots.
- Counts of DEX type references, method references, and actual INVOKE_* observations.
- Selected reflection, class-loading, and framework type/method references.

If the reference JSONL record has zero or multiple distinct 215-element binary vectors, the test records no reference vector for that sample rather than selecting one arbitrarily.

## Interpretation limits

A vector match after adding method_ids/type_ids is diagnostic evidence only. The method_ids table can contain references that are not invoked; adding all of them may increase feature coverage but may also reproduce reference-side false positives. In particular, samples without method_ids entries for `Context.registerReceiver` or `Context.unregisterReceiver` cannot gain those method indicators from this extension.

Do not merge this diagnostic branch into production. Review the paired raw observations and false-positive/false-negative directions first. A production extractor proposal, including focused tests and resource-limit review, is a separate follow-up.
