# A42 debug-only full DEX reference collection

This diagnostic is deliberately isolated from production.

- Implementation: `app/src/debug/java/com/vibesync/antivirus/core/engine/DebugDrebinExtendedExtractor.kt`
- Optional runner: `app/src/androidTest/java/com/vibesync/antivirus/core/engine/DebugDrebinExtendedExtractorTest.kt`
- No release source, production scanner path, production YARA rule, hash database, or model guard is changed.
- The ordinary vector is produced by the unchanged `DrebinApkExtractor.extract`.
- The extended vector is a second diagnostic vector using the same schema and observations plus every dexlib2 `ReferenceType.METHOD` and `ReferenceType.TYPE` entry.

## Stage local samples on a connected Android device

The `offlineDebug` variant uses application ID `com.vibesync.antivirus.debug` (the debug build type appends `.debug`). The path below must use that ID.

PowerShell (adjust only the input directory if the files are elsewhere):

```powershell
$sampleRoot = 'C:\Users\Admin\Downloads\SafeMobile-Step1-143-Pair\step1-recovered-apks-20261218T122903Z'
$deviceDir = '/sdcard/Android/data/com.vibesync.antivirus.debug/files/a42-dex-refs'

adb shell "mkdir -p $deviceDir"
adb push "$sampleRoot\b0000.apk" "$deviceDir/b0000.apk"
adb push "$sampleRoot\b0003.apk" "$deviceDir/b0003.apk"
adb push "$sampleRoot\b0018.apk" "$deviceDir/b0018.apk"

$reference = Join-Path $sampleRoot 'reference-groups-expanded.jsonl'
if (Test-Path $reference) {
    adb push "$reference" "$deviceDir/reference-groups-expanded.jsonl"
}

.\gradlew :app:connectedOfflineDebugAndroidTest
adb pull "$deviceDir/a42-extended-dex-diagnostics.json" .
```

The optional test skips in CI when the three sample APKs are not staged. It does not download, install, or execute sample APKs. It only reads the APK ZIP manifest and DEX entries.

## Output

The JSON report contains, for each sample:

- Baseline and extended 215-bit vectors.
- Reference vector when one unique 215-element binary vector can be identified in that sample's JSONL record.
- Exact slot numbers changed from 0 to 1, and any unexpected 1-to-0 changes.
- Per-slot baseline, extended, and reference values for the 20 A39 mismatch slots.
- Counts of DEX type references, method references, and actual INVOKE_* observations.
- The selected framework class descriptors and method references relevant to the A39 slots.

If the reference JSONL record has zero or multiple distinct 215-bit binary vectors, the test records no reference vector for that sample rather than selecting one arbitrarily.

## Interpretation limits

A vector match after adding method_ids/type_ids is diagnostic evidence only. The method_ids table can contain references that are not invoked; adding all of them may increase feature coverage but may also reproduce reference-side false positives. In particular, samples without method_ids entries for `Context.registerReceiver` or `Context.unregisterReceiver` cannot gain those method indicators from this extension.

Do not merge this diagnostic branch into production. Review the paired raw observations and false-positive/false-negative directions first. A production extractor proposal, including focused tests and privacy/resource-limit review, is a separate follow-up.
