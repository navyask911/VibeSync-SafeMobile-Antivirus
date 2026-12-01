# SAF observer and on-device ML validation checklist

These commands run only the app's offline debug variant. APK inputs are parsed locally and must not be installed or executed. Use APKs you are authorized to retain for research. Keep raw APKs, vectors, device reports and package identifiers private.

## Gradle checks

This repository has two product flavors: offline and feed. The offline debug tasks are the deterministic counterpart to generic testDebugUnitTest / assembleDebug:

~~~powershell
.\gradlew.bat --no-daemon :app:downloadMlAssets
.\gradlew.bat --no-daemon :app:testOfflineDebugUnitTest
.\gradlew.bat --no-daemon :app:assembleOfflineDebug
.\gradlew.bat --no-daemon :app:compileOfflineDebugAndroidTestKotlin
~~~

The PR Android CI also builds the Feed/Offline release variants, checks 16 KB alignment, privacy/AdMob/Pro gates, resources and Paparazzi. Use this to inspect available variant tasks if local Gradle task names differ:

~~~powershell
.\gradlew.bat tasks --all | Select-String -Pattern "test.*DebugUnitTest|assemble.*Debug|connected.*DebugAndroidTest"
~~~

## SAF sentinel diagnostics on physical hardware

Enable the SAF sentinel only after the user has granted the specific Downloads tree. Keep the service enabled and screen state/battery conditions fixed during measurements. Collect a baseline before the code change and repeat after installation:

## Supplied physical test phones

The two reported devices can be addressed directly. First confirm their current API values; do not assume the OS build stayed the same:

~~~powershell
$Devices = @(
    [pscustomobject]@{ Serial = "7200e8d4"; Label = "android12-device" },
    [pscustomobject]@{ Serial = "b927f2ec"; Label = "android15-device" }
)
foreach ($Device in $Devices) {
    adb.exe -s $Device.Serial get-state
    $Api = (& adb.exe -s $Device.Serial shell getprop ro.build.version.sdk).Trim()
    $Maker = (& adb.exe -s $Device.Serial shell getprop ro.product.manufacturer).Trim()
    $Model = (& adb.exe -s $Device.Serial shell getprop ro.product.model).Trim()
    "$($Device.Serial) API=$Api maker=$Maker model=$Model"
}
~~~

Keep those results with each test run. The Android 12 device is expected to report API 31 and the Android 15 device API 35; the commands above are authoritative for the actual connected build. Use these two to reproduce the reported SAF behavior, then add API 26, 33/34 and 36 physical devices for a broader support matrix if available.


~~~powershell
$Serial = "REPLACE_WITH_ADB_SERIAL"
$Package = "com.vibesync.antivirus"
adb.exe -s $Serial shell dumpsys activity services $Package
adb.exe -s $Serial shell dumpsys meminfo $Package
adb.exe -s $Serial shell dumpsys batterystats $Package
adb.exe -s $Serial shell dumpsys thermalservice
adb.exe -s $Serial logcat -d -s SafeMobileSentinel ScanDebug
~~~

With a release build, ScanDebug informational/debug events should be absent. Real warnings/errors remain visible. The observer sweeps selected trees after a 4-second debounce and has a 30-minute fallback sweep; unchanged documents are filtered using document ID, last-modified time and size.

## TFLite, DEX and YARA-X harness

The APK instrumentation harness includes:
- 215-feature schema index validation and deterministic positive/negative contract fixtures;
- harmless synthetic binary-manifest, permission, intent-action and component-class parsing fixtures;
- TFLite runtime instrumentation coverage for mapped model loading and one Interpreter reused across repeated vectors;
- YARA-X native smoke coverage for the compressed, active DEX rule asset (not the removed placeholder);
- optional cold/warm PackageScanner measurements on installed third-party apps, explicitly opt-in.

Install and stage the offline debug instrumentation APK:

~~~powershell
$Serial = "REPLACE_WITH_ADB_SERIAL"
$AppCommit = "REPLACE_WITH_EXACT_40_CHARACTER_SOURCE_COMMIT"
$Base = "/sdcard/Android/data/com.vibesync.antivirus.debug/files/drebin-validation"
adb.exe -s $Serial shell mkdir -p "$Base/apks" "$Base/utp-output" "$Base/results"
.\gradlew.bat --no-daemon :app:installOfflineDebug :app:installOfflineDebugAndroidTest
~~~

Push permitted APK samples into the app-scoped directory. The current harness accepts at most 100 APK files per run:

~~~powershell
Get-ChildItem "D:\SafeMobilePrivateValidation\apks" -Filter "*.apk" -File |
    ForEach-Object {
        adb.exe -s $Serial push $_.FullName "$Base/apks/"
        if ($LASTEXITCODE -ne 0) { throw "Failed to stage $($_.Name)" }
    }
~~~

Run extractor/TFLite/YARA-X measurements. Add the optional PackageScanner probe only when you explicitly consent to scanning up to 10 apps already installed on the test device:

~~~powershell
$Runner = "com.vibesync.antivirus.debug.test/androidx.test.runner.AndroidJUnitRunner"
adb.exe -s $Serial shell am instrument -w -e appCommit $AppCommit -e additionalTestOutputDir "$Base/utp-output" $Runner

# Separate opt-in run for installed third-party PackageScanner timings:
adb.exe -s $Serial shell am instrument -w -e appCommit $AppCommit -e additionalTestOutputDir "$Base/utp-output" -e runPackageScanner true -e packageScanLimit 10 $Runner
~~~

Pull the full local report and sanitized summary:

~~~powershell
New-Item -ItemType Directory -Force ".\validation-output" | Out-Null
adb.exe -s $Serial pull "$Base/results/drebin-device-validation.json" ".\validation-output\drebin-device-validation.json"
adb.exe -s $Serial pull "$Base/utp-output/drebin-validation-summary.json" ".\validation-output\drebin-validation-summary.json"
~~~

The full report contains APK hashes and per-sample feature vectors: keep it local/private. The sanitized summary contains aggregate measurements and is suitable for CI artifacts after reviewing it.

Repeat each measurement at least three times after the device has cooled to a comparable thermal state. Test API 26, API 33/34 and API 36 physical hardware, with ColorOS/Oplus and Pixel-class devices in the matrix. Capture OS-side snapshots alongside the report:

~~~powershell
$Tag = "api34-oplus-run1"
adb.exe -s $Serial shell getprop ro.build.version.sdk | Out-File ".\validation-output\$Tag-api.txt"
adb.exe -s $Serial shell getprop ro.product.manufacturer | Out-File ".\validation-output\$Tag-maker.txt"
adb.exe -s $Serial shell getprop ro.product.model | Out-File ".\validation-output\$Tag-model.txt"
adb.exe -s $Serial shell dumpsys meminfo $Package | Out-File ".\validation-output\$Tag-meminfo.txt"
adb.exe -s $Serial shell dumpsys thermalservice | Out-File ".\validation-output\$Tag-thermal.txt"
adb.exe -s $Serial shell dumpsys battery | Out-File ".\validation-output\$Tag-battery.txt"
adb.exe -s $Serial shell dumpsys batterystats $Package | Out-File ".\validation-output\$Tag-batterystats.txt"
~~~

## Interpretation and guardrails

- TFLite reports a model probability only when the SHA-256-pinned baseline model, schema and tensor contract are valid. The model is still labelled research_candidate.
- 0.50 is the advisory SUSPICIOUS floor. A probability >=0.85 contributes to THREAT only with qualifying YARA corroboration. ML alone remains advisory pending independent APK parity and physical-device validation.
- YARA-X loads assets/yara/safemobile_android_dex.yar.dat. The rules are heuristic; a match is not independent malware proof. Bundled hash signatures contain an EICAR test fixture, not a representative threat database.
- No metrics are updated by a harness build alone. Publish TPR/FPR only after an authorized, independently labelled corpus has been scanned on recorded hardware.
- All scanning is offline. No background telemetry, hidden contribution, APK execution or remote APK upload is part of these checks.
