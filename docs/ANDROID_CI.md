# Android CI lanes

The Android CI workflow has two validation lanes so pull requests get fast,
bug-focused feedback without rebuilding release packages and emulator fixtures
on every update.

## Pull requests

Pull requests and pushes to the active Shield-fix branch run:

- The offline and optional-feed debug unit-test suites.
- Kotlin compilation for both offline and feed debug app variants.
- Kotlin compilation of the offline and feed Android instrumentation-test sources.
- Offline and feed debug lint.
- The version-code, locale/resource, dataset-tooling fixture, detection-readiness,
  privacy, contribution-consent, and release-readiness Python guards.
- The approved research-asset integrity download required by the app's build.

Pull requests do not execute Paparazzi screenshot classes (the three
snapshot test classes and the three font-scale subclasses are excluded by a
temporary Gradle test filter), native Rust/NDK packaging, release APK/AAB builds,
dependency SBOM/dependency-tree generation, release signature/alignment checks,
reusable emulator APK packaging, or the multi-API emulator matrix.

## Post-merge and non-PR runs

Pushes to the configured main/release branches and manual workflow runs retain
the full validation path: Paparazzi verification, native YARA-X packaging,
offline/feed APK/AAB builds, release artifact/signature/alignment checks,
SBOM and dependency inventories, instrumentation APK packaging, and the
required Android API/shard emulator tests.

A signed APK/AAB is therefore produced and checked after a merge, not on each
PR update.

## Concurrency

Android CI uses one concurrency group per workflow and head branch ref. A
pull-request event and a push event for the same branch share that group. A
newer run cancels an older queued or running run in the same group. On a pull request, a small
least-privilege cleanup job also cancels older queued/running Android CI runs
for the same head branch, including runs created before the concurrency key
was changed.
