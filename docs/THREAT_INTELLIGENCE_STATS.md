# Shield Threat Intelligence Engine: data provenance and refresh behavior

## Data shown on the Shield card

The card keeps upstream research/release statistics separate from this device's local threat indicators and configured-feed sync state.

| Card value | Source and meaning | What it does not mean |
|---|---|---|
| Malware samples in Drebin research pool | Malware-labelled rows in the published Drebin-215 research feature pool. The current release snapshot reports 5,574. | Not apps/APKs scanned by this phone, not live detections, and not an on-device counter. |
| Historical Drebin holdout accuracy | The published v1.0.1-model TFLite fixed Drebin holdout accuracy (97.45%, 1,414/1,451). | Not modern APK detection efficacy, feature-extractor parity, false-positive validation, or production approval. |
| GitHub model-file downloads | Cumulative GitHub `download_count` for the `malware_model.tflite` asset across standard published `vX.Y.Z-model` releases. | Not unique people, devices, installations, active users, or app downloads. Repeat downloads are possible. |
| Research snapshot | The upstream `stats.json:last_updated` value. It describes when the sample/accuracy snapshot was produced. | Not the time the dashboard HTML was regenerated or the time the download counter was queried. |
| Model downloads checked | The timestamp of the most recent successful GitHub release-API download-counter refresh, when available. | Not a new model evaluation or training run. |

The published v1.0.1-model release is immutable. Its model SHA-256 remains
`8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061` and its
215-feature schema SHA-256 remains
`ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac`.
The historical 97.45% result is research context only. The app model remains
`research_candidate`, `MODEL_VALIDATED=false`, and
`MODEL_PRODUCTION_READY=false`; this screen does not change ML readiness or
release approval.

## Upstream snapshot and download-counter provenance

The upstream ML repository publishes `docs/stats.json` and also attaches the same
statistics asset to the v1.0.1-model release. The release `stats.json` asset is
checked against its declared size and GitHub asset SHA-256 digest before the app
accepts it into the app-private cache. The last_updated timestamp is preserved
exactly; a new counter lookup must never make an old research snapshot look new.

The sample counts and accuracy come from the published training/evaluation report.
The ML repository's stats generator derives the sample counts from the labelled
feature dataset and accuracy/model size from the selected standard model release.
The published Drebin baseline's 97.45% is historical fixed-holdout accuracy, not
SafeMobile APK detection efficacy. The source repository's newer dashboard
snapshot timestamp is not the same as the stats.json last_updated timestamp;
regenerating dashboard HTML/JSON alone does not refresh the stats asset.

The original stats asset reports 315 model downloads and is timestamped
2026-11-04T13:28:23Z. That is a valid but old fallback snapshot. At the
2026-12-15 audit, the GitHub API reported 2,515 downloads for the published
v1.0.1-model malware_model.tflite asset. The app's consent-controlled
ModelUpdateWorker now refreshes this counter separately by paging the GitHub
releases API, including only non-draft, non-prerelease model tags and the
malware_model.tflite asset. It validates nonnegative integral counters and
overflow; it does not sum schema/report/notice asset downloads. It stores the
counter with downloads_last_updated and downloads_source while preserving
last_updated. If the live counter cannot be verified, the already-verified
stats.json snapshot remains available offline and the worker retries transport
failures.

A runtime-enriched cache can look like:

```json
{
  "total_malware_samples": 5574,
  "total_benign_samples": 9476,
  "model_version": "v1.0.1-model",
  "accuracy": "97.45%",
  "total_downloads": 2515,
  "last_updated": "2026-11-04T13:28:23Z",
  "downloads_last_updated": "2026-12-15T10:00:00Z",
  "downloads_source": "github_release_asset_download_count"
}
```

The example's download count and checked time are the values observed during the
2026-12-15 audit, not a permanent current value. The download source marker is
accepted only when the accompanying downloads_last_updated timestamp is a valid
ISO timestamp with an explicit offset.

## Dynamic timestamp and stale display

Research timestamps must be ISO dates or timestamps with an explicit offset.
Timestamps are parsed as instants and displayed in the device's current timezone
using the active app locale. Date-only snapshots remain date-only and use the
device timezone for elapsed-age calculations.

The upstream snapshot is marked stale after 30 elapsed 24-hour periods. The
Shield banner computes whole elapsed days and remaining hours from the
last_updated instant at refresh/state update time; it does not hardcode a generic
"more than 30 days" message. For example, 2026-11-04T13:28:23Z to
2026-12-15T10:00:00Z is 40 days and 20 hours elapsed (plus 31 minutes), even
though the calendar dates differ by 41 days. Future or unknown timestamps are not
given a fabricated negative age.

A successful configured threat-feed sync is marked stale after seven days.
That is separate from the upstream research-snapshot age.

## On-device indicators and remote-feed state

The active local indicator count is read from the device's Room malware-hash/IOC
database. It is not derived from the upstream research sample count. Feed status
and last-success time are queried only for the currently configured feed's hashed
source key, so an old sync record for a different URL is not displayed as the
current endpoint's state.

The card distinguishes these cases:

- Offline build: remote feed sync is disabled by the offline product flavour.
- Feed not configured: no HTTPS endpoint has been saved.
- Consent disabled: an endpoint is saved, but explicit remote-sync consent is off.
- Verification key unavailable: this build cannot verify the signed feed manifest.
- Enabled with no sync record: remote synchronization is configured and consented,
  but no first attempt/success has been recorded yet.
- Running, success, retry or failed: statuses from the current source's Room sync
  record. Actual errors are shown separately.

The generic feed worker is additionally constrained to an unmetered network and
charging device. Local indicators and local scanning remain available when remote
sync is disabled or unavailable. Feed credentials stay encrypted with Android
Keystore; the card never displays credentials.

## What "Refresh local stats" does

The Shield button reloads:

1. The app-private `ml-research-candidates/stats.json` cache, written atomically
   only after the release statistics asset passes size, SHA-256 and schema checks.
2. The current saved feed configuration/consent in SharedPreferences, to display
   the correct offline, unconfigured, consent-disabled, verification-key, or
   enabled state.
3. The current configured source's sync record and active indicator count from
   Room.

It does **not** download from GitHub, access the configured feed endpoint, enqueue
a threat-feed sync, run a scan, read a bundled stats asset, or access DataStore.
The consent-controlled ModelUpdateWorker separately refreshes verified upstream
metadata when its existing connected-network cadence runs. This metadata refresh
does not stage/promote a model, change verdict behavior, or alter ML readiness.

The button displays a local-refresh result: values reloaded, no verified upstream
snapshot cached, or local refresh failed with prior values retained. The Room
observer continues updating counts/status if a feed worker later changes local
state.

## Validation requirements remain separate

Artifact integrity, a historical research accuracy figure, GitHub download
counters, a successful WorkManager scan, or a populated local indicator table do
not validate current malware detection efficacy. Independent APK evaluation,
Android/reference 215-feature parity, physical-device inference/performance
evidence and the existing threshold-aware quality gates remain required before
advisory or production ML activation. No ML release asset, feature schema,
readiness flag, `approve_release` guard, signing configuration, or telemetry
boundary is modified by this display feature.
