package com.vibesync.antivirus.core.worker

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.vibesync.antivirus.SafeMobileApp
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject

/**
 * Refreshes only the published research stats asset for Shield.
 * It never downloads/stages a model, performs a scan, or changes model readiness.
 */
class ThreatIntelligenceStatsWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    private val app = context.applicationContext
    private val preferences = app.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .callTimeout(60, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        try {
            if (!app.getSharedPreferences(SafeMobileApp.PRIVACY_PREFS, Context.MODE_PRIVATE)
                    .getBoolean(SafeMobileApp.PRIVACY_ACKNOWLEDGED, false)) {
                return@withContext Result.success()
            }
            val syncState = ThreatIntelligenceStatsSyncStore(app)
            syncState.markRunning()
            val outcome = fetchAndCache(
                ThreatIntelligenceStore(app.filesDir),
                preferences.getString(KEY_ETAG, null),
                conditional = true
            )
            syncState.markSuccess(outcome)
            Result.success()
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            runCatching {
                ThreatIntelligenceStatsSyncStore(app).markRetry(
                    "The refresh was interrupted; the last verified research snapshot was retained."
                )
            }
            throw cancelled
        } catch (_: IOException) {
            ThreatIntelligenceStatsSyncStore(app).markRetry(
                "The upstream request failed temporarily. WorkManager will retry; the last verified snapshot was retained."
            )
            Result.retry()
        } catch (_: InvalidUpstreamStats) {
            ThreatIntelligenceStatsSyncStore(app).markFailure(
                "The latest eligible release did not contain a valid, verifiable stats.json asset. The last verified snapshot was retained."
            )
            Result.failure()
        } catch (_: Exception) {
            ThreatIntelligenceStatsSyncStore(app).markFailure(
                "The research statistics refresh failed. The last verified snapshot was retained."
            )
            Result.failure()
        } finally {
            client.dispatcher.executorService.shutdown()
            client.connectionPool.evictAll()
        }
    }

    private fun fetchAndCache(store: ThreatIntelligenceStore, etag: String?, conditional: Boolean): ThreatIntelligenceStatsSyncStatus {
        val request = Request.Builder().url(RELEASES_URL)
            .header("User-Agent", "SafeMobile-Threat-Intelligence")
            .header("Accept", "application/vnd.github+json")
            .apply { if (conditional && !etag.isNullOrBlank()) header("If-None-Match", etag) }
            .build()
        val response = client.newCall(request).execute()
        if (response.code == 304) {
            response.close()
            val checkedAt = System.currentTimeMillis()
            if (store.updateSyncMetadata(checkedAt)) {
                preferences.edit().putLong(KEY_LAST_SYNC_EPOCH_MS, checkedAt).apply()
                return ThreatIntelligenceStatsSyncStatus.UNCHANGED
            }
            // An ETag without a valid local snapshot cannot establish a successful sync.
            if (conditional) return fetchAndCache(store, null, conditional = false)
            throw IOException("GitHub returned 304 but no verified statistics snapshot is cached.")
        }
        response.use { apiResponse ->
            if (apiResponse.code == 429 || apiResponse.code >= 500) {
                throw IOException("GitHub release metadata is temporarily unavailable (HTTP ${apiResponse.code}).")
            }
            if (!apiResponse.isSuccessful) throw InvalidUpstreamStats()
            val releaseBytes = readBounded(apiResponse, MAX_RELEASE_LIST_BYTES)
            val releases = runCatching { JSONArray(String(releaseBytes, Charsets.UTF_8)) }
                .getOrElse { throw InvalidUpstreamStats() }
            val (release, asset) = latestStatisticsRelease(releases)
            val publishedAt = release.optString("published_at")
            if (publishedAt.isBlank() || runCatching { OffsetDateTime.parse(publishedAt) }.isFailure) {
                throw InvalidUpstreamStats()
            }
            val assetBytes = downloadStatisticsAsset(asset)
            val actualDigest = sha256(assetBytes)
            if (assetBytes.size.toLong() != asset.optLong("size", -1L) ||
                asset.optString("digest") != "sha256:$actualDigest" ||
                ThreatIntelligenceStats.parse(assetBytes) == null) {
                throw InvalidUpstreamStats()
            }

            val checkedAt = System.currentTimeMillis()
            val enriched = JSONObject(String(assetBytes, Charsets.UTF_8))
                .put("last_sync_epoch_ms", checkedAt)
                .put("published_at", publishedAt)
            // Retain a previously verified live download counter rather than replacing it
            // with the older static counter commonly bundled in a release asset.
            store.read()?.takeIf { it.downloadsLastUpdated != null }?.let { cached ->
                enriched.put("total_downloads", cached.totalDownloads)
                    .put("downloads_last_updated", cached.downloadsLastUpdated)
                    .put("downloads_source", cached.downloadsSource)
            }
            val bytes = enriched.toString().toByteArray(Charsets.UTF_8)
            if (ThreatIntelligenceStats.parse(bytes) == null || !store.write(bytes)) {
                throw IOException("Verified statistics could not be committed to local storage.")
            }
            val newEtag = apiResponse.header("ETag")
            val editor = preferences.edit().putLong(KEY_LAST_SYNC_EPOCH_MS, checkedAt)
            if (newEtag.isNullOrBlank()) editor.remove(KEY_ETAG) else editor.putString(KEY_ETAG, newEtag)
            editor.apply()
            return ThreatIntelligenceStatsSyncStatus.UPDATED
        }
    }

    private fun latestStatisticsRelease(releases: JSONArray): Pair<JSONObject, JSONObject> {
        for (index in 0 until releases.length()) {
            val release = releases.optJSONObject(index) ?: continue
            if (release.optBoolean("draft", true) || release.optBoolean("prerelease", false)) continue
            val asset = ModelReleasePolicy.statisticsAsset(release) ?: continue
            if (asset.optString("name") == ThreatIntelligenceStats.FILE_NAME) return release to asset
        }
        throw InvalidUpstreamStats()
    }

    private fun downloadStatisticsAsset(asset: JSONObject): ByteArray {
        if (asset.optString("state") != "uploaded") throw InvalidUpstreamStats()
        val initial = runCatching { asset.getString("browser_download_url").toHttpUrl() }
            .getOrElse { throw InvalidUpstreamStats() }
        if (initial.scheme != "https" || initial.host != "github.com" ||
            !initial.encodedPath.startsWith("/$REPOSITORY/releases/download/") ||
            initial.pathSegments.lastOrNull() != ThreatIntelligenceStats.FILE_NAME || initial.query != null) {
            throw InvalidUpstreamStats()
        }
        val declaredSize = asset.optLong("size", -1L)
        if (declaredSize !in 1..ThreatIntelligenceStats.MAX_BYTES.toLong()) throw InvalidUpstreamStats()

        var current = initial
        repeat(MAX_REDIRECTS + 1) { hop ->
            val request = Request.Builder().url(current)
                .header("User-Agent", "SafeMobile-Threat-Intelligence")
                .header("Accept", "application/octet-stream")
                .build()
            val response = client.newCall(request).execute()
            if (response.isRedirect) {
                val location = response.header("Location")
                response.close()
                if (location.isNullOrBlank() || hop >= MAX_REDIRECTS) throw InvalidUpstreamStats()
                val redirect = current.resolve(location) ?: throw InvalidUpstreamStats()
                if (redirect.scheme != "https" || redirect.host !in ALLOWED_ASSET_HOSTS) throw InvalidUpstreamStats()
                current = redirect
            } else {
                response.use { assetResponse ->
                    if (assetResponse.code == 429 || assetResponse.code >= 500) {
                        throw IOException("Statistics asset is temporarily unavailable (HTTP ${assetResponse.code}).")
                    }
                    if (!assetResponse.isSuccessful) throw InvalidUpstreamStats()
                    return readBounded(assetResponse, ThreatIntelligenceStats.MAX_BYTES)
                }
            }
        }
        throw InvalidUpstreamStats()
    }

    private fun readBounded(response: Response, maximum: Int): ByteArray {
        val body = response.body ?: throw IOException("Upstream response body is empty.")
        if (body.contentLength() > maximum) throw InvalidUpstreamStats()
        val output = ByteArrayOutputStream()
        body.byteStream().use { input ->
            val buffer = ByteArray(8192)
            var total = 0
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                if (total > maximum) throw InvalidUpstreamStats()
                output.write(buffer, 0, count)
            }
        }
        return output.toByteArray()
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }

    private class InvalidUpstreamStats : Exception()

    companion object {
        const val UNIQUE_PERIODIC_NAME = "safe_mobile_threat_intelligence_stats_periodic"
        const val UNIQUE_NOW_NAME = "safe_mobile_threat_intelligence_stats_manual"
        internal const val PREFS_NAME = "safe_mobile_threat_intelligence_sync"
        private const val KEY_ETAG = "release_api_etag"
        internal const val KEY_LAST_SYNC_EPOCH_MS = "last_sync_epoch_ms"
        private const val MAX_RELEASE_LIST_BYTES = 2 * 1024 * 1024
        private const val MAX_REDIRECTS = 3
        private const val REPOSITORY = "navyask911/safemobile-Antivirus-Trained-ML-Data-of-Android-malware"
        private const val RELEASES_URL = "https://api.github.com/repos/$REPOSITORY/releases?per_page=20"
        private val ALLOWED_ASSET_HOSTS = setOf(
            "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"
        )
    }
}

/** 24-hour connected-network refresh; manual Shield requests use the same worker and ETag cache. */
object ThreatIntelligenceStatsScheduler {
    private const val PERIOD_HOURS = 24L
    private const val DAY_MS = PERIOD_HOURS * 60L * 60L * 1000L

    fun ensureScheduled(context: Context) {
        val app = context.applicationContext
        if (!privacyAcknowledged(app)) return
        val manager = WorkManager.getInstance(app)
        val periodic = PeriodicWorkRequestBuilder<ThreatIntelligenceStatsWorker>(PERIOD_HOURS, TimeUnit.HOURS)
            .setConstraints(networkConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        manager.enqueueUniquePeriodicWork(
            ThreatIntelligenceStatsWorker.UNIQUE_PERIODIC_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            periodic
        )
        val lastSync = app.getSharedPreferences(
            ThreatIntelligenceStatsWorker.PREFS_NAME, Context.MODE_PRIVATE
        ).getLong(ThreatIntelligenceStatsWorker.KEY_LAST_SYNC_EPOCH_MS, 0L).takeIf { it > 0L }
        if (lastSync == null || lastSync <= 0L || System.currentTimeMillis() - lastSync >= DAY_MS) {
            enqueueNow(app)
        }
    }

    fun enqueueNow(context: Context) {
        val app = context.applicationContext
        if (!privacyAcknowledged(app)) return
        val request = OneTimeWorkRequestBuilder<ThreatIntelligenceStatsWorker>()
            .setConstraints(networkConstraints())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(app).enqueueUniqueWork(
            ThreatIntelligenceStatsWorker.UNIQUE_NOW_NAME,
            ExistingWorkPolicy.KEEP,
            request
        )
    }

    private fun networkConstraints() = Constraints.Builder()
        .setRequiredNetworkType(NetworkType.CONNECTED)
        .build()

    private fun privacyAcknowledged(context: Context): Boolean =
        context.getSharedPreferences(SafeMobileApp.PRIVACY_PREFS, Context.MODE_PRIVATE)
            .getBoolean(SafeMobileApp.PRIVACY_ACKNOWLEDGED, false)
}
