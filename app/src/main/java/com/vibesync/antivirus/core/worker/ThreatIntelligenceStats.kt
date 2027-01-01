package com.vibesync.antivirus.core.worker

import java.time.Duration
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneId
import org.json.JSONObject
import org.json.JSONTokener

/** Release-reported research statistics, never a device scan result or an activation gate. */
internal data class ThreatIntelligenceStats(
    val totalMalwareSamples: Long,
    val accuracyFraction: Double,
    val totalDownloads: Long,
    val lastUpdated: String,
    val totalBenignSamples: Long? = null,
    val modelVersion: String? = null,
    val downloadsLastUpdated: String? = null,
    val downloadsSource: String? = null,
    val lastSyncEpochMs: Long? = null,
    val publishedAt: String? = null
) {
    companion object {
        const val FILE_NAME = "stats.json"
        const val MAX_BYTES = 16 * 1024
        const val GITHUB_MODEL_DOWNLOAD_SOURCE = "github_release_asset_download_count"

        /** Reject incomplete/corrupt input rather than presenting invented zero counts. */
        fun parse(bytes: ByteArray): ThreatIntelligenceStats? = runCatching {
            require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES)
            val tokens = JSONTokener(bytes.toString(Charsets.UTF_8))
            val json = tokens.nextValue() as? JSONObject ?: error("Statistics must be an object")
            require(tokens.nextClean() == '\u0000')
            fun count(key: String): Long {
                val number = json.get(key) as? Number ?: error("Count is not numeric")
                return number.toString().toBigDecimal().longValueExact().also { require(it >= 0) }
            }
            fun optionalCount(key: String): Long? =
                if (!json.has(key) || json.isNull(key)) null else count(key)

            val samples = count("total_malware_samples")
            val downloads = count("total_downloads")
            val rawAccuracy = json.get("accuracy")
            val explicitlyPercent = rawAccuracy is String && rawAccuracy.trim().endsWith('%')
            val accuracy = when (rawAccuracy) {
                is Number -> rawAccuracy.toDouble()
                is String -> if (explicitlyPercent) rawAccuracy.trim().dropLast(1).trim().toDouble()
                    else error("Accuracy string needs a percent sign")
                else -> error("Accuracy is not numeric")
            }
            require(accuracy.isFinite() && accuracy in 0.0..100.0)
            val fraction = if (explicitlyPercent || accuracy > 1.0) accuracy / 100.0 else accuracy
            val updated = json.get("last_updated") as? String ?: error("Update date is not text")
            require(updated.length in 1..64)
            // Accept an ISO date or a timestamp with an explicit offset; never guess a timezone.
            require(runCatching { OffsetDateTime.parse(updated) }.isSuccess ||
                runCatching { LocalDate.parse(updated) }.isSuccess)

            val modelVersion = (json.opt("model_version") as? String)?.takeIf {
                it.isNotBlank() && it.length <= 64
            }
            val downloadsUpdated = (json.opt("downloads_last_updated") as? String)?.also {
                require(it.length in 1..64 && runCatching { OffsetDateTime.parse(it) }.isSuccess)
            }
            val downloadsSource = (json.opt("downloads_source") as? String)?.also {
                require(it == GITHUB_MODEL_DOWNLOAD_SOURCE)
            }
            require((downloadsUpdated == null) == (downloadsSource == null)) {
                "Download counter source and timestamp must be supplied together."
            }
            if (downloadsUpdated != null) {
                require(downloadsSource == GITHUB_MODEL_DOWNLOAD_SOURCE)
            }
            val publishedAt = (json.opt("published_at") as? String)?.also {
                require(it.length in 1..64 && runCatching { OffsetDateTime.parse(it) }.isSuccess)
            }
            val lastSyncEpochMs = if (!json.has("last_sync_epoch_ms") || json.isNull("last_sync_epoch_ms")) {
                null
            } else {
                val number = json.get("last_sync_epoch_ms") as? Number
                    ?: error("Local sync time is not numeric")
                number.toString().toBigDecimal().longValueExact().also { require(it > 0L) }
            }
            ThreatIntelligenceStats(
                totalMalwareSamples = samples,
                accuracyFraction = fraction,
                totalDownloads = downloads,
                lastUpdated = updated,
                totalBenignSamples = optionalCount("total_benign_samples"),
                modelVersion = modelVersion,
                downloadsLastUpdated = downloadsUpdated,
                downloadsSource = downloadsSource,
                lastSyncEpochMs = lastSyncEpochMs,
                publishedAt = publishedAt
            )
        }.getOrNull()
    }
}

internal data class ThreatIntelligenceUpstreamAge(
    val days: Long,
    val hours: Long
)

/** Explicit display-only freshness windows; these never gate scanning or inference. */
internal object ThreatIntelligenceFreshnessPolicy {
    const val UPSTREAM_STALE_AFTER_MS = 30L * 24L * 60L * 60L * 1000L
    const val FEED_STALE_AFTER_MS = 7L * 24L * 60L * 60L * 1000L

    private fun upstreamUpdatedAtMillis(stats: ThreatIntelligenceStats): Long? = runCatching {
        OffsetDateTime.parse(stats.lastUpdated).toInstant().toEpochMilli()
    }.recoverCatching {
        LocalDate.parse(stats.lastUpdated).atStartOfDay(ZoneId.systemDefault())
            .toInstant().toEpochMilli()
    }.getOrNull()

    /** Exact elapsed whole days and remaining hours, evaluated at display/refresh time. */
    fun upstreamAge(
        stats: ThreatIntelligenceStats,
        nowMillis: Long = System.currentTimeMillis()
    ): ThreatIntelligenceUpstreamAge? {
        val updatedAt = upstreamUpdatedAtMillis(stats) ?: return null
        if (nowMillis < updatedAt) return null
        val hours = Duration.ofMillis(nowMillis - updatedAt).toHours()
        return ThreatIntelligenceUpstreamAge(days = hours / 24L, hours = hours % 24L)
    }

    fun isUpstreamStatsStale(
        stats: ThreatIntelligenceStats,
        nowMillis: Long = System.currentTimeMillis()
    ): Boolean {
        val updatedAt = upstreamUpdatedAtMillis(stats) ?: return true
        return nowMillis >= updatedAt && nowMillis - updatedAt >= UPSTREAM_STALE_AFTER_MS
    }

    /** Unknown sync time is shown as unknown, not mislabeled as stale. */
    fun isFeedStale(lastSuccessfulSyncAt: Long?, nowMillis: Long = System.currentTimeMillis()): Boolean {
        val timestamp = lastSuccessfulSyncAt ?: return false
        return nowMillis >= timestamp && nowMillis - timestamp >= FEED_STALE_AFTER_MS
    }
}
