package com.vibesync.antivirus.presentation

import com.vibesync.antivirus.core.worker.ThreatIntelligenceFreshnessPolicy
import com.vibesync.antivirus.core.worker.ThreatIntelligenceStats
import com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncSnapshot
import com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus
import com.vibesync.antivirus.data.repository.ThreatFeedSnapshot

/** Display state of the optional remote feed; it never changes local scanning behavior. */
enum class ThreatFeedRemoteMode {
    OFFLINE_BUILD,
    NOT_CONFIGURED,
    CONSENT_DISABLED,
    VERIFICATION_KEY_UNAVAILABLE,
    ENABLED
}

enum class ThreatIntelligenceRefreshFeedback {
    NONE,
    RELOADED,
    NO_VERIFIED_SNAPSHOT,
    FAILED
}

/** Release research metrics are intentionally separate from this device's local feed state. */
data class ThreatIntelligenceReleaseStatsUi(
    val totalMalwareSamples: Long,
    val accuracyFraction: Double,
    val totalDownloads: Long,
    val lastUpdated: String,
    val isStale: Boolean,
    val totalBenignSamples: Long? = null,
    val modelVersion: String? = null,
    val downloadsLastUpdated: String? = null,
    val publishedAt: String? = null,
    val lastSyncEpochMs: Long? = null,
    val elapsedAgeDays: Long? = null,
    val elapsedAgeHours: Long? = null
)

/** Observable presentation state for upstream research metrics and the device's local feed. */
data class ThreatIntelligenceUiState(
    val releaseStats: ThreatIntelligenceReleaseStatsUi? = null,
    val releaseStatsLoaded: Boolean = false,
    val isRefreshing: Boolean = false,
    val refreshFeedback: ThreatIntelligenceRefreshFeedback = ThreatIntelligenceRefreshFeedback.NONE,
    val activeLocalIndicatorCount: Int? = null,
    val feedStateLoaded: Boolean = false,
    val feedRemoteMode: ThreatFeedRemoteMode = ThreatFeedRemoteMode.NOT_CONFIGURED,
    val feedSyncStatus: String? = null,
    val feedLastAttemptAt: Long? = null,
    val feedLastSuccessAt: Long? = null,
    val feedLastSyncEpochMs: Long? = null,
    val feedServerPublishedAt: String? = null,
    val feedSyncPending: Boolean = false,
    val statsSyncPending: Boolean = false,
    val statsSyncRunning: Boolean = false,
    val statsSyncStatus: ThreatIntelligenceStatsSyncStatus = ThreatIntelligenceStatsSyncStatus.IDLE,
    val statsSyncLastAttemptAt: Long? = null,
    val statsSyncLastSuccessAt: Long? = null,
    val statsSyncError: String? = null,
    val feedImportedCount: Int? = null,
    val feedSyncError: String? = null,
    val feedIsStale: Boolean = false
) {
    internal fun withReleaseStats(
        stats: ThreatIntelligenceStats?,
        nowMillis: Long = System.currentTimeMillis()
    ): ThreatIntelligenceUiState = copy(
        // A failed/empty re-read must not erase the last verified snapshot already on screen.
        releaseStats = stats?.let {
            val age = ThreatIntelligenceFreshnessPolicy.upstreamAge(it, nowMillis)
            ThreatIntelligenceReleaseStatsUi(
                totalMalwareSamples = it.totalMalwareSamples,
                accuracyFraction = it.accuracyFraction,
                totalDownloads = it.totalDownloads,
                lastUpdated = it.lastUpdated,
                isStale = ThreatIntelligenceFreshnessPolicy.isUpstreamStatsStale(it, nowMillis),
                totalBenignSamples = it.totalBenignSamples,
                modelVersion = it.modelVersion,
                downloadsLastUpdated = it.downloadsLastUpdated,
                publishedAt = it.publishedAt,
                lastSyncEpochMs = it.lastSyncEpochMs,
                elapsedAgeDays = age?.days,
                elapsedAgeHours = age?.hours
            )
        } ?: releaseStats,
        releaseStatsLoaded = true,
        isRefreshing = false
    )

    internal fun withStatsSyncSnapshot(
        snapshot: ThreatIntelligenceStatsSyncSnapshot
    ): ThreatIntelligenceUiState = copy(
        statsSyncStatus = snapshot.status,
        statsSyncLastAttemptAt = snapshot.lastAttemptAt,
        statsSyncLastSuccessAt = snapshot.lastSuccessfulCheckAt,
        statsSyncError = snapshot.errorMessage
    )

    internal fun withFeedSnapshot(
        snapshot: ThreatFeedSnapshot,
        nowMillis: Long = System.currentTimeMillis()
    ): ThreatIntelligenceUiState = copy(
        activeLocalIndicatorCount = snapshot.activeIndicatorCount,
        feedStateLoaded = true,
        feedSyncStatus = snapshot.latestSyncState?.status,
        feedLastAttemptAt = snapshot.latestSyncState?.lastAttemptAt,
        feedLastSuccessAt = snapshot.lastSuccessfulSyncAt,
        feedLastSyncEpochMs = snapshot.latestSyncState?.lastSyncEpochMs ?: snapshot.lastSuccessfulSyncAt,
        feedServerPublishedAt = snapshot.latestSyncState?.serverPublishedAt,
        feedImportedCount = snapshot.latestSyncState?.lastImportedCount,
        feedSyncError = snapshot.latestSyncState?.lastError,
        feedIsStale = ThreatIntelligenceFreshnessPolicy.isFeedStale(snapshot.lastSuccessfulSyncAt, nowMillis)
    )
}
