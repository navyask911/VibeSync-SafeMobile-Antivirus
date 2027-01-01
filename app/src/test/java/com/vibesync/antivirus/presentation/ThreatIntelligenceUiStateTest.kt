package com.vibesync.antivirus.presentation

import com.vibesync.antivirus.core.worker.ThreatIntelligenceStats
import com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncSnapshot
import com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus
import com.vibesync.antivirus.data.local.ThreatFeedSyncStateEntity
import com.vibesync.antivirus.data.repository.ThreatFeedSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatIntelligenceUiStateTest {
    private val now = 1_800_000_000_000L

    @Test
    fun upstreamReleaseMetricsStayDistinctAndCarryTheirRealTimestamp() {
        val stats = ThreatIntelligenceStats(
            totalMalwareSamples = 5_560L,
            accuracyFraction = 0.9745,
            totalDownloads = 12_000L,
            lastUpdated = "2026-10-31T00:00:00Z"
        )
        val state = ThreatIntelligenceUiState().withReleaseStats(stats, now)

        assertTrue(state.releaseStatsLoaded)
        assertEquals(5_560L, state.releaseStats?.totalMalwareSamples)
        assertEquals(12_000L, state.releaseStats?.totalDownloads)
        assertEquals("2026-10-31T00:00:00Z", state.releaseStats?.lastUpdated)
        assertTrue(state.releaseStats?.isStale == true)
        assertNull(state.activeLocalIndicatorCount)
    }

    @Test
    fun aMissingReReadPreservesTheLastVerifiedUpstreamSnapshot() {
        val stats = ThreatIntelligenceStats(
            totalMalwareSamples = 5_560L,
            accuracyFraction = 0.9745,
            totalDownloads = 12_000L,
            lastUpdated = "2026-10-31T00:00:00Z"
        )
        val loaded = ThreatIntelligenceUiState().withReleaseStats(stats, now)
        val afterUnavailableRead = loaded.withReleaseStats(null, now + 1L)

        assertEquals(loaded.releaseStats, afterUnavailableRead.releaseStats)
        assertTrue(afterUnavailableRead.releaseStatsLoaded)
    }

    @Test
    fun releaseStateKeepsPublisherTimeAndDeviceFetchTimeDistinct() {
        val stats = ThreatIntelligenceStats(
            totalMalwareSamples = 10L,
            accuracyFraction = 0.97,
            totalDownloads = 20L,
            lastUpdated = "2026-10-31T00:00:00Z",
            publishedAt = "2026-12-22T09:30:00Z",
            lastSyncEpochMs = now - 500L
        )
        val release = ThreatIntelligenceUiState().withReleaseStats(stats, now).releaseStats!!
        assertEquals("2026-10-31T00:00:00Z", release.lastUpdated)
        assertEquals("2026-12-22T09:30:00Z", release.publishedAt)
        assertEquals(now - 500L, release.lastSyncEpochMs)
    }

    @Test
    fun roomFeedSnapshotMapsRealCountsStatusAndFreshness() {
        val lastSuccess = now - 8L * 24L * 60L * 60L * 1000L
        val sync = ThreatFeedSyncStateEntity(
            sourceKey = "source",
            sourceHost = "feed.example",
            lastAttemptAt = now - 1000L,
            lastSuccessAt = lastSuccess,
            lastSyncEpochMs = lastSuccess,
            serverPublishedAt = "2026-12-22T09:30:00Z",
            status = "SUCCESS",
            lastImportedCount = 71
        )
        val state = ThreatIntelligenceUiState().withFeedSnapshot(
            ThreatFeedSnapshot(83, lastSuccess, sync),
            now
        )

        assertTrue(state.feedStateLoaded)
        assertEquals(83, state.activeLocalIndicatorCount)
        assertEquals("SUCCESS", state.feedSyncStatus)
        assertEquals(71, state.feedImportedCount)
        assertEquals(lastSuccess, state.feedLastSuccessAt)
        assertEquals(lastSuccess, state.feedLastSyncEpochMs)
        assertEquals("2026-12-22T09:30:00Z", state.feedServerPublishedAt)
        assertTrue(state.feedIsStale)
    }

    @Test
    fun successiveUpstreamSnapshotsReplaceMetricsAndRecomputeFreshness() {
        val first = ThreatIntelligenceStats(
            totalMalwareSamples = 5_560L,
            accuracyFraction = 0.9745,
            totalDownloads = 12_000L,
            lastUpdated = "2026-10-31T00:00:00Z"
        )
        val initial = ThreatIntelligenceUiState().withReleaseStats(first, now)
        assertTrue(initial.releaseStats?.isStale == true)

        val refreshedAt = java.time.OffsetDateTime.ofInstant(
            java.time.Instant.ofEpochMilli(now - 24L * 60L * 60L * 1000L),
            java.time.ZoneOffset.UTC
        ).toString()
        val refreshed = initial.withReleaseStats(
            ThreatIntelligenceStats(
                totalMalwareSamples = 6_100L,
                accuracyFraction = 0.981,
                totalDownloads = 12_500L,
                lastUpdated = refreshedAt
            ),
            now
        )

        assertEquals(6_100L, refreshed.releaseStats?.totalMalwareSamples)
        assertEquals(0.981, refreshed.releaseStats?.accuracyFraction!!, 0.000000001)
        assertEquals(12_500L, refreshed.releaseStats?.totalDownloads)
        assertEquals(refreshedAt, refreshed.releaseStats?.lastUpdated)
        assertFalse(refreshed.releaseStats?.isStale == true)
    }

    @Test
    fun successiveRoomSnapshotsReplaceRunningStateWithLatestSuccessfulFeedStats() {
        val running = ThreatFeedSyncStateEntity(
            sourceKey = "source",
            sourceHost = "feed.example",
            lastAttemptAt = now - 1_000L,
            status = "RUNNING"
        )
        val initial = ThreatIntelligenceUiState().withFeedSnapshot(
            ThreatFeedSnapshot(10, null, running),
            now
        )
        assertEquals(10, initial.activeLocalIndicatorCount)
        assertEquals("RUNNING", initial.feedSyncStatus)
        assertNull(initial.feedLastSuccessAt)

        val successAt = now - 500L
        val succeeded = initial.withFeedSnapshot(
            ThreatFeedSnapshot(
                activeIndicatorCount = 25,
                lastSuccessfulSyncAt = successAt,
                latestSyncState = running.copy(
                    lastAttemptAt = now,
                    lastSuccessAt = successAt,
                    status = "SUCCESS",
                    lastImportedCount = 25
                )
            ),
            now
        )

        assertEquals(25, succeeded.activeLocalIndicatorCount)
        assertEquals("SUCCESS", succeeded.feedSyncStatus)
        assertEquals(successAt, succeeded.feedLastSuccessAt)
        assertEquals(25, succeeded.feedImportedCount)
        assertFalse(succeeded.feedIsStale)
    }

    @Test
    fun releaseStateCarriesActualAgeBenignPoolAndDownloadCheckTime() {
        val stats = ThreatIntelligenceStats(
            totalMalwareSamples = 5_574L,
            accuracyFraction = 0.9745,
            totalDownloads = 2_515L,
            lastUpdated = "2026-11-04T13:28:23Z",
            totalBenignSamples = 9_476L,
            modelVersion = "v1.0.1-model",
            downloadsLastUpdated = "2026-12-15T10:00:00Z",
            downloadsSource = ThreatIntelligenceStats.GITHUB_MODEL_DOWNLOAD_SOURCE
        )
        val updatedAt = java.time.Instant.parse(stats.lastUpdated).toEpochMilli()
        val now = updatedAt + 40L * 24L * 60L * 60L * 1000L + 21L * 60L * 60L * 1000L
        val state = ThreatIntelligenceUiState().withReleaseStats(stats, now)

        assertEquals(5_574L, state.releaseStats?.totalMalwareSamples)
        assertEquals(9_476L, state.releaseStats?.totalBenignSamples)
        assertEquals(2_515L, state.releaseStats?.totalDownloads)
        assertEquals("v1.0.1-model", state.releaseStats?.modelVersion)
        assertEquals("2026-11-04T13:28:23Z", state.releaseStats?.lastUpdated)
        assertEquals("2026-12-15T10:00:00Z", state.releaseStats?.downloadsLastUpdated)
        assertEquals(40L, state.releaseStats?.elapsedAgeDays)
        assertEquals(21L, state.releaseStats?.elapsedAgeHours)
    }

    @Test
    fun feedDisplayModeDistinguishesOfflineUnconfiguredAndConsentDisabled() {
        val base = ThreatIntelligenceUiState().withFeedSnapshot(
            ThreatFeedSnapshot(58, null, null),
            now
        )
        assertEquals(58, base.activeLocalIndicatorCount)
        assertNull(base.feedSyncStatus)
        assertNull(base.feedLastSuccessAt)

        assertEquals(
            ThreatFeedRemoteMode.OFFLINE_BUILD,
            base.copy(feedRemoteMode = ThreatFeedRemoteMode.OFFLINE_BUILD).feedRemoteMode
        )
        assertEquals(
            ThreatFeedRemoteMode.NOT_CONFIGURED,
            base.copy(feedRemoteMode = ThreatFeedRemoteMode.NOT_CONFIGURED).feedRemoteMode
        )
        assertEquals(
            ThreatFeedRemoteMode.CONSENT_DISABLED,
            base.copy(feedRemoteMode = ThreatFeedRemoteMode.CONSENT_DISABLED).feedRemoteMode
        )
        assertEquals(
            ThreatFeedRemoteMode.ENABLED,
            base.copy(feedRemoteMode = ThreatFeedRemoteMode.ENABLED).feedRemoteMode
        )
    }

    @Test
    fun missingSyncTimeRemainsUnknownRatherThanInventingAStaleTimestamp() {
        val state = ThreatIntelligenceUiState().withFeedSnapshot(
            ThreatFeedSnapshot(0, null, null),
            now
        )

        assertTrue(state.feedStateLoaded)
        assertEquals(0, state.activeLocalIndicatorCount)
        assertNull(state.feedLastSuccessAt)
        assertNull(state.feedSyncStatus)
        assertFalse(state.feedIsStale)
    }

    @Test
    fun statsNotModifiedAdvancesDeviceCheckButKeepsPublisherResearchDates() {
        val original = ThreatIntelligenceStats(
            totalMalwareSamples = 5_574L,
            accuracyFraction = 0.9745,
            totalDownloads = 2_515L,
            lastUpdated = "2026-11-04T13:28:23Z",
            modelVersion = "v1.0.1-model",
            publishedAt = "2026-10-29T10:08:37Z",
            lastSyncEpochMs = now - 60_000L
        )
        val updatedCheck = now
        val state = ThreatIntelligenceUiState()
            .withReleaseStats(original, now)
            .withStatsSyncSnapshot(
                ThreatIntelligenceStatsSyncSnapshot(
                    status = ThreatIntelligenceStatsSyncStatus.UNCHANGED,
                    lastAttemptAt = updatedCheck,
                    lastSuccessfulCheckAt = updatedCheck
                )
            )

        assertEquals("2026-11-04T13:28:23Z", state.releaseStats?.lastUpdated)
        assertEquals("2026-10-29T10:08:37Z", state.releaseStats?.publishedAt)
        assertEquals(updatedCheck, state.statsSyncLastSuccessAt)
        assertEquals(ThreatIntelligenceStatsSyncStatus.UNCHANGED, state.statsSyncStatus)
        assertTrue(state.releaseStats?.isStale == true)
    }

    @Test
    fun statsRefreshFailureDoesNotImplyConfiguredFeedSyncOrConsent() {
        val state = ThreatIntelligenceUiState()
            .withStatsSyncSnapshot(
                ThreatIntelligenceStatsSyncSnapshot(
                    status = ThreatIntelligenceStatsSyncStatus.RETRYING,
                    lastAttemptAt = now,
                    lastSuccessfulCheckAt = now - 10_000L,
                    errorMessage = "Network request failed; retrying."
                )
            )
            .copy(feedRemoteMode = ThreatFeedRemoteMode.NOT_CONFIGURED)

        assertEquals(ThreatIntelligenceStatsSyncStatus.RETRYING, state.statsSyncStatus)
        assertEquals("Network request failed; retrying.", state.statsSyncError)
        assertEquals(ThreatFeedRemoteMode.NOT_CONFIGURED, state.feedRemoteMode)
        assertNull(state.feedLastSuccessAt)
        assertFalse(state.feedSyncPending)
    }
}
