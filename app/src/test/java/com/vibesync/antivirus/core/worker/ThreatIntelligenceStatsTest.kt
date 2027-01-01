package com.vibesync.antivirus.core.worker

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ThreatIntelligenceStatsTest {
    private fun fixture() = JSONObject().put("total_malware_samples", 5560)
        .put("accuracy", 97.450034).put("total_downloads", 12000)
        .put("last_updated", "2026-10-31T00:30:00+05:30")
    private fun parse(json: JSONObject) = ThreatIntelligenceStats.parse(json.toString().toByteArray())

    @Test fun acceptsReleaseCountsAndFractionOrPercentAccuracy() {
        val json = fixture()
        assertEquals(5560L, parse(json)!!.totalMalwareSamples)
        assertEquals(12000L, parse(json)!!.totalDownloads)
        assertEquals(0.97450034, parse(json)!!.accuracyFraction, 0.000000001)
        assertEquals(0.9745, parse(json.put("accuracy", 0.9745))!!.accuracyFraction, 0.000000001)
        assertEquals(0.9745, parse(json.put("accuracy", "97.45%"))!!.accuracyFraction, 0.000000001)
        assertEquals(0.01, parse(json.put("accuracy", "1%"))!!.accuracyFraction, 0.000000001)
    }

    @Test fun supportsIsoDatesAndRealZeroCountsWithoutFabricatingMissingValues() {
        val json = fixture().put("total_downloads", 0).put("last_updated", "2026-10-31")
        assertEquals(0L, parse(json)!!.totalDownloads)
        for (key in listOf("total_downloads", "total_malware_samples", "accuracy", "last_updated")) {
            val missing = fixture().apply { remove(key) }
            assertNull(parse(missing))
        }
    }

    @Test fun rejectsInvalidCountsMetricsAndUnzonedOrInvalidDates() {
        for (count in listOf(-1, 2.5, true, "10", JSONObject.NULL, "9223372036854775808")) {
            assertNull(parse(fixture().put("total_malware_samples", count)))
            assertNull(parse(fixture().put("total_downloads", count)))
        }
        for (accuracy in listOf(-1, 100.1, true, "NaN%", "Infinity%", "97.45", JSONObject.NULL)) {
            assertNull(parse(fixture().put("accuracy", accuracy)))
        }
        for (date in listOf("yesterday", "2026-02-30", "2026-10-31T00:30:00", "", "x".repeat(65))) {
            assertNull(parse(fixture().put("last_updated", date)))
        }
    }

    @Test fun freshnessPolicyMarksOldSnapshotsButDoesNotTreatUnknownTimesAsStale() {
        val stats = parse(fixture())!!
        val updatedAt = java.time.OffsetDateTime.parse(stats.lastUpdated).toInstant().toEpochMilli()
        assertFalse(ThreatIntelligenceFreshnessPolicy.isUpstreamStatsStale(
            stats, updatedAt + 29L * 24L * 60L * 60L * 1000L
        ))
        assertTrue(ThreatIntelligenceFreshnessPolicy.isUpstreamStatsStale(
            stats, updatedAt + 31L * 24L * 60L * 60L * 1000L
        ))
        assertFalse(ThreatIntelligenceFreshnessPolicy.isFeedStale(null, updatedAt + 90L * 24L * 60L * 60L * 1000L))
        assertFalse(ThreatIntelligenceFreshnessPolicy.isFeedStale(
            updatedAt, updatedAt + 6L * 24L * 60L * 60L * 1000L
        ))
        assertTrue(ThreatIntelligenceFreshnessPolicy.isFeedStale(
            updatedAt, updatedAt + 8L * 24L * 60L * 60L * 1000L
        ))
    }

    @Test fun acceptsPublisherAndLocalSyncMetadataWithoutChangingResearchTimestamp() {
        val json = fixture()
            .put("published_at", "2026-12-22T09:30:00Z")
            .put("last_sync_epoch_ms", 1_798_000_000_000L)
        val stats = parse(json)!!
        assertEquals("2026-10-31T00:30:00+05:30", stats.lastUpdated)
        assertEquals("2026-12-22T09:30:00Z", stats.publishedAt)
        assertEquals(1_798_000_000_000L, stats.lastSyncEpochMs)
        assertNull(parse(fixture().put("published_at", "2026-12-22T09:30:00")))
        assertNull(parse(fixture().put("last_sync_epoch_ms", -1)))
    }

    @Test fun acceptsVerifiedDownloadRefreshMetadataWithoutChangingResearchTimestamp() {
        val json = fixture()
            .put("total_benign_samples", 9_476)
            .put("model_version", "v1.0.1-model")
            .put("downloads_last_updated", "2026-12-15T10:00:00Z")
            .put("downloads_source", ThreatIntelligenceStats.GITHUB_MODEL_DOWNLOAD_SOURCE)
        val stats = parse(json)!!
        assertEquals(9_476L, stats.totalBenignSamples)
        assertEquals("v1.0.1-model", stats.modelVersion)
        assertEquals("2026-10-31T00:30:00+05:30", stats.lastUpdated)
        assertEquals("2026-12-15T10:00:00Z", stats.downloadsLastUpdated)
        assertEquals(ThreatIntelligenceStats.GITHUB_MODEL_DOWNLOAD_SOURCE, stats.downloadsSource)
    }

    @Test fun rejectsUnverifiedDownloadTimestampSourcePair() {
        val json = fixture().put("downloads_last_updated", "2026-12-15T10:00:00")
            .put("downloads_source", ThreatIntelligenceStats.GITHUB_MODEL_DOWNLOAD_SOURCE)
        assertNull(parse(json))
        json.put("downloads_last_updated", JSONObject.NULL).put("downloads_source", ThreatIntelligenceStats.GITHUB_MODEL_DOWNLOAD_SOURCE)
        assertNull(parse(json))
        json.put("downloads_last_updated", "2026-12-15T10:00:00Z").put("downloads_source", "local_counter")
        assertNull(parse(json))
    }

    @Test fun upstreamAgeReportsWholeElapsedDaysAndRemainingHours() {
        val updatedAt = java.time.Instant.parse("2026-11-04T13:28:23Z").toEpochMilli()
        val stats = parse(fixture().put("last_updated", "2026-11-04T13:28:23Z"))!!
        val now = updatedAt + 40L * 24L * 60L * 60L * 1000L + 21L * 60L * 60L * 1000L + 30L * 60L * 1000L
        val age = ThreatIntelligenceFreshnessPolicy.upstreamAge(stats, now)!!
        assertEquals(40L, age.days)
        assertEquals(21L, age.hours)
        assertTrue(ThreatIntelligenceFreshnessPolicy.isUpstreamStatsStale(stats, now))
        assertNull(ThreatIntelligenceFreshnessPolicy.upstreamAge(stats, updatedAt - 1L))
    }

    @Test fun rejectsMalformedOversizedAndTrailingContent() {
        for (text in listOf("", "[]", "null", "{", fixture().toString() + " garbage")) {
            assertNull(ThreatIntelligenceStats.parse(text.toByteArray()))
        }
        assertNull(ThreatIntelligenceStats.parse(ByteArray(ThreatIntelligenceStats.MAX_BYTES + 1)))
    }
}
