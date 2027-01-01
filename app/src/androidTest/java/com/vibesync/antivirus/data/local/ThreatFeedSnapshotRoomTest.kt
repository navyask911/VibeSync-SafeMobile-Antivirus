package com.vibesync.antivirus.data.local

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.vibesync.antivirus.data.repository.ThreatIntelligenceRepository
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test

class ThreatFeedSnapshotRoomTest {
    private lateinit var database: ThreatDatabase
    private lateinit var repository: ThreatIntelligenceRepository

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        database = Room.inMemoryDatabaseBuilder(context, ThreatDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        repository = ThreatIntelligenceRepository(
            database.malwareHashDao(),
            database.threatFeedSyncStateDao()
        )
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun observedSnapshotEmitsRoomIndicatorAndFeedStateChanges() = runBlocking {
        // A configured source key is required so the observed sync state is scoped to
        // this feed rather than borrowing the latest historical endpoint's record.
        val sourceKey = "feed-key"
        val initial = repository.observeSnapshot(sourceKey = sourceKey).first()
        assertEquals(0, initial.activeIndicatorCount)
        assertEquals(null, initial.latestSyncState)

        database.malwareHashDao().upsertBatch(
            listOf(
                MalwareHashEntity(
                    indicatorKey = "sha256:test",
                    sha256Hash = "a".repeat(64),
                    threatName = "Test marker",
                    source = "test-feed",
                    updatedAt = 100L
                )
            )
        )
        val withIndicator = repository.observeSnapshot(sourceKey = sourceKey).first {
            it.activeIndicatorCount == 1
        }
        assertEquals(1, withIndicator.activeIndicatorCount)

        val sync = ThreatFeedSyncStateEntity(
            sourceKey = sourceKey,
            sourceHost = "feed.example",
            lastAttemptAt = 200L,
            lastSuccessAt = 200L,
            lastSyncEpochMs = 200L,
            serverPublishedAt = "2026-12-22T09:30:00Z",
            status = "SUCCESS",
            lastImportedCount = 1
        )
        database.threatFeedSyncStateDao().upsert(sync)
        val afterSync = repository.observeSnapshot(sourceKey = sourceKey).first {
            it.latestSyncState?.status == "SUCCESS" && it.lastSuccessfulSyncAt == 200L
        }
        assertNotNull(afterSync.latestSyncState)
        assertEquals(1, afterSync.activeIndicatorCount)
        assertEquals(1, afterSync.latestSyncState?.lastImportedCount)
        assertEquals(200L, afterSync.latestSyncState?.lastSyncEpochMs)
        assertEquals("2026-12-22T09:30:00Z", afterSync.latestSyncState?.serverPublishedAt)
    }
}
