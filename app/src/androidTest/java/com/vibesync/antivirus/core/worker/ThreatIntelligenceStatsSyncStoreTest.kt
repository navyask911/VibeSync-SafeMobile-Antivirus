package com.vibesync.antivirus.core.worker

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class ThreatIntelligenceStatsSyncStoreTest {
    private lateinit var store: ThreatIntelligenceStatsSyncStore
    private lateinit var preferences: android.content.SharedPreferences

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        preferences = context.getSharedPreferences(ThreatIntelligenceStatsWorker.PREFS_NAME, Context.MODE_PRIVATE)
        preferences.edit().clear().commit()
        store = ThreatIntelligenceStatsSyncStore(context)
    }

    @After
    fun tearDown() {
        preferences.edit().clear().commit()
    }

    @Test
    fun unchangedCheckPersistsSuccessfulCheckTime() {
        store.markRunning(100L)
        store.markSuccess(ThreatIntelligenceStatsSyncStatus.UNCHANGED, 200L)

        val snapshot = store.read()
        assertEquals(ThreatIntelligenceStatsSyncStatus.UNCHANGED, snapshot.status)
        assertEquals(200L, snapshot.lastAttemptAt)
        assertEquals(200L, snapshot.lastSuccessfulCheckAt)
        assertNull(snapshot.errorMessage)
    }

    @Test
    fun transientFailureRetainsPreviousSuccessfulCheckAndReportsRetry() {
        store.markSuccess(ThreatIntelligenceStatsSyncStatus.UPDATED, 100L)
        store.markRetry("Network unavailable; WorkManager will retry.", 200L)

        val snapshot = store.read()
        assertEquals(ThreatIntelligenceStatsSyncStatus.RETRYING, snapshot.status)
        assertEquals(200L, snapshot.lastAttemptAt)
        assertEquals(100L, snapshot.lastSuccessfulCheckAt)
        assertEquals("Network unavailable; WorkManager will retry.", snapshot.errorMessage)
    }

    @Test
    fun observerEmitsPersistedFailureStatus() = runBlocking {
        val observed = async {
            withTimeout(5_000) {
                store.observe().first { it.status == ThreatIntelligenceStatsSyncStatus.FAILED }
            }
        }
        store.markFailure("Invalid stats.json; cached snapshot retained.", 300L)
        val snapshot = observed.await()
        assertEquals(300L, snapshot.lastAttemptAt)
        assertEquals("Invalid stats.json; cached snapshot retained.", snapshot.errorMessage)
    }
}
