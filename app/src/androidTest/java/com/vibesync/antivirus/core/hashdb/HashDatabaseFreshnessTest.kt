package com.vibesync.antivirus.core.hashdb

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class HashDatabaseFreshnessTest {
    @Test
    fun successfulSignatureRecheckAdvancesTimestampAndClearsStaleVersion() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val preferences = context.getSharedPreferences("safe_mobile_hashdb_freshness", Context.MODE_PRIVATE)
        preferences.edit().clear().commit()

        try {
            val version = 42L
            val stalePublishedAt = System.currentTimeMillis() - 8L * 24 * 60 * 60 * 1000
            preferences.edit()
                .putLong("version", version)
                .putLong("published_at", stalePublishedAt)
                .commit()

            assertEquals(stalePublishedAt, HashDatabaseFreshness.updatedAt(context, version))

            val verifiedAt = System.currentTimeMillis()
            // A future-dated GitHub release timestamp must not override a successful
            // local signature re-check on a device with modest clock skew.
            preferences.edit().putLong("published_at", verifiedAt + 120_000L).commit()
            HashDatabaseFreshness.recordVerifiedCheck(context, version, verifiedAt)

            assertEquals(verifiedAt, HashDatabaseFreshness.updatedAt(context, version))
            assertNull("A different active database version must not inherit this verification.",
                HashDatabaseFreshness.updatedAt(context, version + 1))
        } finally {
            preferences.edit().clear().commit()
        }
    }
}
