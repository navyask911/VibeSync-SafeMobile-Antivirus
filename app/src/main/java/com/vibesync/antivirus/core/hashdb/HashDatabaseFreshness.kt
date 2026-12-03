package com.vibesync.antivirus.core.hashdb

import android.content.Context

/**
 * Freshness timestamp for the active signed database. Background sync records the publisher's
 * release date; a manual import or explicit user-triggered re-check records the time the
 * signed bundle was successfully verified.
 */
object HashDatabaseFreshness {
    private const val PREFS = "safe_mobile_hashdb_freshness"

    fun recordVerifiedRelease(context: Context, version: Long, publishedAt: Long) {
        recordVerifiedTimestamp(context, version, publishedAt)
    }

    fun recordVerifiedImport(
        context: Context,
        version: Long,
        verifiedAt: Long = System.currentTimeMillis()
    ) {
        recordVerifiedTimestamp(context, version, verifiedAt)
    }

    private fun recordVerifiedTimestamp(context: Context, version: Long, timestamp: Long) {
        require(version > 0 && timestamp > 0 && timestamp <= System.currentTimeMillis() + 300_000L)
        check(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putLong("version", version)
            .putLong("published_at", timestamp)
            .commit()) {
            "Could not persist the verified signed-database freshness timestamp."
        }
    }

    fun updatedAt(context: Context, activeVersion: Long?): Long? {
        if (activeVersion == null) return null
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return prefs.getLong("published_at", 0L).takeIf {
            prefs.getLong("version", -1L) == activeVersion && it > 0L
        }
    }
}
