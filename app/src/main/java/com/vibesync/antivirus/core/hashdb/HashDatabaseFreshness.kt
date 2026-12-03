package com.vibesync.antivirus.core.hashdb

import android.content.Context

/**
 * Freshness tracks the most recent successful local signature verification, while retaining
 * the signed release publication time for diagnostics. This lets a verified manual import or
 * explicit on-device re-check clear a stale-check finding without bypassing signature validation.
 */
object HashDatabaseFreshness {
    private const val PREFS = "safe_mobile_hashdb_freshness"

    fun recordVerifiedRelease(context: Context, version: Long, publishedAt: Long) {
        require(version > 0 && publishedAt > 0 &&
            publishedAt <= System.currentTimeMillis() + 300_000L)
        val verifiedAt = System.currentTimeMillis()
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putLong("version", version)
            .putLong("published_at", publishedAt)
            .putLong("verified_at", verifiedAt)
            .apply()
    }

    /** Records a fresh local check after the database's signature and format are re-verified. */
    fun recordVerifiedCheck(
        context: Context,
        version: Long,
        verifiedAt: Long = System.currentTimeMillis()
    ) {
        require(version > 0 && verifiedAt > 0 &&
            verifiedAt <= System.currentTimeMillis() + 300_000L)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putLong("version", version)
            .putLong("verified_at", verifiedAt)
            .apply()
    }

    fun updatedAt(context: Context, activeVersion: Long?): Long? {
        if (activeVersion == null) return null
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getLong("version", -1L) != activeVersion) return null
        // A local re-verification is the freshest evidence. Prefer it to a future-dated
        // release publication timestamp so clock skew cannot keep a healthy DB stale.
        return prefs.getLong("verified_at", 0L).takeIf { it > 0L }
            ?: prefs.getLong("published_at", 0L).takeIf { it > 0L }
    }
}
