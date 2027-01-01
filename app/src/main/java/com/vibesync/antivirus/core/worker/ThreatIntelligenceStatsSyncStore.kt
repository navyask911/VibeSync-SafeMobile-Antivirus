package com.vibesync.antivirus.core.worker

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged

/** Result of the stats-only upstream check; independent from the optional configured IOC feed. */
enum class ThreatIntelligenceStatsSyncStatus {
    IDLE,
    RUNNING,
    UPDATED,
    UNCHANGED,
    RETRYING,
    FAILED
}

data class ThreatIntelligenceStatsSyncSnapshot(
    val status: ThreatIntelligenceStatsSyncStatus = ThreatIntelligenceStatsSyncStatus.IDLE,
    val lastAttemptAt: Long? = null,
    val lastSuccessfulCheckAt: Long? = null,
    val errorMessage: String? = null
)

/**
 * Persists user-visible outcome metadata for the research stats worker.
 * It shares the worker preferences file but has independent keys from its ETag and scheduler clock.
 */
class ThreatIntelligenceStatsSyncStore(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        ThreatIntelligenceStatsWorker.PREFS_NAME,
        Context.MODE_PRIVATE
    )

    fun read(): ThreatIntelligenceStatsSyncSnapshot {
        val status = runCatching {
            ThreatIntelligenceStatsSyncStatus.valueOf(
                preferences.getString(KEY_STATUS, ThreatIntelligenceStatsSyncStatus.IDLE.name)
                    ?: ThreatIntelligenceStatsSyncStatus.IDLE.name
            )
        }.getOrDefault(ThreatIntelligenceStatsSyncStatus.IDLE)
        return ThreatIntelligenceStatsSyncSnapshot(
            status = status,
            lastAttemptAt = preferences.getLong(KEY_LAST_ATTEMPT_AT, 0L).takeIf { it > 0L },
            lastSuccessfulCheckAt = preferences.getLong(KEY_LAST_SUCCESS_AT, 0L).takeIf { it > 0L },
            errorMessage = preferences.getString(KEY_ERROR, null)?.takeIf { it.isNotBlank() }
        )
    }

    fun markRunning(attemptedAt: Long = System.currentTimeMillis()) {
        preferences.edit()
            .putString(KEY_STATUS, ThreatIntelligenceStatsSyncStatus.RUNNING.name)
            .putLong(KEY_LAST_ATTEMPT_AT, attemptedAt)
            .remove(KEY_ERROR)
            .apply()
    }

    fun markSuccess(status: ThreatIntelligenceStatsSyncStatus, checkedAt: Long = System.currentTimeMillis()) {
        require(status == ThreatIntelligenceStatsSyncStatus.UPDATED ||
            status == ThreatIntelligenceStatsSyncStatus.UNCHANGED)
        preferences.edit()
            .putString(KEY_STATUS, status.name)
            .putLong(KEY_LAST_ATTEMPT_AT, checkedAt)
            .putLong(KEY_LAST_SUCCESS_AT, checkedAt)
            .remove(KEY_ERROR)
            .apply()
    }

    fun markRetry(message: String, attemptedAt: Long = System.currentTimeMillis()) {
        recordFailure(ThreatIntelligenceStatsSyncStatus.RETRYING, message, attemptedAt)
    }

    fun markFailure(message: String, attemptedAt: Long = System.currentTimeMillis()) {
        recordFailure(ThreatIntelligenceStatsSyncStatus.FAILED, message, attemptedAt)
    }

    private fun recordFailure(status: ThreatIntelligenceStatsSyncStatus, message: String, attemptedAt: Long) {
        preferences.edit()
            .putString(KEY_STATUS, status.name)
            .putLong(KEY_LAST_ATTEMPT_AT, attemptedAt)
            .putString(KEY_ERROR, message.take(MAX_ERROR_LENGTH))
            .apply()
    }

    fun observe(): Flow<ThreatIntelligenceStatsSyncSnapshot> = callbackFlow {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key in OBSERVED_KEYS) trySend(read())
        }
        preferences.registerOnSharedPreferenceChangeListener(listener)
        trySend(read())
        awaitClose { preferences.unregisterOnSharedPreferenceChangeListener(listener) }
    }.distinctUntilChanged()

    private companion object {
        private const val KEY_STATUS = "stats_sync_status"
        private const val KEY_LAST_ATTEMPT_AT = "stats_sync_last_attempt_epoch_ms"
        private const val KEY_LAST_SUCCESS_AT = "stats_sync_last_success_epoch_ms"
        private const val KEY_ERROR = "stats_sync_last_error"
        private const val MAX_ERROR_LENGTH = 240
        private val OBSERVED_KEYS = setOf(KEY_STATUS, KEY_LAST_ATTEMPT_AT, KEY_LAST_SUCCESS_AT, KEY_ERROR)
    }
}
