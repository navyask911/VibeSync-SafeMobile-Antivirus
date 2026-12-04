package com.vibesync.antivirus.core.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.os.PowerManager
import android.provider.Settings
import android.content.pm.ApplicationInfo
import android.view.accessibility.AccessibilityManager
import com.vibesync.antivirus.BuildConfig

/** Reads accessibility-service and system posture metadata without requesting special access. */
object DeviceSecurityInspector {
    private const val PREFS = "safe_mobile_play_protect_report"
    fun reportPlayProtect(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("enabled", enabled).putLong("reported_at", System.currentTimeMillis()).apply()
    }
    fun inspect(context: Context, databaseUpdatedAt: Long?): DeviceSecuritySignals {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val age = System.currentTimeMillis() - prefs.getLong("reported_at", 0L)
        val reportedPlayProtect = if (age in 0 until DeviceSecurityScore.FRESHNESS_MS && prefs.contains("enabled"))
            prefs.getBoolean("enabled", false) else null
        val accessibility = runCatching {
            val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                ?: return@runCatching null
            manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo?.applicationInfo }
                .filter { isNonSystem(it.flags) }.map { it.packageName }.distinct().size
        }.getOrNull()
        val adb = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, -1)
                .takeIf { it >= 0 }?.let { it != 0 }
        }.getOrNull()
        val developerOptions = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, -1)
                .takeIf { it >= 0 }?.let { it != 0 }
        }.getOrNull()
        // Android 8+ has per-installer grants; reading our own grant cannot audit every installer.
        val ownInstallerGrant = runCatching {
            context.packageManager.canRequestPackageInstalls()
        }.getOrNull()
        val backgroundRestricted = runCatching {
            val power = context.getSystemService(PowerManager::class.java)
            power?.let { !it.isIgnoringBatteryOptimizations(context.packageName) }
        }.getOrNull()
        val endpoint = BuildConfig.PLAY_INTEGRITY_VERIFICATION_URL.trim()
        val useLocalBaseline = LocalBaselineTrust.shouldUseLocalBaseline(
            endpoint, LocalBaselineTrust.hasValidatedInternet(context)
        )
        val meetsDeviceIntegrity = if (useLocalBaseline) null else SecurityVerifier.readStoredVerdict(context)
        val localBaselineTrusted = if (useLocalBaseline) LocalBaselineTrust.evaluate(context).trustedVerdict else null
        return DeviceSecuritySignals(
            playProtectEnabled = reportedPlayProtect,
            databaseUpdatedAt = databaseUpdatedAt,
            nonSystemAccessibilityApps = accessibility,
            usbDebuggingEnabled = adb,
            developerOptionsEnabled = developerOptions,
            safeMobileUnknownSourcesGrant = ownInstallerGrant,
            backgroundRestricted = backgroundRestricted,
            meetsDeviceIntegrity = meetsDeviceIntegrity,
            localBaselineTrusted = localBaselineTrusted
        )
    }
    private fun isNonSystem(flags: Int) = flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
}
