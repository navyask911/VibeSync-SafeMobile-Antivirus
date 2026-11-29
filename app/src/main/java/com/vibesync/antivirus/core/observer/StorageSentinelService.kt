package com.vibesync.antivirus.core.observer

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import androidx.core.app.ServiceCompat
import com.vibesync.antivirus.SafeMobileApp
import com.vibesync.antivirus.core.crypto.EncryptedHashStore
import com.vibesync.antivirus.core.engine.ScanResult
import com.vibesync.antivirus.core.engine.ScanVerdict
import com.vibesync.antivirus.core.observer.SecurityAlertNotifier
import com.vibesync.antivirus.data.local.SecurityIncidentEntity
import com.vibesync.antivirus.data.local.QuarantineVaultEntity
import java.io.File
import java.io.IOException
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * User-enabled SAF folder monitor. It observes persisted, user-selected trees and performs
 * debounced, bounded sweeps instead of requesting MANAGE_EXTERNAL_STORAGE or polling constantly.
 */
class StorageSentinelService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val processed = SafDocumentScanCache(MAX_CACHED_DOCUMENTS)
    private val observerHandler = Handler(Looper.getMainLooper())
    private val sweepMutex = Mutex()
    private var observedTrees: List<Uri> = emptyList()
    private val debouncedSweep = Runnable {
        scope.launch { runSafSweep() }
    }
    private val treeObserver = object : ContentObserver(observerHandler) {
        override fun onChange(selfChange: Boolean) {
            scheduleDebouncedSweep()
        }

        override fun onChange(selfChange: Boolean, uri: Uri?) {
            uri?.let(SafSentinelPolicy::documentId)?.let(processed::invalidateDocument)
            // Providers that omit the changed URI do not invalidate the entire cache:
            // changed size/mtime is still detected during the sweep, while unchanged
            // siblings remain deduplicated.
            scheduleDebouncedSweep()
        }
    }
    private val privateTextStore by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        EncryptedHashStore(applicationContext)
    }

    override fun onCreate() {
        super.onCreate()
        SentinelNotificationHelper.ensureChannels(this)
        ServiceCompat.startForeground(
            this,
            SentinelNotificationHelper.SERVICE_ID,
            SentinelNotificationHelper.foreground(this),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        )
        val prefs = getSharedPreferences(SafeMobileApp.SECURITY_PREFS, MODE_PRIVATE)
        val roots = StorageAccessPreferences.accessibleTreeUris(this)
        if (!prefs.getBoolean(SafeMobileApp.KEY_DOWNLOAD_SENTINEL_ENABLED, false) || roots.isEmpty()) {
            stopSelf()
            return
        }

        registerTreeObservers(roots)
        scope.launch {
            runSafSweep()
            while (currentCoroutineContext().isActive) {
                delay(FALLBACK_SWEEP_INTERVAL_MS)
                runSafSweep()
            }
        }
    }

    private fun registerTreeObservers(roots: List<Uri>) {
        val unique = roots.distinctBy(Uri::toString)
        if (unique == observedTrees) return
        if (observedTrees.isNotEmpty()) {
            runCatching { contentResolver.unregisterContentObserver(treeObserver) }
        }
        observedTrees = unique
        unique.forEach { tree ->
            runCatching { contentResolver.registerContentObserver(tree, true, treeObserver) }
                .onFailure { Log.w(TAG, "Could not register SAF directory observer for selected tree.", it) }
        }
    }

    private fun scheduleDebouncedSweep() {
        observerHandler.removeCallbacks(debouncedSweep)
        observerHandler.postDelayed(debouncedSweep, CHANGE_DEBOUNCE_MS)
    }

    /** Full traversal occurs only at startup, after a debounced provider event, or on fallback. */
    private suspend fun runSafSweep() = sweepMutex.withLock {
        val prefs = getSharedPreferences(SafeMobileApp.SECURITY_PREFS, MODE_PRIVATE)
        if (!prefs.getBoolean(SafeMobileApp.KEY_DOWNLOAD_SENTINEL_ENABLED, false)) {
            stopSelf()
            return@withLock
        }
        val roots = StorageAccessPreferences.accessibleTreeUris(this)
        if (roots.isEmpty()) {
            stopSelf()
            return@withLock
        }
        registerTreeObservers(roots)

        var visited = 0
        for (child in SafTreeWalker.files(
            context = this,
            roots = roots,
            maxFiles = MAX_MONITORED_FILES,
            skipHiddenEntries = true
        )) {
            currentCoroutineContext().ensureActive()
            if (++visited % 128 == 0) delay(25L)
            try {
                val name = child.name?.take(180).orEmpty()
                if (!SafSentinelPolicy.isCandidate(name)) continue
                val fingerprint = SafSentinelPolicy.fingerprint(
                    uri = child.uri,
                    lastModified = child.lastModified(),
                    size = child.length()
                ) ?: continue
                if (!processed.shouldScan(fingerprint)) continue

                delay(FILE_SETTLE_DELAY_MS)
                if (!child.exists() || !child.canRead() ||
                    child.length() != fingerprint.size ||
                    child.lastModified() != fingerprint.lastModified
                ) continue

                val result = (application as SafeMobileApp).repository.scanUri(child.uri)
                if (!(application as SafeMobileApp).repository.isReviewableResult(result)) {
                    processed.markScanned(fingerprint)
                    continue
                }
                if (result.verdict != ScanVerdict.NOT_SCANNED) {
                    process(result, name, name, null, child.uri)
                    processed.markScanned(fingerprint)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                Log.w(TAG, "Granted file scan failed; continuing with other files", failure)
            }
        }
    }

 private suspend fun process(r:ScanResult,name:String,path:String,file:File?,uri:Uri?){
  if (r.trustedByUser || r.packageName?.let {
   com.vibesync.antivirus.core.security.TrustedAppStore(this).isTrusted(it)
  } == true) return
  val app=application as SafeMobileApp;val p=getSharedPreferences(SafeMobileApp.SECURITY_PREFS,MODE_PRIVATE);val strict=p.getBoolean(SafeMobileApp.KEY_STRICT_MODE,false);val malicious=DownloadSentinelPolicy.isConfirmedMalicious(r.verdict);val quarantine=DownloadSentinelPolicy.shouldQuarantine(r.verdict,strict);val id=UUID.randomUUID().toString()
  val reason=when{malicious->"local_sha256_match";r.verdict==ScanVerdict.NOT_SCANNED->"hash_unavailable";strict->"strict_mode_unverified_download";r.verdict==ScanVerdict.SUSPICIOUS->"suspicious_scan_result";else->"no_local_signature_match_unverified"};var removed=false;var action="NOT_QUARANTINED";var status="REVIEW_REQUIRED";var saved:File?=null
  if(quarantine){try{val outcome=when{file!=null->app.repository.quarantineObservedDownload(file,r.sha256);uri!=null->app.repository.quarantineObservedDownload(uri,r.sha256);else->null};saved=outcome?.privateCopy;removed=outcome?.originalRemoved==true;action=if(removed)"MOVED_TO_ENCRYPTED_VAULT"else"ENCRYPTED_COPY_ONLY";status=if(removed)"QUARANTINED"else"SOURCE_RETAINED_COPY_SAVED";if(!removed&&saved!=null){for(wait in longArrayOf(700L,1500L,3000L)){delay(wait);currentCoroutineContext().ensureActive();val ok=when{file!=null->app.repository.retryRemoveObservedDownload(file);uri!=null->app.repository.retryRemoveObservedDownload(uri);else->false};if(ok){removed=true;action="MOVED_TO_ENCRYPTED_VAULT";status="QUARANTINED";break}}};if(saved==null){action="QUARANTINE_FAILED";status="SOURCE_RETAINED"}}catch(c:CancellationException){throw c}catch(_:IOException){action="QUARANTINE_FAILED";status="SOURCE_RETAINED";Log.w(TAG,"Quarantine failed; source retained")}catch(_:java.security.GeneralSecurityException){action="QUARANTINE_FAILED";status="SOURCE_RETAINED";Log.w(TAG,"Quarantine cryptographic key unavailable; source retained")}catch(_:SecurityException){action="QUARANTINE_FAILED";status="SOURCE_RETAINED";Log.w(TAG,"Quarantine access denied; source retained")}catch(_:IllegalArgumentException){action="QUARANTINE_FAILED";status="SOURCE_RETAINED";Log.w(TAG,"Quarantine candidate rejected")}}
  if(saved!=null){val vault=QuarantineVaultEntity(saved.name,System.currentTimeMillis(),
   privateTextStore.protectPrivateText(name.take(120), "vault-filename"),
   privateTextStore.protectPrivateText(path.take(180), "vault-path"),
   r.sha256?.takeIf{it.matches(Regex("(?i)^[0-9a-f]{64}$"))},null,
   privateTextStore.protectPrivateText(saved.absolutePath.take(500), "vault-copy-path"),
   reason,if(removed)"QUARANTINED"else"COPY_SAVED_SOURCE_RETAINED");runCatching{app.database.quarantineVaultDao().insert(vault)}.onFailure{Log.w(TAG,"Quarantine vault metadata insert failed",it)}}
  val event=SecurityIncidentEntity(id,System.currentTimeMillis(),"DOWNLOAD",null,null,
   privateTextStore.protectPrivateText(name.take(120), "incident-filename"),
   r.sha256?.takeIf{it.matches(Regex("(?i)^[0-9a-f]{64}$"))},
   privateTextStore.protectPrivateText(path.take(180), "incident-path"),
   privateTextStore.protectPrivateText(reason, "incident-reason"),action,status);runCatching{app.database.securityIncidentDao().insert(event)}.onFailure{Log.w(TAG,"Incident insert failed",it)}
  val sourceUri = uri?.toString() ?: file?.toURI()?.toString()
  val localLogId = id
  if(saved!=null && (malicious || r.verdict==ScanVerdict.SUSPICIOUS)) {
    // Audible/high-priority alert only after encrypted quarantine content was successfully saved.
    SecurityAlertNotifier.notifyQuarantinedFile(this,name,localLogId,malicious,sourceUri,path)
   } else {
    when {
     malicious -> SentinelNotificationHelper.malicious(this,name,removed,localLogId,sourceUri,path,reason)
     quarantine -> SentinelNotificationHelper.quarantined(this,name,removed,localLogId,sourceUri,path,reason)
     else -> SentinelNotificationHelper.review(this,name,localLogId,sourceUri,path,reason)
    }
   }
 }

 private fun hasStorage(): Boolean = StorageAccessPreferences.hasAccess(this)

 override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val prefs = getSharedPreferences(SafeMobileApp.SECURITY_PREFS, MODE_PRIVATE)
    if (!prefs.getBoolean(SafeMobileApp.KEY_DOWNLOAD_SENTINEL_ENABLED, false) || !hasStorage()) {
        stopSelf(startId)
        return START_NOT_STICKY
    }
    return START_STICKY
 }

 override fun onDestroy() {
    observerHandler.removeCallbacks(debouncedSweep)
    if (observedTrees.isNotEmpty()) {
        runCatching { contentResolver.unregisterContentObserver(treeObserver) }
    }
    observedTrees = emptyList()
    processed.clear()
    scope.cancel()
    super.onDestroy()
 }

 override fun onBind(intent: Intent?): IBinder? = null

 companion object {
    private const val TAG = "SafeMobileSentinel"
    private const val CHANGE_DEBOUNCE_MS = 4_000L
    private const val FALLBACK_SWEEP_INTERVAL_MS = 30L * 60L * 1_000L
    private const val FILE_SETTLE_DELAY_MS = 800L
    private const val MAX_CACHED_DOCUMENTS = 4_096
    private const val MAX_MONITORED_FILES = 5_000
 }
}

