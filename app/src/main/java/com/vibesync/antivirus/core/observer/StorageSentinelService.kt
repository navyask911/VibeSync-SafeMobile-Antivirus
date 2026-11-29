package com.vibesync.antivirus.core.observer

import android.app.Service
import android.content.Intent
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.DocumentsContract
import android.util.Log
import androidx.documentfile.provider.DocumentFile
import com.vibesync.antivirus.BuildConfig
import com.vibesync.antivirus.SafeMobileApp
import com.vibesync.antivirus.core.crypto.EncryptedHashStore
import com.vibesync.antivirus.core.engine.ScanResult
import com.vibesync.antivirus.core.engine.ScanVerdict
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
 * User-enabled SAF folder monitor. Provider notifications trigger a debounced local sweep;
 * a 30-minute fallback recovers providers that do not reliably deliver tree notifications.
 * The monitor never requests broad shared-storage access and never uploads document metadata.
 */
class StorageSentinelService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val processedDocuments = SafDocumentScanCache()
    private val sweepMutex = Mutex()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val observerLock = Any()
    private var observedTreeUris: Set<String> = emptySet()
    @Volatile private var destroyed = false
    private val privateTextStore by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        EncryptedHashStore(applicationContext)
    }

    private val pendingDebouncedSweep = Runnable {
        if (!destroyed) scope.launch { runSweepSafely("content_change") }
    }

    private val treeObserver = object : ContentObserver(mainHandler) {
        override fun onChange(selfChange: Boolean) = scheduleDebouncedSweep()
        override fun onChange(selfChange: Boolean, uri: Uri?) = scheduleDebouncedSweep()
    }

    override fun onCreate() {
        super.onCreate()
        SentinelNotificationHelper.ensureChannels(this)
        startForeground(SentinelNotificationHelper.SERVICE_ID, SentinelNotificationHelper.foreground(this))
        val prefs = getSharedPreferences(SafeMobileApp.SECURITY_PREFS, MODE_PRIVATE)
        if (!prefs.getBoolean(SafeMobileApp.KEY_DOWNLOAD_SENTINEL_ENABLED, false) || !hasStorage()) {
            stopSelf()
            return
        }

        refreshTreeObservers(StorageAccessPreferences.accessibleTreeUris(this))
        scope.launch {
            runSweepSafely("initial")
            while (currentCoroutineContext().isActive) {
                delay(FALLBACK_SWEEP_INTERVAL_MS)
                runSweepSafely("fallback")
            }
        }
    }

    private fun scheduleDebouncedSweep() {
        if (destroyed) return
        mainHandler.removeCallbacks(pendingDebouncedSweep)
        mainHandler.postDelayed(pendingDebouncedSweep, CONTENT_CHANGE_DEBOUNCE_MS)
    }

    private fun refreshTreeObservers(roots: List<Uri>) {
        val requested = roots.map(Uri::toString).toSet()
        synchronized(observerLock) {
            if (requested == observedTreeUris) return
            if (observedTreeUris.isNotEmpty()) {
                runCatching { contentResolver.unregisterContentObserver(treeObserver) }
            }
            observedTreeUris = emptySet()
            requested.forEach { rawUri ->
                runCatching {
                    contentResolver.registerContentObserver(Uri.parse(rawUri), true, treeObserver)
                    observedTreeUris = observedTreeUris + rawUri
                }.onFailure {
                    Log.w(TAG, "Could not register selected SAF tree observer; fallback sweep remains enabled.")
                }
            }
        }
    }

    private suspend fun runSweepSafely(trigger: String) {
        try {
            runSafSweep(trigger)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            Log.w(TAG, "Selected-folder sweep failed; saved grants remain available.", failure)
        }
    }

    private suspend fun runSafSweep(trigger: String) = sweepMutex.withLock {
        currentCoroutineContext().ensureActive()
        val roots = StorageAccessPreferences.accessibleTreeUris(this)
        if (roots.isEmpty()) {
            stopSelf()
            return@withLock
        }
        refreshTreeObservers(roots)

        var candidatesSeen = 0
        var documentsScanned = 0
        for (child in SafTreeWalker.files(this, roots)) {
            currentCoroutineContext().ensureActive()
            val name = child.name?.take(180).orEmpty()
            if (!SafDocumentPolicy.isScanCandidate(name)) continue

            try {
                val size = child.length()
                val modified = child.lastModified()
                val uri = child.uri
                val documentId = runCatching { DocumentsContract.getDocumentId(uri) }
                    .getOrNull()
                val fingerprint = SafDocumentPolicy.fingerprint(
                    documentId, modified, size, uri.toString()
                )
                if (!processedDocuments.shouldScan(fingerprint)) continue
                candidatesSeen++

                // Allow a provider's partially-written document to settle after notification.
                delay(FILE_SETTLE_DELAY_MS)
                if (!child.exists() || !child.canRead() ||
                    child.length() != size || child.lastModified() != modified
                ) continue

                val result = (application as SafeMobileApp).repository.scanUri(uri)
                if (!(application as SafeMobileApp).repository.isReviewableResult(result)) {
                    processedDocuments.markScanned(fingerprint)
                    continue
                }
                if (result.verdict != ScanVerdict.NOT_SCANNED) {
                    process(result, name, name, null, uri)
                    processedDocuments.markScanned(fingerprint)
                    documentsScanned++
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                Log.w(TAG, "Granted document scan failed; a later notification or fallback may retry.", failure)
            }
        }

        if (BuildConfig.DEBUG) {
            Log.d(TAG, "SAF sweep trigger=$trigger newCandidates=$candidatesSeen scanned=$documentsScanned cacheSize=${processedDocuments.size()}")
        }
    }

    private fun candidate(name: String): Boolean = SafDocumentPolicy.isScanCandidate(name)
    private fun hasStorage() = StorageAccessPreferences.hasAccess(this)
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

 override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val prefs = getSharedPreferences(SafeMobileApp.SECURITY_PREFS, MODE_PRIVATE)
    if (!prefs.getBoolean(SafeMobileApp.KEY_DOWNLOAD_SENTINEL_ENABLED, false) || !hasStorage()) {
        stopSelf(startId)
        return START_NOT_STICKY
    }
    return START_STICKY
 }

 override fun onDestroy() {
    destroyed = true
    mainHandler.removeCallbacks(pendingDebouncedSweep)
    synchronized(observerLock) {
        if (observedTreeUris.isNotEmpty()) {
            runCatching { contentResolver.unregisterContentObserver(treeObserver) }
        }
        observedTreeUris = emptySet()
    }
    processedDocuments.clear()
    scope.cancel()
    super.onDestroy()
 }

 override fun onBind(intent: Intent?): IBinder? = null

 companion object {
    private const val TAG = "SafeMobileSentinel"
    private const val CONTENT_CHANGE_DEBOUNCE_MS = 4_000L
    private const val FALLBACK_SWEEP_INTERVAL_MS = 30 * 60 * 1000L
    private const val FILE_SETTLE_DELAY_MS = 800L
 }
}

