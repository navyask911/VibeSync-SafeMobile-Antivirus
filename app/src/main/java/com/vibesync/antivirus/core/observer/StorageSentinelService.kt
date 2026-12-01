package com.vibesync.antivirus.core.observer

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.net.Uri
import android.provider.DocumentsContract
import androidx.documentfile.provider.DocumentFile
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
    private val processedDirectories = SafDocumentScanCache(MAX_CACHED_DIRECTORIES)
    private val observerHandler = Handler(Looper.getMainLooper())
    private val sweepMutex = Mutex()
    private val pendingChangedUris = linkedSetOf<Uri>()
    private var fullSweepRequested = false
    private var observedTrees: List<Uri> = emptyList()
    private val debouncedSweep = Runnable {
        val changedUris = pendingChangedUris.toList()
        pendingChangedUris.clear()
        val runFullSweep = fullSweepRequested || changedUris.isEmpty()
        fullSweepRequested = false
        scope.launch {
            if (runFullSweep) runSafSweep()
            else changedUris.forEach { scanChangedDocument(it) }
        }
    }
    private val treeObserver = object : ContentObserver(observerHandler) {
        override fun onChange(selfChange: Boolean) {
            scheduleDebouncedSweep()
        }

        override fun onChange(selfChange: Boolean, uri: Uri?) {
            if (uri == null) {
                scheduleDebouncedSweep()
            } else {
                uri.let(SafSentinelPolicy::documentId)?.let { documentId ->
                    processed.invalidateDocument(documentId)
                    processedDirectories.invalidateDocument(documentId)
                }
                scheduleDebouncedSweep(uri)
            }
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
                // This is the deliberate reconciliation sweep: refresh directory listings,
                // while retaining file fingerprints so unchanged files are not rescanned.
                processedDirectories.clear()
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

    private fun scheduleDebouncedSweep(changedUri: Uri? = null) {
        if (changedUri == null) {
            fullSweepRequested = true
            processedDirectories.clear()
        } else pendingChangedUris.add(changedUri)
        observerHandler.removeCallbacks(debouncedSweep)
        observerHandler.postDelayed(debouncedSweep, CHANGE_DEBOUNCE_MS)
    }

    private suspend fun currentAccessibleTrees(): List<Uri>? {
        val prefs = getSharedPreferences(SafeMobileApp.SECURITY_PREFS, MODE_PRIVATE)
        if (!prefs.getBoolean(SafeMobileApp.KEY_DOWNLOAD_SENTINEL_ENABLED, false)) {
            stopSelf()
            return null
        }
        val roots = StorageAccessPreferences.accessibleTreeUris(this)
        if (roots.isEmpty()) {
            stopSelf()
            return null
        }
        registerTreeObservers(roots)
        return roots
    }

    /** Full traversal occurs at startup, when a provider omits its changed URI, or at fallback. */
    private suspend fun runSafSweep() = sweepMutex.withLock {
        val roots = currentAccessibleTrees() ?: return@withLock
        scanDocuments(
            SafTreeWalker.files(
                context = this,
                roots = roots,
                maxFiles = MAX_MONITORED_FILES,
                skipHiddenEntries = true,
                directoryCache = processedDirectories
            )
        )
    }

    /** Use the provider's changed document URI rather than walking every selected root. */
    private suspend fun scanChangedDocument(uri: Uri) = sweepMutex.withLock {
        currentAccessibleTrees() ?: return@withLock

        val document = runCatching {
            if (DocumentsContract.isTreeUri(uri)) {
                DocumentFile.fromTreeUri(this, uri)
            } else {
                DocumentFile.fromSingleUri(this, uri)
            }
        }.getOrNull()

        when {
            document == null -> {
                // Unknown provider URI shape: fail safe to a bounded full sweep.
                processedDirectories.clear()
                val roots = StorageAccessPreferences.accessibleTreeUris(this)
                scanDocuments(
                    SafTreeWalker.files(
                        context = this,
                        roots = roots,
                        maxFiles = MAX_MONITORED_FILES,
                        skipHiddenEntries = true,
                        directoryCache = processedDirectories
                    )
                )
            }
            document.isFile -> scanDocuments(sequenceOf(document))
            document.isDirectory -> {
                // A child folder's tree URI may not itself carry the original persisted
                // tree grant on every OEM provider. Invalidate directory-listing fingerprints
                // and walk the already-granted selected roots; processed file fingerprints
                // still prevent unchanged documents from being scanned again.
                processedDirectories.clear()
                val roots = StorageAccessPreferences.accessibleTreeUris(this)
                scanDocuments(
                    SafTreeWalker.files(
                        context = this,
                        roots = roots,
                        maxFiles = MAX_MONITORED_FILES,
                        skipHiddenEntries = true,
                        directoryCache = processedDirectories
                    )
                )
            }
            else -> {
                val roots = StorageAccessPreferences.accessibleTreeUris(this)
                processedDirectories.clear()
                scanDocuments(
                    SafTreeWalker.files(
                        context = this,
                        roots = roots,
                        maxFiles = MAX_MONITORED_FILES,
                        skipHiddenEntries = true,
                        directoryCache = processedDirectories
                    )
                )
            }
        }
    }

    private suspend fun scanDocuments(documents: Sequence<DocumentFile>) {
        var visited = 0
        for (child in documents) {
            currentCoroutineContext().ensureActive()
            if (++visited % 128 == 0) delay(25L)
            scanSafDocument(child)
        }
    }

    private suspend fun scanSafDocument(child: DocumentFile) {
        try {
            val name = child.name?.take(180).orEmpty()
            if (!SafSentinelPolicy.isCandidate(name)) return
            val fingerprint = SafSentinelPolicy.fingerprint(
                uri = child.uri,
                lastModified = child.lastModified(),
                size = child.length()
            ) ?: return
            if (!processed.shouldScan(fingerprint)) return

            delay(FILE_SETTLE_DELAY_MS)
            if (!child.exists() || !child.canRead() ||
                child.length() != fingerprint.size ||
                child.lastModified() != fingerprint.lastModified
            ) return

            val result = (application as SafeMobileApp).repository.scanUri(child.uri)
            if (!(application as SafeMobileApp).repository.isReviewableResult(result)) {
                processed.markScanned(fingerprint)
                return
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
    processedDirectories.clear()
    pendingChangedUris.clear()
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
    private const val MAX_CACHED_DIRECTORIES = 2_048
    private const val MAX_MONITORED_FILES = 5_000
 }
}

