package com.vibesync.antivirus.core.observer

import android.net.Uri
import android.provider.DocumentsContract
import java.util.LinkedHashMap
import java.util.Locale

/** Stable SAF metadata used to avoid rescanning unchanged documents. */
internal data class SafDocumentFingerprint(
    val documentId: String,
    val lastModified: Long,
    val size: Long
)

internal object SafSentinelPolicy {
    private val temporarySuffixes = setOf(
        ".cfg-v5",
        ".crdownload",
        ".part",
        ".tmp",
        ".download"
    )

    fun shouldVisitName(displayName: String?): Boolean {
        val name = displayName?.trim().orEmpty()
        if (name.isEmpty() || name.startsWith(".")) return false
        val lower = name.lowercase(Locale.ROOT)
        return temporarySuffixes.none { suffix -> lower.endsWith(suffix) }
    }

    /** Keeps the sentinel's existing all-file coverage while filtering hidden/partial names. */
    fun isCandidate(displayName: String?): Boolean = shouldVisitName(displayName)

    private fun providerDocumentId(uri: Uri): String? =
        runCatching {
            if (DocumentsContract.isTreeUri(uri)) {
                DocumentsContract.getTreeDocumentId(uri)
            } else {
                DocumentsContract.getDocumentId(uri)
            }
        }.getOrNull()?.takeIf(String::isNotBlank)

    fun fingerprint(
        uri: Uri,
        lastModified: Long,
        size: Long
    ): SafDocumentFingerprint? {
        val id = providerDocumentId(uri) ?: return null
        val authority = uri.authority?.takeIf(String::isNotBlank) ?: return null
        return SafDocumentFingerprint(
            documentId = "$authority:$id",
            lastModified = lastModified,
            size = size
        )
    }

    fun documentId(uri: Uri): String? {
        val id = providerDocumentId(uri) ?: return null
        val authority = uri.authority?.takeIf(String::isNotBlank) ?: return null
        return "$authority:$id"
    }
}

/**
 * Bounded in-memory cache. A document's current fingerprint is replaced when its
 * modification time or size changes, so one provider document cannot fill the cache
 * with stale versions. ContentObserver events can invalidate a document explicitly.
 */
internal class SafDocumentScanCache(
    private val maxEntries: Int = 4_096
) {
    private val processed = LinkedHashMap<String, SafDocumentFingerprint>()

    init {
        require(maxEntries > 0)
    }

    @Synchronized
    fun shouldScan(fingerprint: SafDocumentFingerprint): Boolean {
        // Some document providers report no mtime and no size. Do not permanently
        // cache such entries; observer events and the 30-minute fallback can retry them.
        if (fingerprint.lastModified <= 0L && fingerprint.size <= 0L) return true
        return processed[fingerprint.documentId] != fingerprint
    }

    @Synchronized
    fun markScanned(fingerprint: SafDocumentFingerprint) {
        if (fingerprint.lastModified <= 0L && fingerprint.size <= 0L) return
        processed.remove(fingerprint.documentId)
        processed[fingerprint.documentId] = fingerprint
        while (processed.size > maxEntries) {
            val iterator = processed.entries.iterator()
            if (iterator.hasNext()) {
                iterator.next()
                iterator.remove()
            }
        }
    }

    @Synchronized
    fun invalidateDocument(documentId: String) {
        processed.remove(documentId)
    }

    @Synchronized
    fun clear() {
        processed.clear()
    }

    @Synchronized
    fun size(): Int = processed.size
}
