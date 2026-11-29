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
        return temporarySuffixes.none(lower::endsWith)
    }

    fun isCandidate(displayName: String?): Boolean {
        if (!shouldVisitName(displayName)) return false
        val lower = displayName!!.lowercase(Locale.ROOT)
        return lower.endsWith(".apk") || lower.endsWith(".exe")
    }

    fun fingerprint(
        uri: Uri,
        lastModified: Long,
        size: Long
    ): SafDocumentFingerprint? {
        val providerDocumentId = runCatching {
            DocumentsContract.getDocumentId(uri)
        }.getOrNull()?.takeIf(String::isNotBlank) ?: return null
        val authority = uri.authority?.takeIf(String::isNotBlank) ?: return null
        return SafDocumentFingerprint(
            documentId = "$authority:$providerDocumentId",
            lastModified = lastModified,
            size = size
        )
    }

    fun documentId(uri: Uri): String? {
        val providerDocumentId = runCatching {
            DocumentsContract.getDocumentId(uri)
        }.getOrNull()?.takeIf(String::isNotBlank) ?: return null
        val authority = uri.authority?.takeIf(String::isNotBlank) ?: return null
        return "$authority:$providerDocumentId"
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
    fun shouldScan(fingerprint: SafDocumentFingerprint): Boolean =
        processed[fingerprint.documentId] != fingerprint

    @Synchronized
    fun markScanned(fingerprint: SafDocumentFingerprint) {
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
