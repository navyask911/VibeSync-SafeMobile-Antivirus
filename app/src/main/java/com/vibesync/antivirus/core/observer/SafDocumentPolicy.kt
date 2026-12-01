package com.vibesync.antivirus.core.observer

import java.util.LinkedHashMap
import java.util.Locale

/** Stable identity for a SAF document revision. Display names and content URIs are not identity. */
internal data class SafDocumentFingerprint(
    val documentId: String,
    val lastModified: Long,
    val size: Long
) {
    init {
        require(documentId.isNotBlank())
    }
}

/** Bounded in-memory LRU of document revisions already handled by the sentinel. */
internal class SafDocumentScanCache(
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES
) {
    private val processed = LinkedHashMap<String, SafDocumentFingerprint>(16, 0.75f, true)

    init {
        require(maxEntries > 0)
    }

    @Synchronized
    fun shouldScan(fingerprint: SafDocumentFingerprint): Boolean {
        // Providers that report neither timestamp nor size must be retried on reconciliation.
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
    fun clear() = processed.clear()

    @Synchronized
    fun size(): Int = processed.size

    companion object {
        const val DEFAULT_MAX_ENTRIES = 4096
    }
}

/** Pure SAF entry filtering; applied before directories are queued or files are yielded. */
internal object SafDocumentPolicy {
    private val temporaryExtensions = setOf(
        ".cfg-v5", ".crdownload", ".part", ".tmp", ".download"
    )

    fun shouldTraverse(displayName: String?): Boolean {
        val name = displayName?.trim().orEmpty()
        if (name.isEmpty() || name.startsWith(".")) return false
        val lower = name.lowercase(Locale.ROOT)
        return temporaryExtensions.none { extension -> lower.endsWith(extension) }
    }

    fun isScanCandidate(displayName: String?): Boolean {
        if (!shouldTraverse(displayName)) return false
        val name = displayName.orEmpty()
        return name.endsWith(".apk", ignoreCase = true) ||
            name.endsWith(".exe", ignoreCase = true)
    }

    fun fingerprint(documentId: String?, lastModified: Long, size: Long, fallbackUri: String): SafDocumentFingerprint {
        val stableId = documentId?.takeIf { it.isNotBlank() } ?: fallbackUri
        return SafDocumentFingerprint(stableId, lastModified, size)
    }
}
