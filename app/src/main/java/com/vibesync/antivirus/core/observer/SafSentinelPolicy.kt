package com.vibesync.antivirus.core.observer

import android.net.Uri
import android.provider.DocumentsContract
import java.util.Locale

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
