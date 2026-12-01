package com.vibesync.antivirus.core.observer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafDocumentPolicyTest {
    @Test
    fun hiddenDirectoryNamesAreNeverTraversed() {
        assertFalse(SafDocumentPolicy.shouldTraverse(".tmp"))
        assertFalse(SafDocumentPolicy.shouldTraverse(".cache"))
        assertFalse(SafDocumentPolicy.shouldTraverse(".hidden.apk"))
        assertFalse(SafSentinelPolicy.shouldVisitName(".hidden.apk"))
        assertFalse(SafSentinelPolicy.isCandidate(".hidden.apk"))
        assertTrue(SafDocumentPolicy.shouldTraverse("Download"))
        assertTrue(SafDocumentPolicy.shouldTraverse("Browser"))
    }

    @Test
    fun partialAndTemporaryExtensionsAreSkippedCaseInsensitively() {
        listOf(
            "partial.cfg-v5",
            "partial.CFG-V5",
            "file.crdownload",
            "file.part",
            "file.tmp",
            "file.download",
            ".tmp/settings.cfg-v5"
        ).forEach { assertFalse("must skip $it", SafDocumentPolicy.shouldTraverse(it)) }
        assertTrue(SafDocumentPolicy.shouldTraverse("installer.apk"))
        assertTrue(SafDocumentPolicy.shouldTraverse("payload.exe"))
        listOf("partial.cfg-v5", "file.crdownload", "file.part", "file.tmp", "file.download")
            .forEach { assertFalse(SafSentinelPolicy.shouldVisitName(it)) }
    }

    @Test
    fun onlyVisibleApkAndExeFilesAreScanCandidates() {
        assertTrue(SafDocumentPolicy.isScanCandidate("installer.apk"))
        assertTrue(SafDocumentPolicy.isScanCandidate("tool.EXE"))
        assertFalse(SafDocumentPolicy.isScanCandidate(".hidden/installer.apk"))
        assertFalse(SafDocumentPolicy.isScanCandidate("partial.apk.crdownload"))
        assertFalse(SafDocumentPolicy.isScanCandidate("readme.txt"))
        assertTrue(SafSentinelPolicy.isCandidate("document.pdf"))
        assertTrue(SafSentinelPolicy.isCandidate("archive.zip"))
        assertFalse(SafSentinelPolicy.isCandidate(null))
    }

    @Test
    fun unchangedDocumentRevisionIsDeduplicatedByDocumentIdTimestampAndSize() {
        val cache = SafDocumentScanCache(maxEntries = 4)
        val first = SafDocumentFingerprint("primary:Download/Browser/app.apk", 1234L, 4096L)
        assertTrue(cache.shouldScan(first))
        cache.markScanned(first)
        assertFalse(cache.shouldScan(first))
        cache.invalidateDocument(first.documentId)
        assertTrue(cache.shouldScan(first))
        val noMetadata = first.copy(lastModified = 0L, size = 0L)
        cache.markScanned(noMetadata)
        assertTrue("Unknown provider metadata must not be permanently cached.", cache.shouldScan(noMetadata))

        assertTrue(cache.shouldScan(first.copy(lastModified = 1235L)))
        assertTrue(cache.shouldScan(first.copy(size = 4097L)))
        assertTrue(cache.shouldScan(first.copy(documentId = "primary:Download/Browser/renamed.apk")))
        assertEquals(0, cache.size())
    }

    @Test
    fun cacheIsBoundedAndUsesUriOnlyAsFallbackWhenProviderHasNoDocumentId() {
        val cache = SafDocumentScanCache(maxEntries = 2)
        val first = SafDocumentPolicy.fingerprint(null, 1L, 10L, "content://provider/1")
        val second = SafDocumentPolicy.fingerprint("document-2", 1L, 20L, "content://provider/2")
        val third = SafDocumentPolicy.fingerprint("document-3", 1L, 30L, "content://provider/3")
        assertEquals("content://provider/1", first.documentId)
        cache.markScanned(first)
        cache.markScanned(second)
        cache.markScanned(third)
        assertEquals(2, cache.size())
        assertTrue(cache.shouldScan(first))
        cache.invalidateDocument(second.documentId)
        assertEquals(1, cache.size())
    }
}
