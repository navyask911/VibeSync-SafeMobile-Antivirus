package com.vibesync.antivirus.core.observer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafSentinelPolicyTest {
    @Test
    fun hiddenDirectoriesAndFilesAreSkipped() {
        listOf(".tmp", ".hidden", ".cache", " .private ").forEach { name ->
            assertFalse("Expected hidden name to be skipped: $name", SafSentinelPolicy.shouldVisitName(name))
            assertFalse(SafSentinelPolicy.isCandidate(name))
        }
    }

    @Test
    fun partialAndTemporaryExtensionsAreSkipped() {
        listOf(
            "payload.apk.cfg-v5",
            "payload.apk.crdownload",
            "payload.apk.part",
            "payload.apk.tmp",
            "payload.apk.download",
            "partial.crdownload",
            "download.part"
        ).forEach { name ->
            assertFalse("Expected temporary file to be skipped: $name", SafSentinelPolicy.shouldVisitName(name))
            assertFalse(SafSentinelPolicy.isCandidate(name))
        }
    }

    @Test
    fun everyVisibleNonTemporaryFileRemainsEligible() {
        assertTrue(SafSentinelPolicy.isCandidate("clean.apk"))
        assertTrue(SafSentinelPolicy.isCandidate("tool.EXE"))
        assertTrue(SafSentinelPolicy.isCandidate("document.pdf"))
        assertTrue(SafSentinelPolicy.isCandidate("archive.zip"))
        assertFalse(SafSentinelPolicy.isCandidate(null))
    }

    @Test
    fun unchangedDocumentFingerprintIsDeduplicated() {
        val cache = SafDocumentScanCache()
        val first = SafDocumentFingerprint("external:Download/app.apk", 1_700_000_000_000, 4096)

        assertTrue(cache.shouldScan(first))
        cache.markScanned(first)

        assertFalse(cache.shouldScan(first))
        assertEquals(1, cache.size())
    }

    @Test
    fun changedModificationTimeOrSizeIsScannedAgain() {
        val cache = SafDocumentScanCache()
        val first = SafDocumentFingerprint("external:Download/app.apk", 100L, 4096L)
        cache.markScanned(first)

        assertTrue(cache.shouldScan(first.copy(lastModified = 101L)))
        assertTrue(cache.shouldScan(first.copy(size = 4097L)))

        cache.markScanned(first.copy(lastModified = 101L))
        assertEquals(1, cache.size())
        assertFalse(cache.shouldScan(first.copy(lastModified = 101L)))
    }

    @Test
    fun contentObserverCanInvalidateDocumentEvenWhenProviderMetadataDoesNotChange() {
        val cache = SafDocumentScanCache()
        val fingerprint = SafDocumentFingerprint("external:Download/app.apk", 0L, 4096L)
        cache.markScanned(fingerprint)

        cache.invalidateDocument(fingerprint.documentId)

        assertTrue(cache.shouldScan(fingerprint))
        assertEquals(0, cache.size())
    }

    @Test
    fun documentsWithoutProviderTimestampOrSizeAreNotPermanentlyCached() {
        val cache = SafDocumentScanCache()
        val fingerprint = SafDocumentFingerprint("external:Download/app.apk", 0L, 0L)

        assertTrue(cache.shouldScan(fingerprint))
        cache.markScanned(fingerprint)
        assertTrue("Providers with no metadata must be retried on later reconciliation sweeps.",
            cache.shouldScan(fingerprint))
        assertEquals(0, cache.size())
    }

    @Test
    fun cacheRemainsBounded() {
        val cache = SafDocumentScanCache(maxEntries = 2)
        repeat(3) { index ->
            cache.markScanned(SafDocumentFingerprint("doc-$index", index.toLong(), index.toLong()))
        }
        assertEquals(2, cache.size())
    }
}
