package com.vibesync.antivirus.core.worker

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.FileNotFoundException
import java.util.zip.GZIPOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalDefinitionLoaderAssetTest {
    @Test
    fun bundledGzipDatAssetIsPreferredAndDecompressed() {
        val expected = """{"schema_version":1,"definitions":[]}""".toByteArray()
        val compressed = ByteArrayOutputStream().also { output ->
            GZIPOutputStream(output).use { gzip -> gzip.write(expected) }
        }.toByteArray()
        val opened = mutableListOf<String>()
        val stream = LocalDefinitionLoader.openBundledAsset({ name ->
            opened += name
            if (name.endsWith(".dat")) ByteArrayInputStream(compressed)
            else throw AssertionError("plain asset must not be opened when .dat exists")
        }, "offline-threat-definitions.json")
        stream.use { assertEquals(String(expected), it.readBytes().toString(Charsets.UTF_8)) }
        assertEquals(listOf("offline-threat-definitions.json.dat"), opened)
    }

    @Test
    fun plainAssetIsFallbackOnlyWhenCompressedAssetIsAbsent() {
        val expected = """{"schema_version":1}"""
        val opened = mutableListOf<String>()
        val stream = LocalDefinitionLoader.openBundledAsset({ name ->
            opened += name
            if (name.endsWith(".dat")) throw FileNotFoundException(name)
            ByteArrayInputStream(expected.toByteArray())
        }, "offline-threat-definitions.json")
        stream.use { assertEquals(expected, it.readBytes().toString(Charsets.UTF_8)) }
        assertEquals(
            listOf("offline-threat-definitions.json.dat", "offline-threat-definitions.json"),
            opened
        )
    }

    @Test
    fun malformedGzipDoesNotSilentlyFallBackToUncompressedAsset() {
        val opened = mutableListOf<String>()
        assertTrue(runCatching {
            LocalDefinitionLoader.openBundledAsset({ name ->
                opened += name
                if (name.endsWith(".dat")) ByteArrayInputStream("not-gzip".toByteArray())
                else ByteArrayInputStream("plain".toByteArray())
            }, "offline-threat-definitions.json").use { it.readBytes() }
        }.isFailure)
        assertEquals(listOf("offline-threat-definitions.json.dat"), opened)
    }
}
