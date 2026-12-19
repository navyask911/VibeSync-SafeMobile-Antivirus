package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.AccessFlags
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.TypeReference
import org.jf.dexlib2.writer.builder.DexBuilder
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Direct production-extractor regression using a generated APK/DEX fixture.
 * No private samples are installed or executed.
 */
@RunWith(AndroidJUnit4::class)
class DrebinApkExtractorDexReferenceInstrumentedTest {
    @Test
    fun productionExtractorCollectsUninvokedTypeIdsAndMethodIds() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val schema = requireNotNull(DrebinFeatureContract.loadSchema(context.assets))
        assertEquals("ServiceConnection", schema[4])
        assertEquals("android.content.pm.PackageInfo", schema[28])
        assertEquals("SecretKey", schema[33])
        assertEquals("findClass", schema[180])

        val dexBytes = createReferenceOnlyDexFixture()
        val parsedDex = DexBackedDexFile(Opcodes.getDefault(), dexBytes)
        val typeIds = parsedDex.getReferences(org.jf.dexlib2.ReferenceType.TYPE)
            .filterIsInstance<TypeReference>()
            .map { it.type }
            .toSet()
        val methodIds = parsedDex.getReferences(org.jf.dexlib2.ReferenceType.METHOD)
            .filterIsInstance<MethodReference>()
            .map { it.name }
            .toSet()
        assertTrue("Synthetic DEX must contain ServiceConnection type_id.",
            "Landroid/content/ServiceConnection;" in typeIds)
        assertTrue("Synthetic DEX must contain PackageInfo type_id.",
            "Landroid/content/pm/PackageInfo;" in typeIds)
        assertTrue("Synthetic DEX must contain SecretKey type_id.",
            "Ljavax/crypto/SecretKey;" in typeIds)
        assertTrue("findClass must be present in method_ids without an invoke site.",
            "findClass" in methodIds)

        val apk = File.createTempFile("drebin-type-method-ids-", ".apk", context.cacheDir)
        try {
            writeFixtureApk(apk, createBinaryManifestFixture(), dexBytes)
            val outcome = DrebinApkExtractor.extract(apk, schema)
            assertTrue(
                "Production extractor should return a complete feature vector, got $outcome",
                outcome is DrebinApkExtractor.Outcome.Features
            )
            val vector = (outcome as DrebinApkExtractor.Outcome.Features).vector
            assertEquals(215, vector.size)
            assertEquals("slot 4 ServiceConnection from type_ids", 1f, vector[4], 0f)
            assertEquals("slot 28 PackageInfo from type_ids", 1f, vector[28], 0f)
            assertEquals("slot 33 SecretKey from type_ids", 1f, vector[33], 0f)
            assertEquals("slot 180 findClass from method_ids", 1f, vector[180], 0f)
            assertEquals("slot 16 must not be inferred from unused IDs", 0f, vector[16], 0f)
            assertEquals("slot 18 must not be inferred from unused IDs", 0f, vector[18], 0f)
        } finally {
            apk.delete()
        }
    }

    private fun createReferenceOnlyDexFixture(): ByteArray {
        val builder = DexBuilder(Opcodes.getDefault())
        val fixtureClass = "Lfixture/ReferenceOnly;"
        val fields = listOf(
            builder.internField(
                fixtureClass, "serviceConnection", "Landroid/content/ServiceConnection;",
                AccessFlags.PUBLIC.value, null, emptySet(), emptySet()
            ),
            builder.internField(
                fixtureClass, "packageInfo", "Landroid/content/pm/PackageInfo;",
                AccessFlags.PUBLIC.value, null, emptySet(), emptySet()
            ),
            builder.internField(
                fixtureClass, "secretKey", "Ljavax/crypto/SecretKey;",
                AccessFlags.PUBLIC.value, null, emptySet(), emptySet()
            )
        )
        // An abstract declaration contributes a method_id without any INVOKE_* instruction.
        val findClass = builder.internMethod(
            fixtureClass,
            "findClass",
            null,
            "Ljava/lang/Class;",
            AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value,
            emptySet(),
            emptySet(),
            null
        )
        builder.internClassDef(
            fixtureClass,
            AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value,
            "Ljava/lang/Object;",
            emptyList(),
            "ReferenceOnly.java",
            emptySet(),
            fields,
            listOf(findClass)
        )
        val store = MemoryDataStore()
        builder.writeTo(store)
        return store.getData()
    }

    private fun writeFixtureApk(file: File, manifest: ByteArray, dex: ByteArray) {
        ZipOutputStream(file.outputStream().buffered()).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write(manifest)
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(dex)
            zip.closeEntry()
        }
    }

    private fun createBinaryManifestFixture(): ByteArray {
        val value = "application"
        val encoded = value.toByteArray(Charsets.UTF_8)
        val stringData = ByteArrayOutputStream().apply {
            write(value.length)
            write(encoded.size)
            write(encoded)
            write(0)
        }
        val stringsStart = 32
        val unpaddedPoolSize = stringsStart + stringData.size()
        val padding = (4 - unpaddedPoolSize % 4) % 4
        repeat(padding) { stringData.write(0) }
        val poolSize = stringsStart + stringData.size()
        val pool = ByteBuffer.allocate(poolSize).order(ByteOrder.LITTLE_ENDIAN)
        pool.putShort(0x0001.toShort()).putShort(28.toShort()).putInt(poolSize)
        pool.putInt(1).putInt(0).putInt(0x100).putInt(stringsStart).putInt(0)
        pool.putInt(0)
        pool.put(stringData.toByteArray())

        val nodeSize = 36
        val node = ByteBuffer.allocate(nodeSize).order(ByteOrder.LITTLE_ENDIAN)
        node.putShort(0x0102.toShort()).putShort(16.toShort()).putInt(nodeSize)
        node.putInt(1).putInt(-1).putInt(-1).putInt(0)
        node.putShort(20.toShort()).putShort(20.toShort()).putShort(0)
        node.putShort(0).putShort(0).putShort(0)

        val totalSize = 8 + poolSize + nodeSize
        val root = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(0x0003.toShort()).putShort(8.toShort()).putInt(totalSize).array()
        return ByteArray(totalSize).also { output ->
            var offset = 0
            listOf(root, pool.array(), node.array()).forEach { chunk ->
                chunk.copyInto(output, offset)
                offset += chunk.size
            }
        }
    }
}
