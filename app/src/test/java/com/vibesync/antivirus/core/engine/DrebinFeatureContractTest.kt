package com.vibesync.antivirus.core.engine

import org.junit.Assert.*
import org.junit.Test
import org.junit.Assume

class DrebinFeatureContractTest {
    private val names = List(215) { "unused_feature_" + it }.toMutableList().apply {
        this[6] = "SEND_SMS"
        this[25] = "android.intent.action.BOOT_COMPLETED"
        this[31] = "DexClassLoader"
        this[51] = "Ljava.lang.Class.forName"
        this[79] = "chmod"
        this[128] = "Runtime.exec"
        this[141] = "/system/bin"
    }

    @Test fun schemaNameIndexMapPreservesAll215Indices() {
        val index = names.mapIndexed { position, feature -> feature to position }.toMap()
        assertEquals(215, index.size)
        assertEquals(6, index["SEND_SMS"])
        assertEquals(25, index["android.intent.action.BOOT_COMPLETED"])
        assertEquals(128, index["Runtime.exec"])
        assertEquals((0 until 215).toSet(), index.values.toSet())
    }

    @Test fun indexedSchemaProducesIdentical215BitVector() {
        val signals = DrebinFeatureContract.Observed(
            permissions = setOf("android.permission.SEND_SMS"),
            actions = setOf("android.intent.action.BOOT_COMPLETED"),
            classes = setOf("Ldalvik/system/DexClassLoader;"),
            calls = setOf("Ljava/lang/Runtime;" to "exec"),
            callbacks = setOf("onBind"),
            literals = setOf("chmod /system/bin/sh")
        )
        val schemaIndex = names.mapIndexed { index, feature -> feature to index }.toMap()
        val listVector = DrebinFeatureContract.vector(names, signals)
        val indexedVector = DrebinFeatureContract.vector(schemaIndex, signals)
        assertEquals(215, indexedVector.size)
        assertArrayEquals(listVector, indexedVector, 0.0f)
        assertEquals((0 until 215).toSet(), schemaIndex.values.toSet())
    }

    @Test fun manifestComponentsAreIncludedAsClassSignals() {
        val componentClass = "com.example.sample.ServiceConnection"
        val signals = DrebinFeatureContract.Observed(
            permissions = emptySet(),
            actions = emptySet(),
            classes = setOf(componentClass),
            calls = emptySet(),
            callbacks = emptySet(),
            literals = emptySet()
        )
        val schema = names.toMutableList().apply { this[44] = "ServiceConnection" }
        assertEquals(1f, DrebinFeatureContract.vector(schema, signals)[44])
    }

    @Test fun schemaOrderMatchesExactPositionsWithoutNameSubstringMatching() {
        val signals = DrebinFeatureContract.Observed(
            permissions = setOf("android.permission.SEND_SMS", "android.permission.READ_SMS"),
            actions = setOf("android.intent.action.BOOT_COMPLETED"),
            classes = setOf("Ldalvik/system/DexClassLoader;"),
            calls = setOf("Ljava/lang/Class;" to "forName", "Ljava/lang/Runtime;" to "exec"),
            callbacks = emptySet(),
            literals = setOf("chmod /system/bin/fake"))
        val values = DrebinFeatureContract.vector(names, signals)
        assertEquals(215, values.size)
        for (index in listOf(6, 25, 31, 51, 79, 128, 141)) {
            assertEquals("feature index " + index, 1f, values[index])
        }
        assertEquals(0f, values[0])
        assertEquals(0f, values[1])
    }

    @Test fun uninvokedNamesAndPermissionSubstringsDoNotTrigger() {
        val signals = DrebinFeatureContract.Observed(
            permissions = setOf("example.permission.SEND_SMS"),
            actions = setOf("android.intent.action.BOOT_COMPLETED_FAKE"),
            classes = setOf("Ldalvik/system/DexClassLoaderExtra;"),
            calls = setOf("Ljava/lang/Other;" to "forName"),
            callbacks = emptySet(),
            literals = setOf("mischmodification /system/binaries"))
        val v = DrebinFeatureContract.vector(names, signals)
        assertEquals(0f, v[6]); assertEquals(0f, v[25])
        assertEquals(0f, v[31]); assertEquals(0f, v[51])
        assertEquals(0f, v[79]); assertEquals(0f, v[141])
    }

    @Test(expected = IllegalArgumentException::class)
    fun duplicateSchemaIsRejected() {
        DrebinFeatureContract.vector(List(215) { "same" },
            DrebinFeatureContract.Observed(emptySet(),emptySet(),emptySet(),
                emptySet(),emptySet(),emptySet()))
    }

    @Test fun successfullyParsedEmptyObservationIsAValidZeroVector() {
        val values = DrebinFeatureContract.vector(
            names,
            DrebinFeatureContract.Observed(
                permissions = emptySet(), actions = emptySet(), classes = emptySet(),
                calls = emptySet(), callbacks = emptySet(), literals = emptySet()
            )
        )
        assertEquals(215, values.size)
        assertTrue(values.all { it == 0f })
    }

    @Test fun fdroidB0003KeepsSlots16And18ZeroInBaselineAndExtendedVectors() {
        val result = A48LocalDexDiagnostics.readSampleOrNull("b0003")
        Assume.assumeTrue(
            "Set SAFEMOBILE_A42_SAMPLE_DIR and stage b0003.apk for the real-sample regression.",
            result != null
        )
        val diagnostic = requireNotNull(result)
        println(diagnostic.toDiagnosticLine("fdroid-b0003"))
        assertEquals("b0003 baseline slot 16", 0f, diagnostic.baselineVector[16])
        assertEquals("b0003 extended slot 16", 0f, diagnostic.extendedVector[16])
        assertEquals("b0003 baseline slot 18", 0f, diagnostic.baselineVector[18])
        assertEquals("b0003 extended slot 18", 0f, diagnostic.extendedVector[18])
    }

}
