package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Optional A42 local-sample runner. Stage the three APKs in
 * getExternalFilesDir()/a42-dex-refs before invoking this test. CI skips cleanly
 * when those private benchmark inputs are not staged.
 */
@RunWith(AndroidJUnit4::class)
class DebugDrebinExtendedExtractorTest {
    @Test
    fun emitsBaselineExtendedAndReferenceComparisonsForA42Samples() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<Context>()
        val external = app.getExternalFilesDir(null)
        Assume.assumeTrue("External app files directory is unavailable.", external != null)
        val sampleDir = File(requireNotNull(external), "a42-dex-refs")
        val samples = listOf(
            "fdroid-b0000" to File(sampleDir, "b0000.apk"),
            "fdroid-b0003" to File(sampleDir, "b0003.apk"),
            "fdroid-b0018" to File(sampleDir, "b0018.apk")
        )
        Assume.assumeTrue(
            "A42 private APK inputs are not staged; skipping optional local diagnostic.",
            samples.all { (_, file) -> file.isFile && file.canRead() }
        )

        val schema = requireNotNull(DrebinFeatureContract.loadSchema(app.assets))
        val schemaIndex = requireNotNull(DrebinFeatureContract.loadSchemaIndex(app.assets))
        val referenceFile = File(sampleDir, "reference-groups-expanded.jsonl")
        val referenceVectors = if (referenceFile.isFile) {
            readReferenceVectors(referenceFile)
        } else {
            emptyMap()
        }

        val top20 = listOf(48, 51, 21, 34, 15, 78, 7, 17, 11, 16, 46, 5, 54, 8, 18, 9, 35, 57, 58, 23)
        val report = JSONObject()
            .put("diagnostic", "A42 all DEX method_ids and type_ids; debug source set only")
            .put("top20_broken_slots", JSONArray(top20))
            .put("reference_file_available", referenceFile.isFile)
        val rows = JSONArray()
        val testedIds = JSONArray()

        for ((sampleId, apk) in samples) {
            testedIds.put(sampleId)
            val result = DebugDrebinExtendedExtractor.extract(listOf(apk), schemaIndex)
            assertEquals("Baseline/extended vector length for $sampleId", 215, result.baselineVector.size)
            assertEquals("Extended vector length for $sampleId", 215, result.extendedVector.size)

            val reference = referenceVectors[sampleId]
            val flipped = result.flippedZeroToOne
            val remaining = if (reference != null) {
                result.extendedVector.indices.filter { result.extendedVector[it].toInt() != reference[it] }
            } else {
                emptyList()
            }
            val slotResults = JSONArray()
            for (slot in top20) {
                slotResults.put(
                    JSONObject()
                        .put("slot", slot)
                        .put("schema_definition", schema[slot])
                        .put("baseline", result.baselineVector[slot].toInt())
                        .put("extended", result.extendedVector[slot].toInt())
                        .put("reference", reference?.get(slot) ?: JSONObject.NULL)
                        .put(
                            "flipped_0_to_1",
                            result.baselineVector[slot] == 0f && result.extendedVector[slot] == 1f
                        )
                )
            }

            val typeNeedles = listOf(
                "Ljava/lang/Object;", "Ljava/lang/Class;", "Ljava/lang/ClassLoader;",
                "Ljava/lang/reflect/Field;", "Ljava/lang/reflect/Method;",
                "Ljava/lang/reflect/Constructor;", "Ldalvik/system/DexClassLoader;",
                "Ljava/net/URLClassLoader;", "Landroid/content/pm/Signature;",
                "Landroid/os/Binder;", "Landroid/os/IBinder;"
            )
            val methodNeedles = listOf(
                "getClass", "forName", "getDeclaredField", "getMethod", "getPackage",
                "getCanonicalName", "getField", "registerReceiver", "getRuntime",
                "getMethods", "unregisterReceiver", "cast", "loadLibrary", "getCallingUid",
                "loadClass", "getDeclaredMethod", "getConstructor", "newInstance",
                "invoke", "setAccessible"
            )
            val selectedTypes = result.observedTypeReferences.filter { it in typeNeedles }.sorted()
            val selectedMethods = result.observedMethodReferences
                .filter { (_, methodName) -> methodName in methodNeedles }
                .map { (owner, methodName) -> "$owner->$methodName" }
                .sorted()

            rows.put(
                JSONObject()
                    .put("sample_id", sampleId)
                    .put("apk_file", apk.name)
                    .put("dex_count", result.dexCount)
                    .put("type_reference_count", result.typeReferenceCount)
                    .put("method_reference_count", result.methodReferenceCount)
                    .put("invoked_method_count", result.invokedMethodCount)
                    .put("baseline_vector", toJsonVector(result.baselineVector))
                    .put("extended_vector", toJsonVector(result.extendedVector))
                    .put("reference_vector", reference?.let(::toJsonVector) ?: JSONObject.NULL)
                    .put(
                        "baseline_matches_reference",
                        reference?.let { vectorsEqual(result.baselineVector, it) } ?: JSONObject.NULL
                    )
                    .put(
                        "extended_matches_reference",
                        reference?.let { vectorsEqual(result.extendedVector, it) } ?: JSONObject.NULL
                    )
                    .put("slots_flipped_0_to_1", JSONArray(flipped))
                    .put("total_slots_flipped_0_to_1", flipped.size)
                    .put("slots_flipped_1_to_0", JSONArray(result.flippedOneToZero))
                    .put("total_slots_flipped_1_to_0", result.flippedOneToZero.size)
                    .put("remaining_differing_slots", JSONArray(remaining))
                    .put("remaining_diff_count", remaining.size)
                    .put("top20_slot_results", slotResults)
                    .put("selected_type_descriptors_found", JSONArray(selectedTypes))
                    .put("selected_method_references_found", JSONArray(selectedMethods))
            )
        }

        report.put("sample_apks_tested", testedIds)
        report.put("results", rows)
        report.put("reference_vectors_found", JSONArray(referenceVectors.keys.sorted()))
        val output = File(sampleDir, "a42-extended-dex-diagnostics.json")
        output.writeText(report.toString(2), Charsets.UTF_8)
        assertTrue("A42 report was not written.", output.isFile && output.length() > 0)
    }

    private fun readReferenceVectors(file: File): Map<String, IntArray> {
        val result = mutableMapOf<String, IntArray>()
        file.forEachLine(Charsets.UTF_8) { line ->
            if (line.isBlank()) return@forEachLine
            val row = JSONObject(line)
            val sampleId = row.optString("sample_id")
            if (sampleId.isBlank()) return@forEachLine
            val candidates = mutableListOf<IntArray>()
            collectBinary215Vectors(row, candidates)
            val unique = candidates.distinctBy { it.joinToString(",") }
            if (unique.size == 1) result[sampleId] = unique.single()
        }
        return result
    }

    private fun collectBinary215Vectors(value: Any?, output: MutableList<IntArray>) {
        when (value) {
            is JSONObject -> {
                if (value.length() == 215) {
                    val bits = IntArray(215)
                    var valid = true
                    for (index in 0 until 215) {
                        val item = value.opt(index.toString())
                        if (item !is Number || item.toInt() !in 0..1) {
                            valid = false
                            break
                        }
                        bits[index] = item.toInt()
                    }
                    if (valid) {
                        output += bits
                        return
                    }
                }
                val keys = value.keys()
                while (keys.hasNext()) collectBinary215Vectors(value.get(keys.next()), output)
            }
            is JSONArray -> {
                if (value.length() == 215) {
                    val bits = IntArray(215)
                    var valid = true
                    for (index in 0 until 215) {
                        val item = value.opt(index)
                        if (item !is Number || item.toInt() !in 0..1) {
                            valid = false
                            break
                        }
                        bits[index] = item.toInt()
                    }
                    if (valid) {
                        output += bits
                        return
                    }
                }
                for (index in 0 until value.length()) {
                    collectBinary215Vectors(value.opt(index), output)
                }
            }
        }
    }

    private fun toJsonVector(vector: FloatArray): JSONArray =
        JSONArray().also { json -> vector.forEach { json.put(it.toInt()) } }

    private fun toJsonVector(vector: IntArray): JSONArray =
        JSONArray().also { json -> vector.forEach { json.put(it) } }

    private fun vectorsEqual(vector: FloatArray, reference: IntArray): Boolean =
        vector.size == reference.size && vector.indices.all { vector[it].toInt() == reference[it] }
}
