package com.vibesync.antivirus.core.engine

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.zip.ZipFile
import org.json.JSONArray
import org.json.JSONObject
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.ReferenceType
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.TypeReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test

/**
 * Instrumentation-free, local-only A42 diagnostic.
 *
 * The collector intentionally re-implements the input observation pass using
 * java.util.zip and dexlib2. It never calls DrebinApkExtractor, Android APIs,
 * SystemClock, or any scanner/verdict path.
 */
class DebugDrebinExtendedExtractorJvmTest {
    @Test
    fun runExtendedDiagnosticOnLocalSamples() {
        val sampleRootValue = System.getenv("SAFEMOBILE_A42_SAMPLE_DIR")?.trim()
        Assume.assumeTrue(
            "Set SAFEMOBILE_A42_SAMPLE_DIR to run the private local APK diagnostic.",
            !sampleRootValue.isNullOrBlank()
        )

        val projectRoot = findProjectRoot(Paths.get(System.getProperty("user.dir")))
        val sampleRoot = Paths.get(requireNotNull(sampleRootValue)).toAbsolutePath().normalize()
        require(Files.isDirectory(sampleRoot)) {
            "SAFEMOBILE_A42_SAMPLE_DIR is not a directory: $sampleRoot"
        }

        // downloadMlAssets creates this ignored local asset and verifies its pinned SHA-256.
        val schemaPath = projectRoot.resolve("app/src/main/assets/feature_schema.json")
        val schema = readSchema(schemaPath)

        val sampleFiles = listOf(
            Sample("fdroid-b0000", "b0000.apk"),
            Sample("fdroid-b0003", "b0003.apk"),
            Sample("fdroid-b0018", "b0018.apk")
        )
        val missing = sampleFiles.map { sampleRoot.resolve(it.fileName) }
            .filterNot { Files.isRegularFile(it) }
        require(missing.isEmpty()) {
            "Missing expected A42 sample APK(s): " + missing.joinToString()
        }

        val referencePathValue = System.getenv("SAFEMOBILE_A42_REFERENCE_JSONL")?.trim()
        val referencePathCandidate = referencePathValue
            ?.takeIf { it.isNotEmpty() }
            ?.let { Paths.get(it).toAbsolutePath().normalize() }
        val referencePath = referencePathCandidate?.takeIf { Files.isRegularFile(it) }
        val referenceVectors = referencePath?.let { readReferenceVectors(it) }.orEmpty()

        val report = JSONObject()
            .put("diagnostic", "A42 JVM-only DEX method_ids/type_ids comparison; diagnostic only")
            .put("schema_file", "app/src/main/assets/feature_schema.json")
            .put("reference_file_available", referencePath != null)
            .put(
                "reference_file_name",
                referencePath?.fileName?.toString() ?: JSONObject.NULL
            )
            .put(
                "expected_sample_apk_names",
                JSONArray().also { array -> sampleFiles.forEach { array.put(it.fileName) } }
            )

        val results = JSONArray()
        for (sample in sampleFiles) {
            val apk = sampleRoot.resolve(sample.fileName).toFile()
            val extracted = collectVectors(apk, schema)
            val reference = referenceVectors[sample.sampleId]
            val flipped = extracted.baselineVector.indices.filter { index ->
                extracted.baselineVector[index] == 0f &&
                    extracted.extendedVector[index] == 1f
            }
            val remainingDiffs = reference?.let { expected ->
                extracted.extendedVector.indices.filter { index ->
                    extracted.extendedVector[index].toInt() != expected[index]
                }
            }
            val top20 = JSONArray()
            TOP20_SLOTS.forEach { slot ->
                top20.put(
                    JSONObject()
                        .put("slot", slot)
                        .put("feature", schema[slot])
                        .put("baseline", extracted.baselineVector[slot].toInt())
                        .put("extended", extracted.extendedVector[slot].toInt())
                        .put("reference", reference?.get(slot) ?: JSONObject.NULL)
                        .put(
                            "flipped_0_to_1",
                            extracted.baselineVector[slot] == 0f &&
                                extracted.extendedVector[slot] == 1f
                        )
                )
            }

            val remainingDiffsJson: Any = remainingDiffs?.let { diffs ->
                JSONArray().also { array -> diffs.forEach { array.put(it) } }
            } ?: JSONObject.NULL

            results.put(
                JSONObject()
                    .put("sample_id", sample.sampleId)
                    .put("apk_file", sample.fileName)
                    .put("dex_count", extracted.dexCount)
                    .put("type_reference_count", extracted.typeReferenceCount)
                    .put("method_reference_count", extracted.methodReferenceCount)
                    .put("invoked_method_count", extracted.invokedMethodCount)
                    .put("baseline_vector", toJson(extracted.baselineVector))
                    .put("extended_vector", toJson(extracted.extendedVector))
                    .put("reference_vector", reference?.let { toJson(it) } ?: JSONObject.NULL)
                    .put(
                        "baseline_matches_reference",
                        reference?.let { vectorsEqual(extracted.baselineVector, it) }
                            ?: JSONObject.NULL
                    )
                    .put(
                        "extended_matches_reference",
                        reference?.let { vectorsEqual(extracted.extendedVector, it) }
                            ?: JSONObject.NULL
                    )
                    .put("slots_flipped_0_to_1", toJson(flipped))
                    .put("slots_flipped_0_to_1_count", flipped.size)
                    .put("remaining_diffs", remainingDiffsJson)
                    .put("remaining_diff_count", remainingDiffs?.size ?: JSONObject.NULL)
                    .put("top20_slot_comparison", top20)
            )
            assertEquals("Baseline vector length for ${sample.sampleId}", FEATURE_COUNT, extracted.baselineVector.size)
            assertEquals("Extended vector length for ${sample.sampleId}", FEATURE_COUNT, extracted.extendedVector.size)
        }

        report.put(
            "sample_ids_tested",
            JSONArray().also { array -> sampleFiles.forEach { array.put(it.sampleId) } }
        )
        report.put(
            "reference_vectors_found",
            JSONArray().also { array -> referenceVectors.keys.sorted().forEach { array.put(it) } }
        )
        report.put("results", results)

        val output = projectRoot.resolve("a42-extended-dex-diagnostics.json")
        Files.writeString(output, report.toString(2), Charsets.UTF_8)
        assertTrue("A42 JSON report was not written: $output", Files.isRegularFile(output))
        assertTrue("A42 JSON report is empty: $output", Files.size(output) > 0L)
    }

    private fun readSchema(path: Path): List<String> {
        require(Files.isRegularFile(path)) {
            "feature_schema.json is missing at $path. Run the Gradle task that prepares the pinned ML assets first."
        }
        val bytes = Files.readAllBytes(path)
        require(bytes.size in 100..32_768) { "feature_schema.json size is invalid: ${bytes.size}" }
        val json = JSONObject(String(bytes, Charsets.UTF_8))
        require(json.length() == FEATURE_COUNT) {
            "feature_schema.json must contain exactly $FEATURE_COUNT ordered keys."
        }
        return List(FEATURE_COUNT) { index ->
            json.getString(index.toString()).also { feature ->
                require(feature.isNotBlank()) { "Blank feature schema entry at index $index." }
            }
        }.also { schema ->
            require(schema.distinct().size == FEATURE_COUNT) {
                "feature_schema.json contains duplicate feature names."
            }
        }
    }

    private fun collectVectors(apk: File, schema: List<String>): CollectedVectors {
        require(apk.isFile && apk.canRead() && apk.length() in 1L..MAX_APK_BYTES) {
            "Unreadable or over-size sample APK: ${apk.name}"
        }
        val startedAt = System.nanoTime()
        fun heartbeat() {
            check(System.nanoTime() - startedAt <= TIME_BUDGET_NANOS) {
                "A42 JVM diagnostic exceeded its 15-second budget for ${apk.name}."
            }
        }

        val permissions = mutableSetOf<String>()
        val actions = mutableSetOf<String>()
        val callbacks = mutableSetOf<String>()
        val literals = mutableSetOf<String>()
        val baselineClasses = mutableSetOf<String>()
        val extendedClasses = mutableSetOf<String>()
        val baselineCalls = mutableSetOf<Pair<String, String>>()
        val extendedCalls = mutableSetOf<Pair<String, String>>()

        var dexCount = 0
        var totalDexBytes = 0L
        var stringReferenceCount = 0
        var definedMethodCount = 0
        var instructionCount = 0
        var typeReferenceCount = 0
        var methodReferenceCount = 0
        var invokedMethodCount = 0

        ZipFile(apk).use { archive ->
            require(archive.size() <= MAX_ENTRIES_PER_APK) {
                "ZIP entry limit exceeded in ${apk.name}: ${archive.size()}."
            }
            val manifestEntry = archive.getEntry("AndroidManifest.xml")
                ?: error("AndroidManifest.xml is missing from ${apk.name}.")
            require(manifestEntry.size in 8L..MAX_MANIFEST_BYTES.toLong()) {
                "Manifest size is outside bounds in ${apk.name}: ${manifestEntry.size}."
            }
            val manifestBytes = archive.getInputStream(manifestEntry).use {
                readBounded(it, MAX_MANIFEST_BYTES)
            }
            require(manifestEntry.size == manifestBytes.size.toLong()) {
                "Manifest entry length mismatch in ${apk.name}."
            }
            val manifest = requireNotNull(BinaryAndroidManifest.parse(manifestBytes)) {
                "Could not parse AndroidManifest.xml in ${apk.name}."
            }
            permissions.addAll(manifest.permissions)
            actions.addAll(manifest.actions)
            baselineClasses.addAll(manifest.components)
            extendedClasses.addAll(manifest.components)

            val entries = archive.entries()
            while (entries.hasMoreElements()) {
                heartbeat()
                val entry = entries.nextElement()
                if (!DEX_ENTRY.matches(entry.name)) continue
                require(entry.size in 64L..MAX_SINGLE_DEX_BYTES.toLong()) {
                    "DEX entry size is outside bounds in ${apk.name}: ${entry.name}=${entry.size}."
                }
                require(entry.size <= MAX_TOTAL_DEX_BYTES - totalDexBytes) {
                    "Aggregate DEX byte limit exceeded in ${apk.name}."
                }
                val dexBytes = archive.getInputStream(entry).use {
                    readBounded(it, MAX_SINGLE_DEX_BYTES)
                }
                require(dexBytes.size.toLong() == entry.size && dexBytes.size >= 64) {
                    "DEX entry length is invalid in ${apk.name}: ${entry.name}."
                }
                totalDexBytes += dexBytes.size
                dexCount++
                require(dexCount <= MAX_DEX_FILES) { "DEX count limit exceeded in ${apk.name}." }

                val dex = DexBackedDexFile(Opcodes.getDefault(), dexBytes)

                // Preserve the baseline's complete DEX string-pool observation.
                for (stringReference in dex.stringReferences) {
                    if (++stringReferenceCount > MAX_STRING_REFERENCES) {
                        error("DEX string-reference limit exceeded in ${apk.name}.")
                    }
                    literals.add(stringReference.string)
                    if (stringReferenceCount % 1_024 == 0) heartbeat()
                }

                // Extended-only: all type_ids, including descriptors not used by invoke sites.
                for (reference in dex.getReferences(ReferenceType.TYPE)) {
                    val descriptor = (reference as? TypeReference)?.type ?: continue
                    typeReferenceCount++
                    require(typeReferenceCount <= MAX_TYPE_REFERENCES) {
                        "DEX type-reference limit exceeded in ${apk.name}."
                    }
                    extendedClasses.add(descriptor)
                    if (typeReferenceCount % 1_024 == 0) heartbeat()
                }

                // Extended-only: every method_ids row, even without an INVOKE_* instruction.
                for (reference in dex.getReferences(ReferenceType.METHOD)) {
                    val method = reference as? MethodReference ?: continue
                    methodReferenceCount++
                    require(methodReferenceCount <= MAX_METHOD_REFERENCES) {
                        "DEX method-reference limit exceeded in ${apk.name}."
                    }
                    val pair = method.definingClass to method.name
                    extendedCalls.add(pair)
                    extendedClasses.add(method.definingClass)
                    if (methodReferenceCount % 1_024 == 0) heartbeat()
                }

                // Baseline: defined classes and methods actually observed at INVOKE_* sites.
                for (definedClass in dex.classes) {
                    heartbeat()
                    baselineClasses.add(definedClass.type)
                    extendedClasses.add(definedClass.type)
                    for (method in definedClass.methods) {
                        if (++definedMethodCount > MAX_DEFINED_METHODS) {
                            error("DEX defined-method limit exceeded in ${apk.name}.")
                        }
                        if (method.name == "onBind" || method.name == "onServiceConnected") {
                            callbacks.add(method.name)
                        }
                        val implementation = method.implementation ?: continue
                        for (instruction in implementation.instructions) {
                            if (++instructionCount > MAX_INSTRUCTIONS) {
                                error("DEX instruction limit exceeded in ${apk.name}.")
                            }
                            if (instructionCount % 4_096 == 0) heartbeat()
                            if (instruction.opcode.name.startsWith("INVOKE_") &&
                                instruction is ReferenceInstruction
                            ) {
                                val invoked = instruction.reference as? MethodReference ?: continue
                                val pair = invoked.definingClass to invoked.name
                                baselineCalls.add(pair)
                                extendedCalls.add(pair)
                                baselineClasses.add(invoked.definingClass)
                                extendedClasses.add(invoked.definingClass)
                                invokedMethodCount++
                            }
                        }
                    }
                }
            }
        }

        require(dexCount in 1..MAX_DEX_FILES) { "No valid classes*.dex entries found in ${apk.name}." }
        heartbeat()

        val baselineObserved = DrebinFeatureContract.Observed(
            permissions, actions, baselineClasses, baselineCalls, callbacks, literals
        )
        val extendedObserved = DrebinFeatureContract.Observed(
            permissions, actions, extendedClasses, extendedCalls, callbacks, literals
        )
        return CollectedVectors(
            baselineVector = DrebinFeatureContract.vector(schema, baselineObserved),
            extendedVector = DrebinFeatureContract.vector(schema, extendedObserved),
            dexCount = dexCount,
            typeReferenceCount = typeReferenceCount,
            methodReferenceCount = methodReferenceCount,
            invokedMethodCount = invokedMethodCount
        )
    }

    private fun readReferenceVectors(path: Path): Map<String, IntArray> {
        val candidatesById = mutableMapOf<String, MutableList<IntArray>>()
        Files.newBufferedReader(path, Charsets.UTF_8).useLines { lines ->
            lines.filter { it.isNotBlank() }.forEach { line ->
                val row = JSONObject(line)
                val sampleId = row.optString("sample_id").trim()
                if (sampleId.isEmpty()) return@forEach
                val vectors = mutableListOf<IntArray>()
                collectBinary215Vectors(row, vectors)
                if (vectors.isNotEmpty()) {
                    candidatesById.getOrPut(sampleId) { mutableListOf() }.addAll(vectors)
                }
            }
        }
        return candidatesById.mapNotNull { (sampleId, candidates) ->
            val unique = candidates.distinctBy { it.joinToString(",") }
            if (unique.size == 1) sampleId to unique.single() else null
        }.toMap()
    }

    private fun collectBinary215Vectors(value: Any?, output: MutableList<IntArray>) {
        when (value) {
            is JSONObject -> {
                if (value.length() == FEATURE_COUNT) {
                    val bits = IntArray(FEATURE_COUNT)
                    var valid = true
                    for (index in 0 until FEATURE_COUNT) {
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
                while (keys.hasNext()) collectBinary215Vectors(value.opt(keys.next()), output)
            }
            is JSONArray -> {
                if (value.length() == FEATURE_COUNT) {
                    val bits = IntArray(FEATURE_COUNT)
                    var valid = true
                    for (index in 0 until FEATURE_COUNT) {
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

    private fun findProjectRoot(start: Path): Path {
        var current: Path? = start.toAbsolutePath().normalize()
        while (current != null) {
            if (Files.isRegularFile(current.resolve("settings.gradle.kts")) &&
                Files.isRegularFile(current.resolve("app/build.gradle.kts"))
            ) return current
            current = current.parent
        }
        error("Could not locate repository root from user.dir=$start.")
    }

    private fun readBounded(input: java.io.InputStream, maxBytes: Int): ByteArray {
        val output = ByteArrayOutputStream(minOf(maxBytes, 8_192))
        val buffer = ByteArray(8_192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            require(output.size().toLong() + count <= maxBytes) {
                "ZIP member exceeded its $maxBytes-byte read bound."
            }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private fun toJson(vector: FloatArray): JSONArray =
        JSONArray().also { array -> vector.forEach { array.put(it.toInt()) } }

    private fun toJson(vector: IntArray): JSONArray =
        JSONArray().also { array -> vector.forEach { array.put(it) } }

    private fun toJson(slots: List<Int>): JSONArray =
        JSONArray().also { array -> slots.forEach { array.put(it) } }

    private fun vectorsEqual(vector: FloatArray, expected: IntArray): Boolean =
        vector.size == expected.size &&
            vector.indices.all { vector[it].toInt() == expected[it] }

    private data class Sample(val sampleId: String, val fileName: String)

    private data class CollectedVectors(
        val baselineVector: FloatArray,
        val extendedVector: FloatArray,
        val dexCount: Int,
        val typeReferenceCount: Int,
        val methodReferenceCount: Int,
        val invokedMethodCount: Int
    )

    companion object {
        private const val FEATURE_COUNT = 215
        private const val MAX_APK_BYTES = 512L * 1024L * 1024L
        private const val MAX_ENTRIES_PER_APK = 1_800
        private const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
        private const val MAX_SINGLE_DEX_BYTES = 4 * 1024 * 1024
        private const val MAX_TOTAL_DEX_BYTES = 12L * 1024L * 1024L
        private const val MAX_DEX_FILES = 30
        private const val MAX_STRING_REFERENCES = 300_000
        private const val MAX_TYPE_REFERENCES = 300_000
        private const val MAX_METHOD_REFERENCES = 150_000
        private const val MAX_DEFINED_METHODS = 150_000
        private const val MAX_INSTRUCTIONS = 1_500_000
        private const val TIME_BUDGET_NANOS = 15_000_000_000L
        private val DEX_ENTRY = Regex("classes[0-9]*\\.dex")
        private val TOP20_SLOTS = listOf(
            48, 51, 21, 34, 15, 78, 7, 17, 11, 16,
            46, 5, 54, 8, 18, 9, 35, 57, 58, 23
        )
    }
}
