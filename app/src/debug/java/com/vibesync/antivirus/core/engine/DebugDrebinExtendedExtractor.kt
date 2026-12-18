package com.vibesync.antivirus.core.engine

import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipFile
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.ReferenceType
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.TypeReference

/**
 * Diagnostic-only superset collector for A42. This file lives in src/debug and is
 * excluded from release variants. The normal scanner continues to use the
 * unchanged DrebinApkExtractor path and never calls this object.
 */
internal object DebugDrebinExtendedExtractor {
    data class Result(
        val baselineVector: FloatArray,
        val extendedVector: FloatArray,
        val apkCount: Int,
        val dexCount: Int,
        val typeReferenceCount: Int,
        val methodReferenceCount: Int,
        val invokedMethodCount: Int,
        val observedTypeReferences: Set<String>,
        val observedMethodReferences: Set<Pair<String, String>>
    ) {
        val flippedZeroToOne: List<Int>
            get() = baselineVector.indices.filter {
                baselineVector[it] == 0f && extendedVector[it] == 1f
            }

        val flippedOneToZero: List<Int>
            get() = baselineVector.indices.filter {
                baselineVector[it] == 1f && extendedVector[it] == 0f
            }
    }

    private const val MAX_APK_COUNT = 129
    private const val MAX_APK_BYTES = 512L * 1024L * 1024L
    private const val MAX_ENTRIES_PER_APK = 1_800
    private const val MAX_TOTAL_ENTRIES = 12_000
    private const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
    private const val MAX_SINGLE_DEX_BYTES = 4 * 1024 * 1024
    private const val MAX_TOTAL_DEX_BYTES = 12 * 1024 * 1024
    private const val MAX_DEX_FILES = 30
    private const val MAX_STRING_REFERENCES = 300_000
    private const val MAX_METHOD_REFERENCES = 150_000
    private const val MAX_METHODS = 150_000
    private const val MAX_INSTRUCTIONS = 1_500_000
    private const val TIME_BUDGET_MS = 15_000L
    private val dexEntry = Regex("classes[0-9]*\\.dex")

    /**
     * Computes the unchanged production vector first, then a second vector with
     * all DEX method_ids and type_ids added to the existing observation sets.
     * A production extraction failure is surfaced; no partial diagnostic vector
     * is emitted.
     */
    suspend fun extract(
        apks: List<File>,
        schemaIndex: Map<String, Int>
    ): Result {
        val baseline = when (val outcome = DrebinApkExtractor.extract(apks, schemaIndex)) {
            is DrebinApkExtractor.Outcome.Features -> outcome
            is DrebinApkExtractor.Outcome.Unscannable ->
                throw IllegalStateException(
                    "Baseline extraction was unscannable: ${outcome.reason} ${outcome.detail.orEmpty()}"
                )
        }

        val observations = collectAllDexReferences(apks)
        val extended = DrebinFeatureContract.vector(schemaIndex, observations.observed)
        return Result(
            baselineVector = baseline.vector,
            extendedVector = extended,
            apkCount = observations.apkCount,
            dexCount = observations.dexCount,
            typeReferenceCount = observations.typeReferenceCount,
            methodReferenceCount = observations.methodReferenceCount,
            invokedMethodCount = observations.invokedMethodCount,
            observedTypeReferences = observations.typeReferences,
            observedMethodReferences = observations.methodReferences
        )
    }

    private data class Collection(
        val observed: DrebinFeatureContract.Observed,
        val apkCount: Int,
        val dexCount: Int,
        val typeReferenceCount: Int,
        val methodReferenceCount: Int,
        val invokedMethodCount: Int,
        val typeReferences: Set<String>,
        val methodReferences: Set<Pair<String, String>>
    )

    /**
     * Reads DEX method_ids and type_ids explicitly via dexlib2 ReferenceType.
     * The old INVOKE_* scan and defined-class scan are retained as well.
     */
    private suspend fun collectAllDexReferences(apks: List<File>): Collection {
        val components = apks.distinctBy { it.absolutePath }
        require(components.isNotEmpty() && components.size <= MAX_APK_COUNT) {
            "APK component count is outside diagnostic bounds."
        }

        val start = SystemClock.elapsedRealtime()
        fun heartbeat() {
            check(SystemClock.elapsedRealtime() - start <= TIME_BUDGET_MS) {
                "A42 diagnostic exceeded its time budget."
            }
        }

        val permissions = mutableSetOf<String>()
        val actions = mutableSetOf<String>()
        val classes = mutableSetOf<String>()
        val calls = mutableSetOf<Pair<String, String>>()
        val callbacks = mutableSetOf<String>()
        val literals = mutableSetOf<String>()
        val typeReferences = mutableSetOf<String>()
        val methodReferences = mutableSetOf<Pair<String, String>>()
        var dexCount = 0
        var totalDexBytes = 0L
        var totalEntries = 0
        var stringReferenceCount = 0
        var typeReferenceCount = 0
        var methodReferenceCount = 0
        var invokedMethodCount = 0
        var definedMethodCount = 0
        var instructionCount = 0
        var totalApkBytes = 0L

        for (apk in components) {
            heartbeat()
            require(apk.isFile && apk.canRead() && apk.length() in 1..MAX_APK_BYTES) {
                "A42 diagnostic encountered an unreadable or over-size APK."
            }
            totalApkBytes += apk.length()
            require(totalApkBytes <= MAX_APK_BYTES) { "A42 APK-set size limit exceeded." }

            ZipFile(apk).use { archive ->
                require(archive.size() <= MAX_ENTRIES_PER_APK) {
                    "A42 per-APK ZIP entry limit exceeded."
                }
                totalEntries += archive.size()
                require(totalEntries <= MAX_TOTAL_ENTRIES) {
                    "A42 aggregate ZIP entry limit exceeded."
                }

                val manifest = archive.getEntry("AndroidManifest.xml")
                    ?: error("A42 diagnostic found an APK without AndroidManifest.xml.")
                require(manifest.size in 8..MAX_MANIFEST_BYTES.toLong()) {
                    "A42 diagnostic manifest size is outside bounds."
                }
                val manifestBytes = archive.getInputStream(manifest).use {
                    readBounded(it, MAX_MANIFEST_BYTES)
                }
                require(manifestBytes.size.toLong() == manifest.size) {
                    "A42 diagnostic manifest length mismatch."
                }
                val parsed = BinaryAndroidManifest.parse(manifestBytes)
                    ?: error("A42 diagnostic could not parse AndroidManifest.xml.")
                permissions.addAll(parsed.permissions)
                actions.addAll(parsed.actions)
                classes.addAll(parsed.components)

                val entries = archive.entries()
                while (entries.hasMoreElements()) {
                    heartbeat()
                    val entry = entries.nextElement()
                    if (!dexEntry.matches(entry.name)) continue
                    require(entry.size in 64..MAX_SINGLE_DEX_BYTES.toLong()) {
                        "A42 diagnostic DEX entry is outside bounds."
                    }
                    require(entry.size <= MAX_TOTAL_DEX_BYTES - totalDexBytes) {
                        "A42 diagnostic aggregate DEX byte limit exceeded."
                    }
                    val dexBytes = archive.getInputStream(entry).use {
                        readBounded(it, MAX_SINGLE_DEX_BYTES)
                    }
                    require(dexBytes.size.toLong() == entry.size && dexBytes.size >= 64) {
                        "A42 diagnostic DEX entry length mismatch."
                    }
                    totalDexBytes += dexBytes.size
                    dexCount++
                    require(dexCount <= MAX_DEX_FILES) { "A42 diagnostic DEX count limit exceeded." }

                    val dex = DexBackedDexFile(Opcodes.getDefault(), dexBytes)

                    for (reference in dex.stringReferences) {
                        stringReferenceCount++
                        require(stringReferenceCount <= MAX_STRING_REFERENCES) {
                            "A42 diagnostic DEX string-reference limit exceeded."
                        }
                        literals.add(reference.string)
                    }

                    // Complete type_ids table, including descriptors not used by invoke sites.
                    for (reference in dex.getReferences(ReferenceType.TYPE)) {
                        val type = (reference as? TypeReference)?.type ?: continue
                        typeReferenceCount++
                        typeReferences.add(type)
                        classes.add(type)
                    }

                    // Complete method_ids table, including non-invoked method references.
                    for (reference in dex.getReferences(ReferenceType.METHOD)) {
                        val method = reference as? MethodReference ?: continue
                        methodReferenceCount++
                        require(methodReferenceCount <= MAX_METHOD_REFERENCES) {
                            "A42 diagnostic DEX method-reference limit exceeded."
                        }
                        val pair = method.definingClass to method.name
                        methodReferences.add(pair)
                        calls.add(pair)
                        classes.add(method.definingClass)
                    }

                    // Keep the original defined-class, callback and INVOKE_* observations.
                    for (defined in dex.classes) {
                        heartbeat()
                        classes.add(defined.type)
                        for (method in defined.methods) {
                            definedMethodCount++
                            require(definedMethodCount <= MAX_METHODS) {
                                "A42 diagnostic DEX defined-method limit exceeded."
                            }
                            if (method.name == "onBind" || method.name == "onServiceConnected") {
                                callbacks.add(method.name)
                            }
                            val implementation = method.implementation ?: continue
                            for (instruction in implementation.instructions) {
                                instructionCount++
                                require(instructionCount <= MAX_INSTRUCTIONS) {
                                    "A42 diagnostic DEX instruction limit exceeded."
                                }
                                if (instruction.opcode.name.startsWith("INVOKE_") &&
                                    instruction is ReferenceInstruction
                                ) {
                                    val invoked = instruction.reference as? MethodReference ?: continue
                                    invokedMethodCount++
                                    val pair = invoked.definingClass to invoked.name
                                    calls.add(pair)
                                    classes.add(invoked.definingClass)
                                }
                            }
                        }
                    }
                }
            }
        }

        require(dexCount > 0) { "A42 diagnostic found no classes*.dex entry." }
        return Collection(
            observed = DrebinFeatureContract.Observed(
                permissions = permissions,
                actions = actions,
                classes = classes,
                calls = calls,
                callbacks = callbacks,
                literals = literals
            ),
            apkCount = components.size,
            dexCount = dexCount,
            typeReferenceCount = typeReferenceCount,
            methodReferenceCount = methodReferenceCount,
            invokedMethodCount = invokedMethodCount,
            typeReferences = typeReferences,
            methodReferences = methodReferences
        )
    }

    private fun readBounded(input: java.io.InputStream, maxBytes: Int): ByteArray {
        val output = ByteArrayOutputStream(minOf(maxBytes, 8_192))
        val buffer = ByteArray(8_192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            require(output.size().toLong() + count <= maxBytes) {
                "A42 diagnostic ZIP member exceeded its read bound."
            }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }
}
