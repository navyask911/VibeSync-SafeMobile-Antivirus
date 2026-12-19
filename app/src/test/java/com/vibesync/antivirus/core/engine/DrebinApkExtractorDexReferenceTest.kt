package com.vibesync.antivirus.core.engine

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.zip.ZipFile
import org.json.JSONObject
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.ReferenceType
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.TypeReference
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test

/**
 * JVM-only, opt-in diagnostics for the three private A42 APK fixtures.
 *
 * Set SAFEMOBILE_A42_SAMPLE_DIR to a directory containing b0000.apk, b0003.apk,
 * and b0018.apk. The test never installs or executes an APK, never calls the
 * Android scanner, and skips when the private corpus is not staged.
 */
class DrebinApkExtractorDexReferenceTest {
    @Test
    fun completeDexReferenceDescriptorsMapToTheirContractSlots() {
        val schema = List(DrebinFeatureContract.COUNT) { "unused_feature_$it" }.toMutableList().apply {
            this[4] = "ServiceConnection"
            this[16] = "Context.registerReceiver"
            this[18] = "Context.unregisterReceiver"
            this[28] = "android.content.pm.PackageInfo"
            this[33] = "SecretKey"
            this[180] = "findClass"
        }
        val observed = DrebinFeatureContract.Observed(
            permissions = emptySet(),
            actions = emptySet(),
            classes = setOf(
                "Landroid/content/ServiceConnection;",
                "Landroid/content/pm/PackageInfo;",
                "Ljavax/crypto/SecretKey;"
            ),
            calls = setOf("Ldalvik/system/DexClassLoader;" to "findClass"),
            callbacks = emptySet(),
            literals = emptySet()
        )

        val vector = DrebinFeatureContract.vector(schema, observed)
        assertTrue(vector[4] == 1f)
        assertTrue(vector[28] == 1f)
        assertTrue(vector[33] == 1f)
        assertTrue(vector[180] == 1f)
        assertTrue(vector[16] == 0f)
        assertTrue(vector[18] == 0f)
    }

    @Test
    fun localA42SamplesReportDexAndInvokeTraversalCounters() {
        val sampleRoot = A48LocalDexDiagnostics.sampleRootOrNull()
        Assume.assumeTrue(
            "Set SAFEMOBILE_A42_SAMPLE_DIR to run the private APK diagnostics.",
            sampleRoot != null
        )
        val root = requireNotNull(sampleRoot)
        val schema = A48LocalDexDiagnostics.loadSchemaOrNull()
        Assume.assumeTrue(
            "The generated app/src/main/assets/feature_schema.json is required.",
            schema != null
        )

        for (sampleId in listOf("b0000", "b0003", "b0018")) {
            val apk = root.resolve("$sampleId.apk")
            assertTrue("Missing private A42 sample: $apk", Files.isRegularFile(apk))
            val result = A48LocalDexDiagnostics.collect(listOf(apk.toFile()), requireNotNull(schema))
            println(result.toDiagnosticLine("fdroid-$sampleId"))
            assertTrue("No DEX entries read from $sampleId", result.dexCount > 0)
            assertTrue("No DEX method_ids read from $sampleId", result.methodReferenceCount > 0)
            assertTrue("No DEX type_ids read from $sampleId", result.typeReferenceCount > 0)
        }
    }
}

/** Shared with DrebinFeatureContractTest so b0003 zero-slot assertions use the APK itself. */
internal object A48LocalDexDiagnostics {
    private const val MAX_APK_BYTES = 512L * 1024L * 1024L
    private const val MAX_ENTRIES_PER_APK = 1_800
    private const val MAX_TOTAL_ENTRIES = 12_000
    private const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
    private const val MAX_SINGLE_DEX_BYTES = 4 * 1024 * 1024
    private const val MAX_TOTAL_DEX_BYTES = 12 * 1024 * 1024
    private const val MAX_DEX_FILES = 30
    private const val MAX_STRING_REFERENCES = 300_000
    private const val MAX_TYPE_REFERENCES = 150_000
    private const val MAX_METHOD_REFERENCES = 150_000
    private const val MAX_DEFINED_METHODS = 150_000
    private const val MAX_INSTRUCTIONS = 1_500_000
    private const val TIME_BUDGET_NANOS = 15_000_000_000L
    private val dexEntry = Regex("classes[0-9]*\\.dex")

    data class Result(
        val baselineVector: FloatArray,
        val extendedVector: FloatArray,
        val dexCount: Int,
        val typeReferenceCount: Int,
        val methodReferenceCount: Int,
        val definedClassCount: Int,
        val definedMethodCount: Int,
        val implementedMethodCount: Int,
        val instructionCount: Int,
        val invokeOpcodeCount: Int,
        val invokeReferenceInstructionCount: Int,
        val invokeMethodReferenceCount: Int
    ) {
        fun toDiagnosticLine(sampleId: String): String =
            "A48_DIAG sample=$sampleId dex=$dexCount type_ids=$typeReferenceCount " +
                "method_ids=$methodReferenceCount defined_classes=$definedClassCount " +
                "defined_methods=$definedMethodCount implemented_methods=$implementedMethodCount " +
                "instructions=$instructionCount invoke_opcodes=$invokeOpcodeCount " +
                "invoke_reference_instructions=$invokeReferenceInstructionCount " +
                "invoke_method_references=$invokeMethodReferenceCount " +
                "invoked_method_count=$invokeMethodReferenceCount " +
                "slots_baseline={4:" + baselineVector[4].toInt() + ",28:" + baselineVector[28].toInt() +
                ",33:" + baselineVector[33].toInt() + ",180:" + baselineVector[180].toInt() + "} " +
                "slots_extended={4:" + extendedVector[4].toInt() + ",28:" + extendedVector[28].toInt() +
                ",33:" + extendedVector[33].toInt() + ",180:" + extendedVector[180].toInt() + "}"
    }

    fun sampleRootOrNull(): Path? {
        val value = System.getenv("SAFEMOBILE_A42_SAMPLE_DIR")?.trim().orEmpty()
        if (value.isEmpty()) return null
        val root = Paths.get(value).toAbsolutePath().normalize()
        return root.takeIf { Files.isDirectory(it) }
    }

    fun loadSchemaOrNull(): List<String>? {
        val root = findProjectRoot(Paths.get(System.getProperty("user.dir"))) ?: return null
        val path = root.resolve("app/src/main/assets/feature_schema.json")
        if (!Files.isRegularFile(path)) return null
        val bytes = Files.readAllBytes(path)
        require(bytes.size in 100..32_768) { "Invalid feature_schema.json size: ${bytes.size}" }
        val json = JSONObject(String(bytes, Charsets.UTF_8))
        require(json.length() == DrebinFeatureContract.COUNT) {
            "feature_schema.json must contain exactly ${DrebinFeatureContract.COUNT} entries."
        }
        return List(DrebinFeatureContract.COUNT) { index ->
            json.getString(index.toString()).also {
                require(it.isNotBlank()) { "Blank feature schema entry at index $index." }
            }
        }.also {
            require(it.distinct().size == DrebinFeatureContract.COUNT) {
                "feature_schema.json contains duplicate feature names."
            }
        }
    }

    fun readSampleOrNull(sampleId: String): Result? {
        val root = sampleRootOrNull() ?: return null
        val schema = loadSchemaOrNull() ?: return null
        val apk = root.resolve("$sampleId.apk")
        if (!Files.isRegularFile(apk)) return null
        return collect(listOf(apk.toFile()), schema)
    }

    /**
     * Aggregates all DEX entries from every supplied APK component. Passing a base
     * APK plus split APK files follows the same component-set shape as production.
     */
    fun collect(apks: List<File>, schema: List<String>): Result {
        require(apks.isNotEmpty()) { "At least one APK component is required." }
        require(schema.size == DrebinFeatureContract.COUNT &&
            schema.distinct().size == DrebinFeatureContract.COUNT
        ) { "A canonical 215-feature schema is required." }

        val components = apks.distinctBy { it.absolutePath }
        require(components.size <= 129) { "APK component count exceeds the production bound." }
        var totalApkBytes = 0L
        components.forEach { apk ->
            require(apk.isFile && apk.canRead() && apk.length() in 1L..MAX_APK_BYTES) {
                "Unreadable or oversized APK component: ${apk.name}"
            }
            require(totalApkBytes <= MAX_APK_BYTES - apk.length()) {
                "Aggregate APK size exceeds the production bound."
            }
            totalApkBytes += apk.length()
        }

        val started = System.nanoTime()
        fun heartbeat() {
            check(System.nanoTime() - started <= TIME_BUDGET_NANOS) {
                "A48 local diagnostic exceeded its 15-second time budget."
            }
        }

        val permissions = mutableSetOf<String>()
        val actions = mutableSetOf<String>()
        val baselineClasses = mutableSetOf<String>()
        val extendedClasses = mutableSetOf<String>()
        val callbacks = mutableSetOf<String>()
        val literals = mutableSetOf<String>()
        val baselineCalls = mutableSetOf<Pair<String, String>>()
        val extendedCalls = mutableSetOf<Pair<String, String>>()

        var totalEntries = 0
        var dexCount = 0
        var totalDexBytes = 0L
        var stringReferenceCount = 0
        var typeReferenceCount = 0
        var methodReferenceCount = 0
        var definedClassCount = 0
        var definedMethodCount = 0
        var implementedMethodCount = 0
        var instructionCount = 0
        var invokeOpcodeCount = 0
        var invokeReferenceInstructionCount = 0
        var invokeMethodReferenceCount = 0

        for (apk in components) {
            heartbeat()
            ZipFile(apk).use { archive ->
                require(archive.size() <= MAX_ENTRIES_PER_APK) {
                    "ZIP entry limit exceeded in ${apk.name}: ${archive.size()}."
                }
                totalEntries += archive.size()
                require(totalEntries <= MAX_TOTAL_ENTRIES) { "Aggregate ZIP entry limit exceeded." }

                val manifestEntry = archive.getEntry("AndroidManifest.xml")
                    ?: error("AndroidManifest.xml missing from ${apk.name}.")
                require(manifestEntry.size in 8L..MAX_MANIFEST_BYTES.toLong()) {
                    "Manifest entry size is outside bounds in ${apk.name}."
                }
                val manifestBytes = archive.getInputStream(manifestEntry).use {
                    readBounded(it, MAX_MANIFEST_BYTES)
                }
                require(manifestBytes.size.toLong() == manifestEntry.size) {
                    "Manifest length mismatch in ${apk.name}."
                }
                val manifest = requireNotNull(BinaryAndroidManifest.parse(manifestBytes)) {
                    "Could not parse the binary manifest in ${apk.name}."
                }
                permissions.addAll(manifest.permissions)
                actions.addAll(manifest.actions)
                baselineClasses.addAll(manifest.components)
                extendedClasses.addAll(manifest.components)

                val entries = archive.entries()
                while (entries.hasMoreElements()) {
                    heartbeat()
                    val entry = entries.nextElement()
                    if (!dexEntry.matches(entry.name)) continue
                    require(entry.size in 64L..MAX_SINGLE_DEX_BYTES.toLong()) {
                        "DEX entry size outside bounds: ${apk.name}/${entry.name}."
                    }
                    require(entry.size <= MAX_TOTAL_DEX_BYTES - totalDexBytes) {
                        "Aggregate DEX byte limit exceeded."
                    }
                    val dexBytes = archive.getInputStream(entry).use {
                        readBounded(it, MAX_SINGLE_DEX_BYTES)
                    }
                    require(dexBytes.size.toLong() == entry.size && dexBytes.size >= 64) {
                        "DEX entry length mismatch: ${apk.name}/${entry.name}."
                    }
                    totalDexBytes += dexBytes.size
                    dexCount++
                    require(dexCount <= MAX_DEX_FILES) { "DEX count limit exceeded." }
                    val dex = DexBackedDexFile(Opcodes.getDefault(), dexBytes)

                    for (reference in dex.stringReferences) {
                        if (++stringReferenceCount > MAX_STRING_REFERENCES) {
                            error("DEX string-reference limit exceeded.")
                        }
                        literals.add(reference.string)
                        if (stringReferenceCount % 1_024 == 0) heartbeat()
                    }

                    for (reference in dex.getReferences(ReferenceType.TYPE)) {
                        val type = (reference as? TypeReference)?.type ?: continue
                        if (++typeReferenceCount > MAX_TYPE_REFERENCES) {
                            error("DEX type-reference limit exceeded.")
                        }
                        extendedClasses.add(type)
                        if (typeReferenceCount % 1_024 == 0) heartbeat()
                    }

                    for (reference in dex.getReferences(ReferenceType.METHOD)) {
                        val method = reference as? MethodReference ?: continue
                        if (++methodReferenceCount > MAX_METHOD_REFERENCES) {
                            error("DEX method-reference limit exceeded.")
                        }
                        val pair = method.definingClass to method.name
                        extendedCalls.add(pair)
                        extendedClasses.add(method.definingClass)
                        if (methodReferenceCount % 1_024 == 0) heartbeat()
                    }

                    for (defined in dex.classes) {
                        definedClassCount++
                        baselineClasses.add(defined.type)
                        extendedClasses.add(defined.type)
                        if (definedClassCount % 256 == 0) heartbeat()
                        for (method in defined.methods) {
                            if (++definedMethodCount > MAX_DEFINED_METHODS) {
                                error("DEX defined-method limit exceeded.")
                            }
                            if (method.name == "onBind" || method.name == "onServiceConnected") {
                                callbacks.add(method.name)
                            }
                            val implementation = method.implementation ?: continue
                            implementedMethodCount++
                            for (instruction in implementation.instructions) {
                                if (++instructionCount > MAX_INSTRUCTIONS) {
                                    error("DEX instruction limit exceeded.")
                                }
                                if (instructionCount % 4_096 == 0) heartbeat()
                                if (!instruction.opcode.name.startsWith("INVOKE_")) continue
                                invokeOpcodeCount++
                                if (instruction !is ReferenceInstruction) continue
                                invokeReferenceInstructionCount++
                                val invoked = instruction.reference as? MethodReference ?: continue
                                invokeMethodReferenceCount++
                                val pair = invoked.definingClass to invoked.name
                                baselineCalls.add(pair)
                                extendedCalls.add(pair)
                                baselineClasses.add(invoked.definingClass)
                                extendedClasses.add(invoked.definingClass)
                            }
                        }
                    }
                }
            }
        }

        require(dexCount > 0) { "No classes*.dex entries found in the supplied APK component set." }
        heartbeat()
        val baseline = DrebinFeatureContract.vector(
            schema,
            DrebinFeatureContract.Observed(
                permissions, actions, baselineClasses, baselineCalls, callbacks, literals
            )
        )
        val extended = DrebinFeatureContract.vector(
            schema,
            DrebinFeatureContract.Observed(
                permissions, actions, extendedClasses, extendedCalls, callbacks, literals
            )
        )
        return Result(
            baselineVector = baseline,
            extendedVector = extended,
            dexCount = dexCount,
            typeReferenceCount = typeReferenceCount,
            methodReferenceCount = methodReferenceCount,
            definedClassCount = definedClassCount,
            definedMethodCount = definedMethodCount,
            implementedMethodCount = implementedMethodCount,
            instructionCount = instructionCount,
            invokeOpcodeCount = invokeOpcodeCount,
            invokeReferenceInstructionCount = invokeReferenceInstructionCount,
            invokeMethodReferenceCount = invokeMethodReferenceCount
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
                "ZIP member exceeded its configured read bound."
            }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private fun findProjectRoot(start: Path): Path? {
        var current: Path? = start.toAbsolutePath().normalize()
        while (current != null) {
            if (Files.isRegularFile(current.resolve("settings.gradle.kts")) &&
                Files.isRegularFile(current.resolve("app/build.gradle.kts"))
            ) return current
            current = current.parent
        }
        return null
    }
}
