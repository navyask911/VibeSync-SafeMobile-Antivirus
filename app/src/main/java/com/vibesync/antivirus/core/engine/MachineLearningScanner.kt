package com.vibesync.antivirus.core.engine

import android.content.Context
import android.content.pm.PackageInfo
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import com.vibesync.antivirus.engine.ml.TfliteInferenceEngine

internal fun resolveDrebinApkComponents(info: PackageInfo?): List<File>? {
    return try {
        val applicationInfo = info?.applicationInfo ?: return null
        val basePath = applicationInfo.sourceDir?.takeIf { it.isNotBlank() } ?: return null
        val splitPaths = applicationInfo.splitSourceDirs.orEmpty()
        if (splitPaths.any { it.isBlank() }) return null
        (listOf(File(basePath)) + splitPaths.map(::File))
            .distinctBy { it.absolutePath }
    } catch (_: Exception) {
        null
    }
}

internal data class MachineLearningModelFlags(
    val trained: Boolean,
    val validated: Boolean,
    val productionReady: Boolean,
    val dummyUntrained: Boolean,
    val status: String
)

/** Pure lifecycle policy: artifact integrity never upgrades readiness metadata. */
internal fun resolveMachineLearningAvailability(
    flags: MachineLearningModelFlags
): MachineLearningScanner.Availability {
    if (!flags.trained || flags.dummyUntrained) {
        return MachineLearningScanner.Availability.UNAVAILABLE
    }
    return when {
        flags.status == "research_candidate" &&
            !flags.validated && !flags.productionReady ->
            MachineLearningScanner.Availability.RESEARCH_CANDIDATE

        flags.status == "validated_advisory" &&
            flags.validated && !flags.productionReady ->
            MachineLearningScanner.Availability.VALIDATED_ADVISORY

        flags.status == "active" &&
            flags.validated && flags.productionReady ->
            MachineLearningScanner.Availability.PRODUCTION

        else -> MachineLearningScanner.Availability.UNAVAILABLE
    }
}

/**
 * Single owner of lifecycle metadata, asset verification, feature extraction and inference.
 * Normal protection scans accept only validated-advisory or production states.
 */
class MachineLearningScanner(context: Context) {
    enum class Availability(val supportsProtectionScoring: Boolean) {
        UNAVAILABLE(false),
        RESEARCH_CANDIDATE(false),
        VALIDATED_ADVISORY(true),
        PRODUCTION(true)
    }

    data class Prediction(val probability: Float, val availability: Availability)

    private val app = context.applicationContext
    private val inferenceEngine by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        TfliteInferenceEngine(app)
    }

    /** Verify metadata and both pinned assets for the one explicit lifecycle state. */
    suspend fun availability(): Availability = withContext(Dispatchers.IO) {
        val declared = declaredAvailability()
        if (declared == Availability.UNAVAILABLE) return@withContext Availability.UNAVAILABLE
        try {
            val schemaIndex = DrebinFeatureContract.loadSchemaIndex(app.assets)
                ?: return@withContext Availability.UNAVAILABLE
            if (validatedModelBytes(schemaIndex, declared) == null) {
                Availability.UNAVAILABLE
            } else {
                declared
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            Availability.UNAVAILABLE
        } catch (_: LinkageError) {
            Availability.UNAVAILABLE
        }
    }

    suspend fun isResearchCandidateAvailable(): Boolean =
        availability() == Availability.RESEARCH_CANDIDATE

    /** Validated advisory does not require MODEL_PRODUCTION_READY=true. */
    suspend fun isValidatedAdvisoryAvailable(): Boolean =
        availability() == Availability.VALIDATED_ADVISORY

    suspend fun isProductionAvailable(): Boolean =
        availability() == Availability.PRODUCTION

    /** Compatibility alias; explicit production readiness is the old isAvailable contract. */
    @Deprecated("Use isProductionAvailable() or availability()")
    suspend fun isAvailable(): Boolean = isProductionAvailable()

    internal suspend fun extractFeatureVector(apk: File): DrebinApkExtractor.Outcome =
        extractFeatureVector(listOf(apk))

    internal suspend fun extractFeatureVector(apks: List<File>): DrebinApkExtractor.Outcome {
        val schemaIndex = DrebinFeatureContract.loadSchemaIndex(app.assets)
            ?: return DrebinApkExtractor.Outcome.Unscannable(DrebinApkExtractor.Reason.SCHEMA_INVALID)
        return DrebinApkExtractor.extract(apks, schemaIndex)
    }

    /** Controlled research path; this score is never accepted by PackageScanner. */
    internal suspend fun scanResearchCandidate(apk: File): Prediction? =
        score(listOf(apk), setOf(Availability.RESEARCH_CANDIDATE))

    internal suspend fun scanResearchCandidate(apks: List<File>): Prediction? =
        score(apks, setOf(Availability.RESEARCH_CANDIDATE))

    /** The only normal protection-scoring entry point. */
    suspend fun scanForProtection(apks: List<File>): Prediction? =
        score(apks, setOf(Availability.VALIDATED_ADVISORY, Availability.PRODUCTION))

    suspend fun scan(apk: File, info: PackageInfo?): Prediction? {
        val components = resolveDrebinApkComponents(info) ?: run {
            Log.i("MachineLearningScanner", "ml_skip reason=INSTALLED_COMPONENT_METADATA_UNAVAILABLE")
            return null
        }
        if (components.first().absolutePath != apk.absolutePath) {
            Log.i("MachineLearningScanner", "ml_skip reason=BASE_APK_PATH_MISMATCH")
            return null
        }
        return scanForProtection(components)
    }

    private suspend fun score(
        apkComponents: List<File>,
        acceptedStates: Set<Availability>
    ): Prediction? {
        val attempt = withTimeoutOrNull(TOTAL_TIMEOUT_MS) {
            withContext(Dispatchers.IO) {
                try {
                    val state = availability()
                    if (state !in acceptedStates) {
                        Log.i(
                            "MachineLearningScanner",
                            "ml_skip reason=MODEL_NOT_ELIGIBLE_FOR_REQUEST state=\${state.name}"
                        )
                        return@withContext null
                    }

                    val extraction = extractFeatureVector(apkComponents)
                    if (extraction is DrebinApkExtractor.Outcome.Unscannable) {
                        Log.i(
                            "MachineLearningScanner",
                            "ml_skip reason=\${extraction.reason.name} componentCount=\${apkComponents.size}"
                        )
                        return@withContext null
                    }

                    val probability = inferenceEngine.runInference(extraction) ?: return@withContext null
                    if (!probability.isFinite() || probability !in 0.0f..1.0f) {
                        Log.i("MachineLearningScanner", "ml_skip reason=MODEL_OUTPUT_INVALID")
                        return@withContext null
                    }
                    Prediction(probability, state)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    null
                } catch (_: LinkageError) {
                    null
                }
            }
        }
        if (attempt == null) {
            Log.i("MachineLearningScanner", "ml_skip reason=SCANNER_TIMEOUT timeoutMs=\${TOTAL_TIMEOUT_MS}")
        }
        return attempt
    }

    private fun declaredAvailability(): Availability = resolveMachineLearningAvailability(
        MachineLearningModelFlags(
            trained = MODEL_TRAINED,
            validated = MODEL_VALIDATED,
            productionReady = MODEL_PRODUCTION_READY,
            dummyUntrained = MODEL_DUMMY_UNTRAINED,
            status = MODEL_STATUS
        )
    )

    /** SHA/schema/tensor compatibility is integrity evidence, not model validation. */
    private fun validatedModelBytes(
        schemaIndex: Map<String, Int>,
        requiredAvailability: Availability
    ): ByteArray? {
        if (declaredAvailability() != requiredAvailability ||
            schemaIndex.size != FEATURE_COUNT ||
            schemaIndex.values.toSet() != (0 until FEATURE_COUNT).toSet()
        ) return null

        val schemaBytes = app.assets.open(SCHEMA_ASSET_NAME).use { input ->
            input.readBytes().takeIf { it.size in 100..MAX_SCHEMA_BYTES } ?: return null
        }
        val schemaDigest = MessageDigest.getInstance("SHA-256").digest(schemaBytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        if (schemaDigest != APPROVED_SCHEMA_SHA256) return null

        val bytes = app.assets.open(MODEL_ASSET_NAME).use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                if (output.size().toLong() + count > MAX_BYTES) return null
                output.write(buffer, 0, count)
            }
            output.toByteArray()
        }
        if (bytes.size != APPROVED_MODEL_SIZE ||
            String(bytes, 4, 4, Charsets.US_ASCII) != "TFL3"
        ) return null
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return bytes.takeIf { digest == APPROVED_MODEL_SHA256 }
    }

    companion object {
        private const val MAX_BYTES = 20 * 1024 * 1024
        private const val MAX_SCHEMA_BYTES = 32 * 1024
        private const val TOTAL_TIMEOUT_MS = 15_000L
        private const val MODEL_ASSET_NAME = "model.tflite"
        private const val SCHEMA_ASSET_NAME = "feature_schema.json"
        private const val APPROVED_MODEL_SIZE = 18_584
        private const val FEATURE_COUNT = 215
        private const val APPROVED_MODEL_SHA256 =
            "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061"
        private const val APPROVED_SCHEMA_SHA256 =
            "ffb386be14adf8c0af1bb96032e5485fcc8fd5b401a24488c5896e2d5ea425ac"

        // These remain unchanged until a separately reviewed advisory-approved model is selected.
        private const val MODEL_STATUS = "research_candidate"
        private const val MODEL_TRAINED = true
        private const val MODEL_VALIDATED = false
        private const val MODEL_PRODUCTION_READY = false
        private const val MODEL_DUMMY_UNTRAINED = false

        const val THRESHOLD = 0.5f // Publisher metadata; verdict thresholds belong to ThreatEnsembleEvaluator.
    }
}
