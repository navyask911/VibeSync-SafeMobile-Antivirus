package com.vibesync.antivirus.engine.ml

import android.content.Context
import android.util.Log
import com.vibesync.antivirus.core.engine.DrebinApkExtractor
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.tensorflow.lite.DataType
import org.tensorflow.lite.Interpreter

/**
 * Offline-only Drebin-215 inference. The uncompressed, SHA-256-pinned APK asset is memory-mapped
 * once and one Interpreter is retained for the scanner lifetime. Calls are serialized because
 * TensorFlow Lite Interpreter instances are not safe for concurrent invocation.
 *
 * This class returns a bounded probability only; verdict policy remains in ThreatEnsembleEvaluator.
 */
class TfliteInferenceEngine(context: Context) {
    private val appContext = context.applicationContext
    private val inferenceMutex = Mutex()
    private val initializationLock = Any()

    @Volatile
    private var mappedModel: MappedByteBuffer? = null

    @Volatile
    private var cachedInterpreter: Interpreter? = null

    @Volatile
    private var interpreterInitializationCount = 0

    private sealed interface InferenceAttempt {
        data class Completed(val probability: Float) : InferenceAttempt
        data object Skipped : InferenceAttempt
    }

    internal suspend fun runInference(extraction: DrebinApkExtractor.Outcome): Float? =
        when (extraction) {
            is DrebinApkExtractor.Outcome.Features -> runInference(extraction.vector)
            is DrebinApkExtractor.Outcome.Unscannable -> {
                logSkip("FEATURE_EXTRACTION_${extraction.reason.name}")
                null
            }
        }

    private suspend fun runInference(features: FloatArray): Float? {
        if (features.size != INPUT_FEATURE_COUNT ||
            features.any { !it.isFinite() || (it != 0.0f && it != 1.0f) }
        ) {
            logSkip("FEATURE_VECTOR_INVALID", detail = "featureCount=${features.size}")
            return null
        }

        val attempt = withTimeoutOrNull(INFERENCE_TIMEOUT_MS) {
            withContext(Dispatchers.IO) {
                inferenceMutex.withLock {
                    val interpreter = getOrCreateInterpreter()
                        ?: return@withLock InferenceAttempt.Skipped
                    try {
                        val output = Array(1) { FloatArray(1) }
                        interpreter.run(arrayOf(features), output)
                        val score = output[0][0]
                        if (score.isFinite() && score in 0.0f..1.0f) {
                            InferenceAttempt.Completed(score)
                        } else {
                            logSkip("INFERENCE_OUTPUT_INVALID")
                            InferenceAttempt.Skipped
                        }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: LinkageError) {
                        logSkip("LITERT_RUNTIME_UNAVAILABLE", error)
                        InferenceAttempt.Skipped
                    } catch (error: Exception) {
                        logSkip("INFERENCE_FAILED", error)
                        InferenceAttempt.Skipped
                    }
                }
            }
        }

        return when (attempt) {
            null -> {
                logSkip("INFERENCE_TIMEOUT", detail = "timeoutMs=$INFERENCE_TIMEOUT_MS")
                null
            }
            is InferenceAttempt.Skipped -> null
            is InferenceAttempt.Completed -> {
                Log.i(TAG, "ml_complete engine=LiteRT model=research_candidate probability=${attempt.probability}")
                attempt.probability
            }
        }
    }

    private fun getOrCreateInterpreter(): Interpreter? {
        cachedInterpreter?.let { return it }
        return synchronized(initializationLock) {
            cachedInterpreter?.let { return@synchronized it }
            try {
                val mapping = mapAndVerifyModel() ?: return@synchronized null
                val interpreterBuffer = mapping.duplicate().order(ByteOrder.nativeOrder())
                val created = try {
                    Interpreter(
                        interpreterBuffer,
                        Interpreter.Options().setNumThreads(INTERPRETER_THREADS)
                    )
                } catch (error: LinkageError) {
                    logSkip("LITERT_NATIVE_RUNTIME_UNAVAILABLE", error)
                    return@synchronized null
                } catch (error: Exception) {
                    logSkip("INTERPRETER_CREATE_FAILED", error)
                    return@synchronized null
                }

                try {
                    created.allocateTensors()
                    if (created.inputTensorCount != 1 || created.outputTensorCount != 1) {
                        logSkip(
                            "TENSOR_COUNT_MISMATCH",
                            detail = "inputs=${created.inputTensorCount} outputs=${created.outputTensorCount}"
                        )
                        created.close()
                        return@synchronized null
                    }
                    val input = created.getInputTensor(0)
                    val output = created.getOutputTensor(0)
                    val validTensorContract =
                        input.shape().contentEquals(intArrayOf(1, INPUT_FEATURE_COUNT)) &&
                            output.shape().contentEquals(intArrayOf(1, 1)) &&
                            input.dataType() == DataType.FLOAT32 &&
                            output.dataType() == DataType.FLOAT32
                    if (!validTensorContract) {
                        logSkip(
                            "TENSOR_CONTRACT_MISMATCH",
                            detail = "inputShape=${input.shape().contentToString()} inputType=${input.dataType()} " +
                                "outputShape=${output.shape().contentToString()} outputType=${output.dataType()}"
                        )
                        created.close()
                        return@synchronized null
                    }
                } catch (error: LinkageError) {
                    created.close()
                    logSkip("LITERT_NATIVE_RUNTIME_UNAVAILABLE", error)
                    return@synchronized null
                } catch (error: Exception) {
                    created.close()
                    logSkip("TENSOR_INITIALIZATION_FAILED", error)
                    return@synchronized null
                }

                mappedModel = mapping
                cachedInterpreter = created
                interpreterInitializationCount++
                created
            } catch (error: LinkageError) {
                logSkip("MODEL_INITIALIZATION_LINKAGE_ERROR", error)
                null
            } catch (error: Exception) {
                logSkip("MODEL_INITIALIZATION_FAILED", error)
                null
            }
        }
    }

    /**
     * Gradle keeps .tflite uncompressed so openFd can map it without copying the whole file.
     * The mapped buffer stays strongly referenced as long as the cached Interpreter is alive.
     */
    private fun mapAndVerifyModel(): MappedByteBuffer? {
        val descriptor = try {
            appContext.assets.openFd(MODEL_ASSET_NAME)
        } catch (error: Exception) {
            logSkip("MODEL_ASSET_UNAVAILABLE", error)
            return null
        }

        val mapping = try {
            if (descriptor.length != APPROVED_MODEL_SIZE.toLong()) {
                logSkip("MODEL_ASSET_SIZE_MISMATCH", detail = "bytes=${descriptor.length}")
                return null
            }
            val input = descriptor.createInputStream()
            try {
                input.channel.map(
                    FileChannel.MapMode.READ_ONLY,
                    descriptor.startOffset,
                    descriptor.length
                )
            } finally {
                input.close()
            }
        } catch (error: Exception) {
            logSkip("MODEL_ASSET_READ_FAILED", error)
            return null
        } finally {
            descriptor.close()
        }

        if (mapping.capacity() != APPROVED_MODEL_SIZE ||
            mapping.get(4).toInt().toChar() != 'T' ||
            mapping.get(5).toInt().toChar() != 'F' ||
            mapping.get(6).toInt().toChar() != 'L' ||
            mapping.get(7).toInt().toChar() != '3'
        ) {
            logSkip("MODEL_ASSET_FORMAT_INVALID")
            return null
        }

        val digestInput = mapping.duplicate()
        digestInput.position(0)
        val digest = MessageDigest.getInstance("SHA-256").digestBuffer(digestInput)
        if (digest != APPROVED_MODEL_SHA256) {
            logSkip("MODEL_ASSET_SHA256_MISMATCH")
            return null
        }
        return mapping
    }

    private fun logSkip(reason: String, error: Throwable? = null, detail: String? = null) {
        val diagnostic = buildString {
            append("ml_skip reason=").append(reason)
            detail?.let { append(' ').append(it) }
            error?.let { append(" errorType=").append(it.javaClass.simpleName) }
        }
        Log.w(TAG, diagnostic)
    }

    private fun MessageDigest.digestBuffer(buffer: ByteBuffer): String {
        update(buffer)
        return digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    internal fun isModelMappedForTests(): Boolean = mappedModel != null

    internal fun isInterpreterInitializedForTests(): Boolean = cachedInterpreter != null

    internal fun interpreterInitializationCountForTests(): Int = interpreterInitializationCount

    internal suspend fun closeForTests() = withContext(Dispatchers.IO) {
        inferenceMutex.withLock {
            synchronized(initializationLock) {
                cachedInterpreter?.close()
                cachedInterpreter = null
                mappedModel = null
                interpreterInitializationCount = 0
            }
        }
    }

    companion object {
        const val INPUT_FEATURE_COUNT = 215
        const val MODEL_REPORTED_THRESHOLD = 0.5f

        private const val TAG = "ScanDebug"
        private const val MODEL_ASSET_NAME = "model.tflite"
        private const val APPROVED_MODEL_SIZE = 18_584
        private const val APPROVED_MODEL_SHA256 =
            "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061"
        private const val INFERENCE_TIMEOUT_MS = 5_000L
        private const val INTERPRETER_THREADS = 1
    }
}
