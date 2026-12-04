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

    private data class InferenceAttempt(
        val probability: Float?,
        val skipReason: String? = null,
        val errorType: String? = null
    )

    internal suspend fun runInference(extraction: DrebinApkExtractor.Outcome): Float? =
        when (extraction) {
            is DrebinApkExtractor.Outcome.Features -> runInference(extraction.vector)
            is DrebinApkExtractor.Outcome.Unscannable -> {
                logSkip("FEATURE_EXTRACTION_${extraction.reason.name}", detail = extraction.detail)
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
                        ?: return@withLock InferenceAttempt(null, "MODEL_INITIALIZATION_FAILED")
                    try {
                        val output = Array(1) { FloatArray(1) }
                        interpreter.run(arrayOf(features), output)
                        val probability = output[0][0]
                        if (probability.isFinite() && probability in 0.0f..1.0f) {
                            InferenceAttempt(probability)
                        } else {
                            InferenceAttempt(null, "MODEL_OUTPUT_INVALID")
                        }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        InferenceAttempt(null, "INFERENCE_EXECUTION_FAILED", error.javaClass.simpleName)
                    } catch (error: LinkageError) {
                        InferenceAttempt(null, "TFLITE_RUNTIME_UNAVAILABLE", error.javaClass.simpleName)
                    }
                }
            }
        }

        if (attempt == null) {
            logSkip("INFERENCE_TIMEOUT", detail = "timeoutMs=$INFERENCE_TIMEOUT_MS")
            return null
        }
        attempt.skipReason?.let { reason ->
            logSkip(reason, detail = attempt.errorType?.let { "error=$it" })
            return null
        }
        val probability = attempt.probability ?: return null
        Log.i(TAG, "ml_complete mode=advisory result=available")
        return probability
    }

    private fun getOrCreateInterpreter(): Interpreter? {
        cachedInterpreter?.let { return it }
        return synchronized(initializationLock) {
            cachedInterpreter?.let { return@synchronized it }
            val mapping = mapAndVerifyModel() ?: return@synchronized null
            val created = try {
                Interpreter(
                    mapping.duplicate().order(ByteOrder.nativeOrder()),
                    Interpreter.Options().setNumThreads(INTERPRETER_THREADS)
                )
            } catch (error: Exception) {
                logSkip("INTERPRETER_INITIALIZATION_FAILED", error)
                return@synchronized null
            } catch (error: LinkageError) {
                logSkip("TFLITE_RUNTIME_UNAVAILABLE", error)
                return@synchronized null
            }

            try {
                created.allocateTensors()
                val inputCount = created.inputTensorCount
                val outputCount = created.outputTensorCount
                if (inputCount != 1 || outputCount != 1) {
                    logSkip("TENSOR_COUNT_MISMATCH", detail = "inputs=$inputCount outputs=$outputCount")
                    created.close()
                    return@synchronized null
                }
                val input = created.getInputTensor(0)
                val output = created.getOutputTensor(0)
                if (!input.shape().contentEquals(intArrayOf(1, INPUT_FEATURE_COUNT)) ||
                    !output.shape().contentEquals(intArrayOf(1, 1)) ||
                    input.dataType() != DataType.FLOAT32 ||
                    output.dataType() != DataType.FLOAT32
                ) {
                    val detail = "inputShape=${input.shape().contentToString()} " +
                        "outputShape=${output.shape().contentToString()} " +
                        "inputType=${input.dataType()} outputType=${output.dataType()}"
                    logSkip("TENSOR_CONTRACT_MISMATCH", detail = detail)
                    created.close()
                    return@synchronized null
                }
            } catch (error: Exception) {
                runCatching { created.close() }
                logSkip("TENSOR_INITIALIZATION_FAILED", error)
                return@synchronized null
            } catch (error: LinkageError) {
                runCatching { created.close() }
                logSkip("TFLITE_RUNTIME_UNAVAILABLE", error)
                return@synchronized null
            }

            mappedModel = mapping
            cachedInterpreter = created
            interpreterInitializationCount++
            created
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
            logSkip("MODEL_ASSET_OPEN_FAILED", error)
            return null
        } catch (error: LinkageError) {
            logSkip("MODEL_ASSET_RUNTIME_UNAVAILABLE", error)
            return null
        }

        val mapping = try {
            if (descriptor.length != APPROVED_MODEL_SIZE.toLong()) {
                logSkip("MODEL_ASSET_LENGTH_MISMATCH", detail = "bytes=${descriptor.length}")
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
            logSkip("MODEL_ASSET_MAP_FAILED", error)
            return null
        } catch (error: LinkageError) {
            logSkip("MODEL_ASSET_RUNTIME_UNAVAILABLE", error)
            return null
        } finally {
            descriptor.close()
        }

        if (mapping.capacity() != APPROVED_MODEL_SIZE) {
            logSkip("MODEL_ASSET_MAPPED_LENGTH_MISMATCH", detail = "bytes=${mapping.capacity()}")
            return null
        }
        if (mapping.get(4).toInt().toChar() != 'T' ||
            mapping.get(5).toInt().toChar() != 'F' ||
            mapping.get(6).toInt().toChar() != 'L' ||
            mapping.get(7).toInt().toChar() != '3'
        ) {
            logSkip("MODEL_ASSET_FORMAT_MISMATCH")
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

    private fun MessageDigest.digestBuffer(buffer: ByteBuffer): String {
        update(buffer)
        return digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun logSkip(reason: String, error: Throwable? = null, detail: String? = null) {
        val extras = buildList {
            detail?.takeIf { it.isNotBlank() }?.let(::add)
            error?.let { add("error=${it.javaClass.simpleName}") }
        }.joinToString(" ")
        Log.i(TAG, "ml_skip reason=$reason" + if (extras.isBlank()) "" else " $extras")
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
        private const val TAG = "ScanDebug"
        const val INPUT_FEATURE_COUNT = 215
        const val MODEL_REPORTED_THRESHOLD = 0.5f

        private const val MODEL_ASSET_NAME = "model.tflite"
        private const val APPROVED_MODEL_SIZE = 18_584
        private const val APPROVED_MODEL_SHA256 =
            "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061"
        private const val INFERENCE_TIMEOUT_MS = 5_000L
        private const val INTERPRETER_THREADS = 1
    }
}
