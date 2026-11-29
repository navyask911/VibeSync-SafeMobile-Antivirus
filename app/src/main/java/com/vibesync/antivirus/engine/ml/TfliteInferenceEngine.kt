package com.vibesync.antivirus.engine.ml

import android.content.Context
import com.vibesync.antivirus.core.engine.DrebinApkExtractor
import java.io.FileInputStream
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

    internal suspend fun runInference(extraction: DrebinApkExtractor.Outcome): Float? =
        when (extraction) {
            is DrebinApkExtractor.Outcome.Features -> runInference(extraction.vector)
            is DrebinApkExtractor.Outcome.Unscannable -> null
        }

    private suspend fun runInference(features: FloatArray): Float? =
        withTimeoutOrNull(INFERENCE_TIMEOUT_MS) {
            withContext(Dispatchers.IO) {
                if (features.size != INPUT_FEATURE_COUNT ||
                    features.any { !it.isFinite() || (it != 0.0f && it != 1.0f) }
                ) {
                    return@withContext null
                }

                inferenceMutex.withLock {
                    val interpreter = getOrCreateInterpreter() ?: return@withLock null
                    try {
                        val output = Array(1) { FloatArray(1) }
                        interpreter.run(arrayOf(features), output)
                        output[0][0].takeIf { it.isFinite() && it in 0.0f..1.0f }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        null
                    } catch (_: LinkageError) {
                        null
                    }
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
                val created = Interpreter(
                    interpreterBuffer,
                    Interpreter.Options().setNumThreads(INTERPRETER_THREADS)
                )
                try {
                    created.allocateTensors()
                    if (created.inputTensorCount != 1 || created.outputTensorCount != 1) {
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
                        created.close()
                        return@synchronized null
                    }
                } catch (error: Exception) {
                    created.close()
                    throw error
                }
                mappedModel = mapping
                cachedInterpreter = created
                interpreterInitializationCount++
                created
            } catch (_: Exception) {
                null
            } catch (_: LinkageError) {
                null
            }
        }
    }

    /**
     * Gradle keeps .tflite uncompressed so openFd can map it without copying the whole file.
     * The mapped buffer stays strongly referenced as long as the cached Interpreter is alive.
     */
    private fun mapAndVerifyModel(): MappedByteBuffer? {
        val descriptor = appContext.assets.openFd(MODEL_ASSET_NAME)
        val mapping = try {
            require(descriptor.length == APPROVED_MODEL_SIZE.toLong()) {
                "Unexpected TFLite model asset length."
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
        } finally {
            descriptor.close()
        }

        if (mapping.capacity() != APPROVED_MODEL_SIZE ||
            mapping.get(4).toInt().toChar() != 'T' ||
            mapping.get(5).toInt().toChar() != 'F' ||
            mapping.get(6).toInt().toChar() != 'L' ||
            mapping.get(7).toInt().toChar() != '3'
        ) {
            return null
        }

        val digestInput = mapping.duplicate()
        digestInput.position(0)
        val digest = MessageDigest.getInstance("SHA-256").digestBuffer(digestInput)
        return mapping.takeIf { digest == APPROVED_MODEL_SHA256 }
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

        private const val MODEL_ASSET_NAME = "model.tflite"
        private const val APPROVED_MODEL_SIZE = 18_584
        private const val APPROVED_MODEL_SHA256 =
            "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061"
        private const val INFERENCE_TIMEOUT_MS = 5_000L
        private const val INTERPRETER_THREADS = 1
    }
}
