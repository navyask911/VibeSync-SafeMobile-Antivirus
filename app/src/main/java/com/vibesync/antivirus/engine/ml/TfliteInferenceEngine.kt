package com.vibesync.antivirus.engine.ml

import android.content.Context
import android.content.res.AssetFileDescriptor
import android.os.ParcelFileDescriptor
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
 * Local-only TensorFlow Lite inference for the SHA-pinned Drebin-215 bundle.
 *
 * The uncompressed APK asset is memory-mapped once per process and one Interpreter
 * is reused behind a mutex. Extraction failures never become all-zero model inputs.
 * The returned probability remains advisory until the model is independently validated.
 */
class TfliteInferenceEngine(context: Context) {
    private val appContext = context.applicationContext
    private val inferenceMutex = Mutex()

    // Accessed only while inferenceMutex is held.
    private var cachedInterpreter: Interpreter? = null

    internal suspend fun runInference(extraction: DrebinApkExtractor.Outcome): Float? =
        when (extraction) {
            is DrebinApkExtractor.Outcome.Features -> runInference(extraction.vector)
            is DrebinApkExtractor.Outcome.Unscannable -> null
        }

    private suspend fun runInference(features: FloatArray): Float? =
        withTimeoutOrNull(INFERENCE_TIMEOUT_MS) {
            withContext(Dispatchers.IO) {
                if (features.size != INPUT_FEATURE_COUNT ||
                    features.any { it != 0.0f && it != 1.0f }) {
                    return@withContext null
                }

                inferenceMutex.withLock {
                    try {
                        val interpreter = cachedInterpreter ?: createValidatedInterpreter()
                            ?.also { cachedInterpreter = it }
                            ?: return@withLock null

                        val output = Array(1) { FloatArray(1) }
                        interpreter.run(arrayOf(features), output)
                        output[0][0].takeIf { it.isFinite() && it in 0.0f..1.0f }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        cachedInterpreter?.close()
                        cachedInterpreter = null
                        null
                    } catch (_: LinkageError) {
                        cachedInterpreter?.close()
                        cachedInterpreter = null
                        null
                    }
                }
            }
        }

    /**
     * Maps the stored, non-compressed asset instead of copying its complete bytes into
     * a ByteArray on every package scan. ParcelFileDescriptor.dup keeps the AFD and
     * mapped channel lifetimes independent and closes both deterministically.
     */
    private fun createValidatedInterpreter(): Interpreter? {
        val modelBuffer = mapModelAsset() ?: return null
        if (!hasExpectedHeader(modelBuffer) || sha256(modelBuffer) != APPROVED_MODEL_SHA256) {
            return null
        }

        val interpreter = Interpreter(
            modelBuffer,
            Interpreter.Options().setNumThreads(1)
        )
        try {
            interpreter.allocateTensors()
            if (interpreter.inputTensorCount != 1 || interpreter.outputTensorCount != 1) {
                interpreter.close()
                return null
            }
            val input = interpreter.getInputTensor(0)
            val output = interpreter.getOutputTensor(0)
            if (!input.shape().contentEquals(intArrayOf(1, INPUT_FEATURE_COUNT)) ||
                !output.shape().contentEquals(intArrayOf(1, 1)) ||
                input.dataType() != DataType.FLOAT32 ||
                output.dataType() != DataType.FLOAT32
            ) {
                interpreter.close()
                return null
            }
            return interpreter
        } catch (error: Exception) {
            interpreter.close()
            throw error
        } catch (error: LinkageError) {
            interpreter.close()
            throw error
        }
    }

    private fun mapModelAsset(): MappedByteBuffer? {
        val descriptor = try {
            appContext.assets.openFd(MODEL_ASSET_NAME)
        } catch (_: Exception) {
            // openFd fails for compressed assets. The Gradle androidResources.noCompress
            // declaration ensures the packaged TFLite asset remains directly mappable.
            return null
        }
        return descriptor.use { asset ->
            if (asset.length != APPROVED_MODEL_SIZE.toLong() || asset.length <= 0L) {
                return@use null
            }
            val duplicate = ParcelFileDescriptor.dup(asset.fileDescriptor)
            duplicate.use { parcel ->
                FileInputStream(parcel.fileDescriptor).channel.use { channel ->
                    channel.map(
                        FileChannel.MapMode.READ_ONLY,
                        asset.startOffset,
                        asset.length
                    ).order(ByteOrder.nativeOrder()) as MappedByteBuffer
                }
            }
        }
    }

    private fun hasExpectedHeader(buffer: ByteBuffer): Boolean {
        if (buffer.capacity() != APPROVED_MODEL_SIZE) return false
        val header = ByteArray(4)
        buffer.asReadOnlyBuffer().apply {
            position(4)
            get(header)
        }
        return String(header, Charsets.US_ASCII) == "TFL3"
    }

    private fun sha256(buffer: ByteBuffer): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(buffer.asReadOnlyBuffer())
        return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /** Called only by owner teardown; interpreter is not shared with other instances. */
    internal suspend fun close() = withContext(Dispatchers.IO) {
        inferenceMutex.withLock {
            cachedInterpreter?.close()
            cachedInterpreter = null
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
    }
}
