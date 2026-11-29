package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.engine.ml.TfliteInferenceEngine
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TfliteInferenceEngineTest {
    @Test
    fun inferenceMapsPinnedAssetOnceAndReusesInterpreterAcrossScans() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val engine = TfliteInferenceEngine(context)
        try {
            assertEquals(0, engine.interpreterInitializationCountForTests())
            assertTrue(!engine.isModelMappedForTests())
            assertTrue(!engine.isInterpreterInitializedForTests())

            val zeroVector = DrebinApkExtractor.Outcome.Features(
                vector = FloatArray(215),
                apkCount = 1,
                dexCount = 1
            )
            val first = engine.runInference(zeroVector)
            assertNotNull(first)
            assertTrue(first!!.isFinite() && first in 0.0f..1.0f)
            assertTrue(engine.isModelMappedForTests())
            assertTrue(engine.isInterpreterInitializedForTests())
            assertEquals(1, engine.interpreterInitializationCountForTests())

            val populatedVector = FloatArray(215).also {
                it[6] = 1.0f
                it[31] = 1.0f
                it[128] = 1.0f
            }
            val second = engine.runInference(
                DrebinApkExtractor.Outcome.Features(
                    vector = populatedVector,
                    apkCount = 1,
                    dexCount = 2
                )
            )
            assertNotNull(second)
            assertTrue(second!!.isFinite() && second in 0.0f..1.0f)
            assertEquals("Interpreter must be reused after first scan.", 1,
                engine.interpreterInitializationCountForTests())
        } finally {
            engine.closeForTests()
        }
        assertEquals(0, engine.interpreterInitializationCountForTests())
    }

    @Test
    fun unscannableApkDoesNotInitializeTheModel() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val engine = TfliteInferenceEngine(context)
        try {
            val result = engine.runInference(
                DrebinApkExtractor.Outcome.Unscannable(DrebinApkExtractor.Reason.MANIFEST_INVALID)
            )
            assertEquals(null, result)
            assertEquals(0, engine.interpreterInitializationCountForTests())
        } finally {
            engine.closeForTests()
        }
    }
}
