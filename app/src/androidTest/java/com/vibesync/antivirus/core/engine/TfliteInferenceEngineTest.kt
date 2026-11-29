package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.engine.ml.TfliteInferenceEngine
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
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
            val firstScore = requireNotNull(engine.runInference(zeroVector)) {
                "The pinned baseline model did not return a probability."
            }
            assertTrue(firstScore.isFinite() && firstScore in 0.0f..1.0f)
            assertTrue(engine.isModelMappedForTests())
            assertTrue(engine.isInterpreterInitializedForTests())
            assertEquals(1, engine.interpreterInitializationCountForTests())

            val populatedVector = FloatArray(215).also {
                it[6] = 1.0f
                it[31] = 1.0f
                it[128] = 1.0f
            }
            val secondScore = requireNotNull(
                engine.runInference(
                    DrebinApkExtractor.Outcome.Features(
                        vector = populatedVector,
                        apkCount = 1,
                        dexCount = 2
                    )
                )
            ) { "The cached Interpreter failed to return a second probability." }
            assertTrue(secondScore.isFinite() && secondScore in 0.0f..1.0f)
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
            assertNull(result)
            assertEquals(0, engine.interpreterInitializationCountForTests())
        } finally {
            engine.closeForTests()
        }
    }
}
