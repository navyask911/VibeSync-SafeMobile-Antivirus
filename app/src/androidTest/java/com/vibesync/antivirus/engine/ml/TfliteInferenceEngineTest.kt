package com.vibesync.antivirus.engine.ml

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.core.engine.DrebinApkExtractor
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TfliteInferenceEngineTest {
    @Test
    fun memoryMappedInterpreterReturnsStableProbabilityAcrossRepeatedCalls() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val engine = TfliteInferenceEngine(context)
        val valid = DrebinApkExtractor.Outcome.Features(
            vector = FloatArray(TfliteInferenceEngine.INPUT_FEATURE_COUNT),
            apkCount = 1,
            dexCount = 1
        )
        try {
            val first = engine.runInference(valid)
            val second = engine.runInference(valid)
            assertNotNull("Pinned baseline model must map and infer successfully", first)
            assertNotNull(second)
            assertTrue(first!!.isFinite() && first in 0.0f..1.0f)
            assertEquals(first, second!!, 0.000001f)
        } finally {
            engine.close()
        }
    }

    @Test
    fun unscannableApkNeverBecomesAnAllZeroModelInput() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val engine = TfliteInferenceEngine(context)
        try {
            val result = engine.runInference(
                DrebinApkExtractor.Outcome.Unscannable(
                    DrebinApkExtractor.Reason.MANIFEST_INVALID
                )
            )
            assertNull(result)
        } finally {
            engine.close()
        }
    }
}
