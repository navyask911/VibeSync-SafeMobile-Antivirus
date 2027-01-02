package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.BuildConfig
import com.vibesync.antivirus.engine.ensemble.ThreatEnsembleEvaluator
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.Assume.assumeTrue
import org.junit.runner.RunWith
import org.tensorflow.lite.Interpreter
import com.vibesync.antivirus.core.engine.DetectionSource
import com.vibesync.antivirus.core.engine.RiskFinding
import com.vibesync.antivirus.core.engine.RiskReport
import com.vibesync.antivirus.core.engine.RiskSeverity
import com.vibesync.antivirus.core.engine.ScanResult
import com.vibesync.antivirus.core.engine.ScanVerdict

@RunWith(AndroidJUnit4::class)
class MachineLearningScannerTest {
    @Test fun staticYaraHashBuildNeverLetsResearchMlContributeProtectionVerdicts() = runBlocking {
        assumeTrue("This assertion applies to static-yara-hash builds.",
            BuildConfig.RELEASE_MODE == "static-yara-hash")
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scanner = MachineLearningScanner(context)
        assertEquals(MachineLearningScanner.Availability.RESEARCH_CANDIDATE, scanner.availability())
        val probe = File.createTempFile("static-yara-hash-ml-", ".apk", context.cacheDir)
        try {
            probe.writeBytes(byteArrayOf(0x50, 0x4b, 0x03, 0x04))
            assertNull(
                "static-yara-hash builds must not receive an ML prediction that could affect THREAT verdicts.",
                scanner.scanForProtection(listOf(probe))
            )

            val fusion = ThreatEnsembleEvaluator.evaluate(
                ScanResult(
                    packageOrPath = "static-mode.apk",
                    displayName = "Static mode fixture",
                    sha256 = "a".repeat(64),
                    md5 = "b".repeat(32),
                    verdict = ScanVerdict.SUSPICIOUS,
                    reasons = emptyList(),
                    durationMs = 1L,
                    detectionSource = DetectionSource.YARA,
                    mlProbability = 0.99f,
                    riskReport = RiskReport(
                        findings = listOf(
                            RiskFinding("YARAX_LOW_1", RiskSeverity.LOW, "Fixture 1", 35),
                            RiskFinding("YARAX_LOW_2", RiskSeverity.LOW, "Fixture 2", 35)
                        ),
                        riskScore = 0
                    )
                ),
                mlAvailability = MachineLearningScanner.Availability.RESEARCH_CANDIDATE
            )
            assertEquals(
                "A research-candidate probability must not turn static-mode YARA suspicion into THREAT.",
                ScanVerdict.SUSPICIOUS,
                fusion.verdict
            )
            assertNull(fusion.mlProbability)
            assertNull(fusion.threatEventId)
        } finally {
            probe.delete()
        }
    }

    @Test fun pinnedModelIsResearchOnlyAndHasThe215InputContract() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        // Gradle downloads the immutable ML Repo release before preBuild.
        val scanner = MachineLearningScanner(context)
        assertEquals(MachineLearningScanner.Availability.RESEARCH_CANDIDATE, scanner.availability())
        assertTrue(scanner.isResearchCandidateAvailable())
        assertFalse("Research candidate is not validated advisory.", scanner.isValidatedAdvisoryAvailable())
        assertFalse("Research candidate is not production-ready.", scanner.isProductionAvailable())
        assertFalse("Compatibility API remains production-only.", scanner.isAvailable())
        assertEquals(0.5f, MachineLearningScanner.THRESHOLD, 0.0f)

        val malformed = File.createTempFile("ml-unscannable-", ".apk", context.cacheDir)
        try {
            malformed.writeBytes(byteArrayOf(0x50, 0x4b, 0x03, 0x04))
            assertNull("Research-only models must not feed normal protection scans.",
                scanner.scanForProtection(listOf(malformed)))
            assertNull("Malformed APKs must fail closed in the controlled research path.",
                scanner.scanResearchCandidate(malformed))
        } finally {
            malformed.delete()
        }

        val model = context.assets.open("model.tflite").use { it.readBytes() }
        assertEquals(18_584, model.size)
        assertEquals(
            "8b66adaf01a939c26d5a756e66f53fe0d6e85e1a06ec97166579138c6ce47061",
            MessageDigest.getInstance("SHA-256").digest(model)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        )
        assertTrue(String(model, 4, 4, Charsets.US_ASCII) == "TFL3")
        val input = ByteBuffer.allocateDirect(model.size).order(ByteOrder.nativeOrder())
        input.put(model)
        input.rewind()
        Interpreter(input, Interpreter.Options().setNumThreads(1)).use { interpreter ->
            interpreter.allocateTensors()
            assertArrayEquals(intArrayOf(1, 215), interpreter.getInputTensor(0).shape())
            assertArrayEquals(intArrayOf(1, 1), interpreter.getOutputTensor(0).shape())
            assertEquals(org.tensorflow.lite.DataType.FLOAT32, interpreter.getInputTensor(0).dataType())
            assertEquals(org.tensorflow.lite.DataType.FLOAT32, interpreter.getOutputTensor(0).dataType())
            val output = Array(1) { FloatArray(1) }
            interpreter.run(arrayOf(FloatArray(215)), output)
            assertTrue(output[0][0].isFinite())
            assertTrue(output[0][0] in 0.0f..1.0f)
        }
    }

}
