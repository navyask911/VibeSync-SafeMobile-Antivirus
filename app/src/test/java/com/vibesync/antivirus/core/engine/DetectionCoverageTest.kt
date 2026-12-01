package com.vibesync.antivirus.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DetectionCoverageTest {
    @Test fun runtimeModelAndYaraLayersAreAdvisoryNotProductionValidated() {
        val model = DetectionCoverage.status("tflite-permission-model")
        val yara = DetectionCoverage.status("yara-dex-and-assets")
        assertNotNull(model)
        assertNotNull(yara)
        assertEquals(DetectionLayerState.HEURISTIC, model?.state)
        assertEquals(DetectionLayerState.HEURISTIC, yara?.state)
        assertTrue(model?.reason.orEmpty().contains("not independently validated", true))
        assertTrue(yara?.reason.orEmpty().contains("advisory", true))
    }

    @Test fun genuinelyUnshippedLayersRemainDisabledAndFeedRemainsConditional() {
        listOf("bloom-hash-index", "offline-signer-attestation").forEach { id ->
            val layer = DetectionCoverage.status(id)
            assertNotNull("Missing coverage entry: " + id, layer)
            assertEquals(DetectionLayerState.DISABLED, layer?.state)
            assertTrue(layer?.reason.orEmpty().isNotBlank())
        }
        val signedDatabase = DetectionCoverage.status("signed-multi-hash-database")
        assertEquals(DetectionLayerState.DISABLED, signedDatabase?.state)
        val feed = DetectionCoverage.status("signed-feed-manifest")
        assertEquals(DetectionLayerState.CONDITIONAL, feed?.state)
        assertTrue(feed?.reason.orEmpty().contains("public key"))
    }
    @Test fun activeHashLayerDisclosesEicarOnlyLimitation() {
        val layer = DetectionCoverage.status("local-hash-definitions")
        assertEquals(DetectionLayerState.ACTIVE_LIMITED, layer?.state)
        assertTrue(layer?.reason.orEmpty().contains("harmless EICAR test marker"))
    }
}
