package com.vibesync.antivirus.core.engine

import android.content.res.AssetManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import com.vibesync.antivirus.core.engine.yara.YaraScanner as YaraXScanner
import com.vibesync.antivirus.core.engine.yara.YaraXScanState
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(AndroidJUnit4::class)
class YaraDexIntegrationTest {
    private fun readGzipAsset(assets: AssetManager, path: String): ByteArray =
        GZIPInputStream(assets.open(path)).use { it.readBytes() }

    @Test fun productionYaraXManagerCompilesCompressedRulesAndClassifiesMatch() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dex = ByteArray(512)
        val magic = "dex\n035\u0000".toByteArray(StandardCharsets.ISO_8859_1)
        System.arraycopy(magic, 0, dex, 0, magic.size)
        val markers = "AccessibilityService onAccessibilityEvent WindowManager SMS_RECEIVED"
            .toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(markers, 0, dex, 128, markers.size)

        val scanner = YaraXScanner(context)
        try {
            val result = scanner.scanComponent("classes.dex", dex)
            assertEquals(YaraXScanState.MATCHES, result.state)
            assertTrue(
                result.suspiciousMatches.any {
                    it.ruleIdentifier == "Takopii_Overlay_Banker_DEX" &&
                        it.classification == "suspicious" &&
                        it.severity == "high"
                }
            )

            // Retain #90's false-positive guard alongside #91's metadata classification test.
            val loneMarkerDex = ByteArray(512)
            System.arraycopy(magic, 0, loneMarkerDex, 0, magic.size)
            val loneMarker = "AccessibilityService".toByteArray(StandardCharsets.US_ASCII)
            System.arraycopy(loneMarker, 0, loneMarkerDex, 128, loneMarker.size)
            val loneMarkerResult = scanner.scanComponent("classes.dex", loneMarkerDex)
            assertFalse(
                loneMarkerResult.suspiciousMatches.any {
                    it.ruleIdentifier == "Takopii_Overlay_Banker_DEX"
                }
            )
        } finally {
            scanner.close()
        }
    }

    @Test fun extractedDexProducesAdvisoryRuleFindingWithoutExternalNetwork() {
        val instrumentationContext = InstrumentationRegistry.getInstrumentation().context
        val context = InstrumentationRegistry.getInstrumentation().targetContext

        // Candidate rules exist only in the instrumentation APK, never the installed app.
        assertTrue(
            instrumentationContext.assets.list("yara")!!.contains("safemobile_android_dex_candidate.yar")
        )
        assertFalse(
            context.assets.list("yara")!!.contains("safemobile_android_dex_candidate.yar")
        )
        // Compile the separate candidate pack during the normal emulator CI suite.
        CandidateYaraXScanner(instrumentationContext.assets).use { candidate ->
            assertEquals(
                setOf(
                    "Takopii_Overlay_Banker_DEX",
                    "Takopii_RAT_Composite_DEX",
                    "Takopii_DCL_Reflection_Indicator",
                    "Takopii_Dropper_Config_DEX"
                ),
                candidate.rulePatterns.keys
            )

            // Only pattern identifiers with actual nested match occurrences are emitted.
            val fixture = (
                "AccessibilityService WindowManager TYPE_TEXT_VARIATION_PASSWORD " +
                    "SYSTEM_ALERT_WINDOW"
                ).toByteArray(StandardCharsets.US_ASCII)
            val overlay = candidate.scanComponent("classes.dex", fixture)
                .single { it.ruleId == "Takopii_Overlay_Banker_DEX" }
            val expectedLiterals = mapOf(
                "\$a11y" to "AccessibilityService",
                "\$overlay" to "WindowManager",
                "\$credential_password_type" to "TYPE_TEXT_VARIATION_PASSWORD",
                "\$credential_password" to "PASSWORD",
                "\$phishing_system_alert" to "SYSTEM_ALERT_WINDOW"
            )
            assertEquals(expectedLiterals.keys, overlay.matchedPatterns.map { it.patternId }.toSet())
            for (pattern in overlay.matchedPatterns) {
                assertTrue(pattern.matchCount > 0)
                assertTrue(pattern.locations.isNotEmpty())
                assertTrue(pattern.locations.size <= 8)
                val expectedLiteral = expectedLiterals.getValue(pattern.patternId)
                for (location in pattern.locations) {
                    assertTrue(location.offset >= 0)
                    assertTrue(location.length > 0 && location.length <= 4096)
                    assertTrue(location.offset + location.length <= fixture.size)
                    val actual = String(
                        fixture,
                        location.offset,
                        location.length,
                        StandardCharsets.US_ASCII
                    )
                    assertTrue(actual.equals(expectedLiteral, ignoreCase = true))
                }
            }
        }

        val packagedRules = String(
            readGzipAsset(context.assets, "yara/safemobile_android_dex.yar.dat"),
            StandardCharsets.UTF_8
        )
        assertTrue(packagedRules.contains("rule Takopii_Overlay_Banker_DEX"))
        assertTrue(readGzipAsset(context.assets, "offline-threat-definitions.json.dat").isNotEmpty())
        assertTrue(readGzipAsset(context.assets, "signatures/mock_signatures.hsb.dat").isNotEmpty())
        assertFalse(context.assets.list("yara")!!.contains("safemobile_android_dex.yar"))
        assertFalse(context.assets.list("")!!.contains("offline-threat-definitions.json"))
        assertFalse(context.assets.list("signatures")!!.contains("mock_signatures.hsb"))

        BundledYaraEngine.initialize(context.assets)
        assertTrue(
            "Bundled YARA engine failed to load packaged GZIP rules: ${BundledYaraEngine.capability.reason}",
            BundledYaraEngine.capability.active
        )
        assertEquals(5, BundledYaraEngine.capability.ruleCount)
        val apk = File.createTempFile("dex-yara-synthetic-", ".apk", context.cacheDir)
        try {
            val dex = ByteArray(512)
            val magic = "dex\n035\u0000".toByteArray(StandardCharsets.ISO_8859_1)
            System.arraycopy(magic, 0, dex, 0, magic.size)
            val markers = "AccessibilityService onAccessibilityEvent WindowManager SMS_RECEIVED"
                .toByteArray(StandardCharsets.US_ASCII)
            System.arraycopy(markers, 0, dex, 128, markers.size)
            ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(32, dex.size).putInt(36, 0x70).putInt(40, 0x12345678)
            ZipOutputStream(apk.outputStream()).use { out ->
                out.putNextEntry(ZipEntry("classes.dex"))
                out.write(dex)
                out.closeEntry()
            }
            val report = DeepStaticAnalyzer().analyze(null, apk)
            assertEquals(YaraScanState.MATCHES, report.yaraResult?.state)
            assertTrue(report.findings.any {
                it.ruleId == "YARA_Takopii_Overlay_Banker_DEX" &&
                    it.evidence.contains("classes.dex") && it.evidence.contains("AccessibilityService")
            })
            assertTrue(report.isSuspicious)
        } finally { apk.delete() }
    }
}
