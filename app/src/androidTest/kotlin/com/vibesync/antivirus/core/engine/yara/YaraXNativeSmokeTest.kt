package com.vibesync.antivirus.core.engine.yara

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class YaraXNativeSmokeTest {

    @Test
    fun productionScannerCompilesActiveBundledDexRulesAndReturnsSuspiciousFinding() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = YaraScanner(context)
        try {
            assertTrue("Active compressed YARA-X DEX rules must compile.", scanner.isAvailable())
            val markers = """
                AccessibilityService
                onAccessibilityEvent
                WindowManager
                SMS_RECEIVED
            """.trimIndent().toByteArray(Charsets.US_ASCII)

            val result = scanner.scanComponent("classes.dex", markers)

            assertEquals(YaraXScanState.MATCHES, result.state)
            val finding = result.suspiciousMatches.firstOrNull {
                it.ruleIdentifier == "Takopii_Overlay_Banker_DEX"
            }
            assertTrue(
                "The active compressed DEX rule should be loaded, not the deleted placeholder. " +
                    "state=${result.state}, reason=${result.reason}, ids=${result.matches.map { it.ruleIdentifier }}",
                finding != null
            )
            assertEquals("suspicious", finding?.classification)
            assertEquals("high", finding?.severity)
            assertTrue(finding?.description?.contains("Accessibility") == true)
            assertTrue(result.threatMatches.isEmpty())
        } finally {
            scanner.close()
        }
    }

    @Test
    fun oneCommonMarkerDoesNotTriggerTheCompositeBankerRule() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = YaraScanner(context)
        try {
            val result = scanner.scanComponent(
                "classes.dex",
                "AccessibilityService WindowManager".toByteArray(Charsets.US_ASCII)
            )
            assertEquals(YaraXScanState.NO_MATCH, result.state)
            assertTrue(result.matches.isEmpty())
        } finally {
            scanner.close()
        }
    }
}
