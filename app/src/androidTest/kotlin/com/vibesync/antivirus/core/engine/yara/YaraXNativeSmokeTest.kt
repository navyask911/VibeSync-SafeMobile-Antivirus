package com.vibesync.antivirus.core.engine.yara

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class YaraXNativeSmokeTest {

    @Test
    fun bundledProductionRulesCompileAndScanApkManifestAndDex() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val apk = File.createTempFile("yarax-native-smoke-", ".apk", context.cacheDir)
        val scanner = YaraScanner(context)

        try {
            val dex = ByteArray(512)
            val magic = "dex\\n035\\u0000".toByteArray(StandardCharsets.ISO_8859_1)
            System.arraycopy(magic, 0, dex, 0, magic.size)
            ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(32, dex.size)
                .putInt(36, 0x70)
                .putInt(40, 0x12345678)
            val markers = "AccessibilityService onAccessibilityEvent WindowManager SMS_RECEIVED"
                .toByteArray(StandardCharsets.US_ASCII)
            System.arraycopy(markers, 0, dex, 128, markers.size)

            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(byteArrayOf(0x03, 0x00, 0x08, 0x00))
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(dex)
                zip.closeEntry()
            }

            val result = scanner.scanApk(apk)

            assertEquals(YaraXScanState.MATCHES, result.state)
            assertTrue(
                "Expected the production overlay-banker heuristic with parsed metadata; actual=" + result.matches,
                result.suspiciousMatches.any {
                    it.ruleIdentifier == "Takopii_Overlay_Banker_DEX" &&
                        it.classification == "suspicious" &&
                        it.severity == "high"
                }
            )
            assertFalse("Heuristic rules must not claim a definitive malware verdict.", result.threatMatches.isNotEmpty())
            assertTrue(result.matches.any { it.componentName == "classes.dex" })
        } finally {
            scanner.close()
            apk.delete()
        }
    }
}
