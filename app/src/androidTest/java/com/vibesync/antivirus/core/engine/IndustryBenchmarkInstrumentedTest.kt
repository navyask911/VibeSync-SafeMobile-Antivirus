package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.SafeMobileApp
import com.vibesync.antivirus.core.crypto.EncryptedHashStore
import com.vibesync.antivirus.core.engine.yara.YaraScanner as YaraXScanner
import com.vibesync.antivirus.core.engine.yara.YaraXScanState
import com.vibesync.antivirus.data.repository.ThreatIntelligenceRepository
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Only APK data is read; the malware is never installed or executed. */
@RunWith(AndroidJUnit4::class)
class IndustryBenchmarkInstrumentedTest {
    @Test fun scanBatch() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val app = ctx.applicationContext as SafeMobileApp
        // The runner stages each real APK into app-private storage using adb run-as.
        // Never rely on the emulator's scoped external-storage permissions.
        val dir = File(ctx.filesDir, "industry-benchmark")
        val inputs = JSONObject(File(dir, "batch.json").readText()).getJSONArray("samples")
        assertTrue(inputs.length() in 10..20)
        val scanner = PackageScanner(app, app.database.threatDao(), EncryptedHashStore(app),
            threatIntelligenceRepository = ThreatIntelligenceRepository(
                app.database.malwareHashDao(), app.database.threatFeedSyncStateDao()),
            hashDatabaseManager = app.hashDatabaseManager)
        val outputs = JSONArray()
        val researchScanner = MachineLearningScanner(app)
        val yaraTelemetryScanner = YaraXScanner(app)
        val exportGroups = mutableListOf<DebugDrebinFeatureVectorExporter.SampleApkGroup>()
        for (i in 0 until inputs.length()) {
            val sample = inputs.getJSONObject(i)
            val id = sample.getString("sample_id")
            assertTrue(id.matches(Regex("(fdroid-b|malware-m)[0-9]{4}")))
            val label = sample.getString("label")
            val stagedId = when (label) {
                "benign" -> id.removePrefix("fdroid-")
                "malicious" -> id.removePrefix("malware-")
                else -> error("Unexpected benchmark label")
            }
            val apkName = sample.getString("apk_filename")
            assertTrue(apkName.matches(Regex("[bm][0-9]{4}\\.apk")))
            assertEquals("$stagedId.apk", apkName)
            val apk = File(dir, apkName)
            assertTrue(apk.isFile && apk.canonicalFile.parentFile == dir.canonicalFile)
            // Stream hash instead of loading untrusted APKs into memory.
            val sha = MessageDigest.getInstance("SHA-256")
            apk.inputStream().use { f ->
                val buffer = ByteArray(65536)
                while (true) {
                    val n = f.read(buffer)
                    if (n < 0) break
                    sha.update(buffer, 0, n)
                }
            }
            val sha256 = sha.digest().joinToString("") { "%02x".format(it) }
            assertEquals(sample.getString("sha256"), sha256)
            exportGroups += DebugDrebinFeatureVectorExporter.SampleApkGroup(
                sampleId = id,
                components = listOf(
                    DebugDrebinFeatureVectorExporter.NamedApkComponent(name = "base", file = apk)
                )
            )
            val result = scanner.scanFile(apk, persistAllAudit = false)
            // Capture full rule identifiers for debug benchmark coverage reporting.
            // This second invocation is instrumentation-only; production verdicts are unchanged.
            val yaraTelemetry = yaraTelemetryScanner.scanApk(apk, allowManifestOnly = true)
            assertTrue(
                "YARA-X must be available in the benchmark emulator: ${yaraTelemetry.reason}",
                yaraTelemetry.state != YaraXScanState.DISABLED
            )
            // Independently score the pinned 215-feature research model. This score
            // is never passed into PackageScanner's production verdict.
            val research = researchScanner.scanResearchCandidate(apk)
            // Trust-list bypasses and missing hashes are unscanned, never counted as clean.
            val actualVerdict = if (!result.trustedByUser && result.sha256 == sha256)
                result.verdict.name else "NOT_SCANNED"
            val yaraRuleIds = JSONArray()
            yaraTelemetry.matches.map { it.ruleIdentifier }.distinct().sorted()
                .forEach { yaraRuleIds.put(it) }
            outputs.put(JSONObject().put("sample_id", id)
                .put("label", sample.getString("label"))
                .put("sha256", sha256)
                .put("verdict", actualVerdict)
                .put("duration_ms", result.durationMs)
                .put("yara_state", yaraTelemetry.state.name)
                .put("yara_reason", yaraTelemetry.reason ?: JSONObject.NULL)
                .put("yara_rule_ids", yaraRuleIds)
                .put("ml_scored", result.mlProbability != null)
                .put("research_ml_probability", research?.probability?.toDouble() ?: JSONObject.NULL))
        }
        // Export the exact staged APK bytes before the runner's cleanup trap removes them.
        // This is debug-only static feature extraction; no APK is installed, executed or uploaded.
        val androidOutput = ByteArrayOutputStream()
        val exportSummary = DebugDrebinFeatureVectorExporter(app)
            .exportSampleGroups(exportGroups, androidOutput)
        assertEquals(inputs.length(), exportSummary.candidatePackages)
        assertEquals(inputs.length(), exportSummary.exportedGroups)
        assertEquals(inputs.length(), exportSummary.featureGroups + exportSummary.unscannableGroups)
        val exportedRecords = androidOutput.toString(Charsets.UTF_8.name())
            .lineSequence().filter { it.isNotBlank() }.map { JSONObject(it) }.toList()
        assertEquals(inputs.length(), exportedRecords.size)
        for (index in 0 until inputs.length()) {
            val sample = inputs.getJSONObject(index)
            val record = exportedRecords[index]
            assertEquals(sample.getString("sample_id"), record.getString("sample_id"))
            val status = record.getString("android_status")
            assertTrue(status == "FEATURES" || status == "UNSCANNABLE")
            if (status == "FEATURES") {
                assertEquals(215, record.getJSONArray("android_vector").length())
                assertTrue(record.isNull("android_reason"))
            } else {
                assertTrue(record.isNull("android_vector"))
                assertTrue(!record.isNull("android_reason"))
            }
            val canonical = "base\t${sample.getString("sha256")}\n"
            val expectedGroupHash = MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            assertEquals(expectedGroupHash, record.getString("apk_group_sha256"))
            val fields = mutableSetOf<String>()
            val iterator = record.keys()
            while (iterator.hasNext()) fields += iterator.next()
            assertEquals(
                setOf("sample_id", "apk_group_sha256", "android_app_commit",
                    "android_api_level", "android_status", "android_vector", "android_reason"),
                fields
            )
            assertEquals(7, record.length())
        }
        File(dir, "android-groups.jsonl").writeBytes(androidOutput.toByteArray())

        File(dir, "batch-results.json").writeText(JSONObject().put("samples", outputs).toString())
    }
}
