package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.SafeMobileApp
import com.vibesync.antivirus.core.crypto.EncryptedHashStore
import com.vibesync.antivirus.data.repository.ThreatIntelligenceRepository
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
        assertEquals(10, inputs.length())
        val scanner = PackageScanner(app, app.database.threatDao(), EncryptedHashStore(app),
            threatIntelligenceRepository = ThreatIntelligenceRepository(
                app.database.malwareHashDao(), app.database.threatFeedSyncStateDao()),
            hashDatabaseManager = app.hashDatabaseManager)
        val outputs = JSONArray()
        val parityGroups = ArrayList<DebugDrebinFeatureVectorExporter.NamedApkGroup>()
        val researchScanner = MachineLearningScanner(app)
        for (i in 0 until inputs.length()) {
            val sample = inputs.getJSONObject(i)
            val id = sample.getString("sample_id")
            assertTrue(id.matches(Regex("[bm][0-9]{4}")))
            val apk = File(dir, "$id.apk")
            assertTrue(apk.isFile && apk.canonicalFile.parentFile == dir.canonicalFile)
            // Exporter receives this exact staged file and the batch's opaque ID before cleanup.
            parityGroups.add(
                DebugDrebinFeatureVectorExporter.NamedApkGroup(
                    sampleId = id,
                    components = listOf(
                        DebugDrebinFeatureVectorExporter.NamedApkComponent(
                            name = apk.name,
                            file = apk
                        )
                    )
                )
            )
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
            val result = scanner.scanFile(apk, persistAllAudit = false)
            // Independently score the pinned 215-feature research model. This score
            // is never passed into PackageScanner's production verdict.
            val research = researchScanner.scanResearchCandidate(apk)
            // Trust-list bypasses and missing hashes are unscanned, never counted as clean.
            val actualVerdict = if (!result.trustedByUser && result.sha256 == sha256)
                result.verdict.name else "NOT_SCANNED"
            outputs.put(JSONObject().put("sample_id", id)
                .put("label", sample.getString("label"))
                .put("sha256", sha256)
                .put("verdict", actualVerdict)
                .put("duration_ms", result.durationMs)
                .put("yara_state", result.riskReport?.yaraResult?.state?.name ?: "NOT_SCANNED")
                .put("ml_scored", result.mlProbability != null)
                .put("research_ml_probability", research?.probability?.toDouble() ?: JSONObject.NULL))
        }
        File(dir, "batch-results.json").writeText(JSONObject().put("samples", outputs).toString())

        // Produce Android/reference parity rows from the same files, same sample IDs,
        // and before the host script removes this app-private batch directory.
        val parityFile = File(dir, "android-groups.jsonl")
        val paritySummary = parityFile.outputStream().use { output ->
            DebugDrebinFeatureVectorExporter(ctx).exportNamedApkGroups(parityGroups, output)
        }
        assertEquals(10, paritySummary.exportedGroups)
        assertEquals(10, parityFile.readLines().size)
    }
}
