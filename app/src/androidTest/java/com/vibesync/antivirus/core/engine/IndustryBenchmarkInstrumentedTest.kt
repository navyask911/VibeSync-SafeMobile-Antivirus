package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.vibesync.antivirus.SafeMobileApp
import com.vibesync.antivirus.core.crypto.EncryptedHashStore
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
        assertEquals(10, inputs.length())
        val componentManifest = File(dir, "component-groups.jsonl")
        assertTrue(componentManifest.isFile)
        val componentGroups = componentManifest.readLines().filter { it.isNotBlank() }
            .map(::JSONObject)
        assertEquals(10, componentGroups.size)
        val componentGroupsById = componentGroups.associateBy { it.getString("sample_id") }
        assertEquals(10, componentGroupsById.size)
        val scanner = PackageScanner(app, app.database.threatDao(), EncryptedHashStore(app),
            threatIntelligenceRepository = ThreatIntelligenceRepository(
                app.database.malwareHashDao(), app.database.threatFeedSyncStateDao()),
            hashDatabaseManager = app.hashDatabaseManager)
        val outputs = JSONArray()
        val researchScanner = MachineLearningScanner(app)
        for (i in 0 until inputs.length()) {
            val sample = inputs.getJSONObject(i)
            val id = sample.getString("sample_id")
            assertTrue(id.matches(Regex("(fdroid-b|malware-m)[0-9]{4}")))
            assertTrue(id.length >= 8)
            val apkFileName = sample.getString("apk_file")
            assertTrue(apkFileName.matches(Regex("[bm][0-9]{4}\\.apk")))
            val apk = File(dir, apkFileName)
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

        // The component manifest is the same named input consumed by the independent
        // reference extractor. Export the Android vectors while these exact app-private
        // APK files are still present; the runner removes this directory after pulling it.
        val expectedIds = (0 until inputs.length()).map {
            inputs.getJSONObject(it).getString("sample_id")
        }.toSet()
        assertEquals(expectedIds, componentGroupsById.keys)
        val stagedGroups = (0 until inputs.length()).map { sampleIndex ->
            val sample = inputs.getJSONObject(sampleIndex)
            val sampleId = sample.getString("sample_id")
            require(sampleId.matches(Regex("(fdroid-b|malware-m)[0-9]{4}")))
            val group = componentGroupsById[sampleId] ?: error("Missing reference component group: $sampleId")
            val declared = group.getJSONArray("components")
            require(declared.length() == 1)
            val components = (0 until declared.length()).map { index ->
                val component = declared.getJSONObject(index)
                val name = component.getString("component")
                val fileName = component.getString("file")
                require(name == "base")
                require(fileName.matches(Regex("[bm][0-9]{4}\\.apk")))
                val file = File(dir, fileName)
                require(file.isFile && file.canonicalFile.parentFile == dir.canonicalFile)
                val expectedSha = component.getString("apk_sha256")
                require(expectedSha.matches(Regex("[0-9a-f]{64}")))
                require(expectedSha == sample.getString("sha256"))
                DebugDrebinFeatureVectorExporter.ApkComponentInput(name, file)
            }
            DebugDrebinFeatureVectorExporter.PackageGroupInput(sampleId, components)
        }
        assertEquals(10, stagedGroups.size)
        val featureExport = ByteArrayOutputStream()
        val exportSummary = DebugDrebinFeatureVectorExporter(app)
            .exportNamedApkGroups(stagedGroups, featureExport)
        assertEquals(10, exportSummary.exportedGroups)
        assertEquals(10, exportSummary.featureGroups + exportSummary.unscannableGroups)

        // Prove the same >=8-character IDs and the exact seven-field audit shape survive
        // from the pinned plan/reference manifest into the Android feature JSONL.
        val androidRows = featureExport.toString(Charsets.UTF_8.name())
            .lineSequence().filter { it.isNotBlank() }.map(::JSONObject).toList()
        assertEquals(10, androidRows.size)
        val expectedFields = setOf(
            "sample_id", "apk_group_sha256", "android_app_commit", "android_api_level",
            "android_status", "android_vector", "android_reason"
        )
        androidRows.forEachIndexed { index, row ->
            val sampleId = inputs.getJSONObject(index).getString("sample_id")
            assertTrue(sampleId.startsWith("fdroid-b") || sampleId.startsWith("malware-m"))
            assertTrue(sampleId.length >= 8)
            assertEquals(sampleId, row.getString("sample_id"))
            assertEquals(expectedFields, row.keys().asSequence().toSet())

            val referenceComponents = componentGroupsById.getValue(sampleId).getJSONArray("components")
            val canonical = (0 until referenceComponents.length()).map { componentIndex ->
                val component = referenceComponents.getJSONObject(componentIndex)
                val name = component.getString("component")
                val digest = component.getString("apk_sha256")
                assertTrue(digest.matches(Regex("[0-9a-f]{64}")))
                name to digest.lowercase()
            }.sortedBy { it.first }.joinToString("") {
                "${it.first}\\t${it.second}\\n"
            }
            val expectedGroup = MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            assertEquals(expectedGroup, row.getString("apk_group_sha256"))
            assertTrue(row.getString("android_app_commit").matches(Regex("[0-9a-f]{40}")))
            assertTrue(row.getInt("android_api_level") >= 26)
        }
        File(dir, "android-groups.jsonl").writeBytes(featureExport.toByteArray())

        File(dir, "batch-results.json").writeText(JSONObject().put("samples", outputs).toString())
    }
}
