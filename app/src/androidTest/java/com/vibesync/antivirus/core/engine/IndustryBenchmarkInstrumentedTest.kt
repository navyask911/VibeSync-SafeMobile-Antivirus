package com.vibesync.antivirus.core.engine

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vibesync.antivirus.SafeMobileApp
import com.vibesync.antivirus.core.crypto.EncryptedHashStore
import com.vibesync.antivirus.core.engine.yara.ApkContentExtractor
import com.vibesync.antivirus.core.engine.yara.ApkExtractionOutcome
import com.vibesync.antivirus.core.engine.yara.YaraScanner as YaraXScanner
import com.vibesync.antivirus.core.engine.yara.YaraXRuleMatch
import com.vibesync.antivirus.core.engine.yara.YaraXScanResult
import com.vibesync.antivirus.core.engine.yara.YaraXScanState
import com.vibesync.antivirus.data.repository.ThreatIntelligenceRepository
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
        assertTrue(inputs.length() in 10..30)
        val ruleStrings = readPackagedRuleStrings(ctx)
        assertTrue(ruleStrings.isNotEmpty())

        // Candidate rules are packaged only in the Android test APK.
        val instrumentationContext = InstrumentationRegistry.getInstrumentation().context
        val candidateAssetName = "safemobile_android_dex_candidate.yar"
        assertTrue(instrumentationContext.assets.list("yara")?.contains(candidateAssetName) == true)
        assertFalse(ctx.assets.list("yara")?.contains(candidateAssetName) == true)
        val candidateScanner = CandidateYaraXScanner(instrumentationContext.assets)
        assertEquals(
            setOf(
                "Takopii_Overlay_Banker_DEX",
                "Takopii_RAT_Composite_DEX",
                "Takopii_DCL_Reflection_Indicator",
                "Takopii_Dropper_Config_DEX"
            ),
            candidateScanner.rulePatterns.keys
        )

        val scanner = PackageScanner(app, app.database.threatDao(), EncryptedHashStore(app),
            threatIntelligenceRepository = ThreatIntelligenceRepository(
                app.database.malwareHashDao(), app.database.threatFeedSyncStateDao()),
            hashDatabaseManager = app.hashDatabaseManager)
        val outputs = JSONArray()
        val candidateOutputs = JSONArray()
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
            // This independent YARA-X pass is instrumentation-only; its diagnostics never
            // enter PackageScanner verdicts or production scan result objects.
            val yaraTelemetry = yaraTelemetryScanner.scanApk(apk, allowManifestOnly = true)
            assertTrue(
                "YARA-X must be available in the benchmark emulator: " + yaraTelemetry.reason,
                yaraTelemetry.state != YaraXScanState.DISABLED
            )
            // Compile and execute the separate candidate pack inside androidTest only.
            // Candidate telemetry contains IDs and bounded component names, never raw DEX bytes.
            val candidateYara = candidateScanner.scanApk(apk)
            assertTrue(
                "Candidate YARA-X scan must complete for a verified APK.",
                candidateYara.state == "MATCHES" || candidateYara.state == "NO_MATCH"
            )
            val candidateMatches = encodeCandidateMatches(candidateYara, candidateScanner.rulePatterns)
            // Record a complete boolean matrix for the candidate strings on MATCHES and
            // NO_MATCH samples. Values are booleans; literal strings are never exported.
            val candidateStringPresence = encodeCandidateStringPresence(
                candidateScanner.inspectStringPresence(apk),
                candidateScanner.rulePatterns
            )
            candidateOutputs.put(
                JSONObject()
                    .put("sample_id", id)
                    .put("label", label)
                    .put("candidate_yara_state", candidateYara.state)
                    .put("candidate_yara_rule_matches", candidateMatches)
                    .put("candidate_yara_string_presence", candidateStringPresence)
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
            val yaraRuleMatches = encodeRuleMatches(yaraTelemetry, ruleStrings)
            // Individual string probes are intentionally emitted only when the complete
            // YARA-X pass returned NO_MATCH. They use the same bounded root manifest/DEX
            // extraction scope as YaraScanner and never preserve component bytes.
            val yaraStringPresence = if (yaraTelemetry.state == YaraXScanState.NO_MATCH) {
                inspectStringPresence(apk, ruleStrings)
            } else {
                JSONObject()
            }
            val scanRecord = JSONObject()
                .put("sample_id", id)
                .put("label", label)
                .put("sha256", sha256)
                .put("verdict", actualVerdict)
                .put("duration_ms", result.durationMs)
                .put("yara_state", yaraTelemetry.state.name)
                .put("yara_reason", yaraTelemetry.reason ?: JSONObject.NULL)
                .put("yara_rule_ids", yaraRuleIds)
                .put("yara_rule_matches", yaraRuleMatches)
                .put("yara_string_presence", yaraStringPresence)
                .put("ml_scored", result.mlProbability != null)
                .put("research_ml_probability", research?.probability?.toDouble() ?: JSONObject.NULL)
            assertTelemetryPrivacy(scanRecord, apk, dir, ruleStrings)
            outputs.put(scanRecord)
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
            val candidateRecord = candidateOutputs.getJSONObject(index)
            candidateRecord.put("android_status", status)
            assertCandidateTelemetryPrivacy(candidateRecord, sample.getString("sha256"),
                File(dir, sample.getString("apk_filename")), dir, candidateScanner.rulePatterns)
            if (status == "FEATURES") {
                assertEquals(215, record.getJSONArray("android_vector").length())
                assertTrue(record.isNull("android_reason"))
            } else {
                assertTrue(record.isNull("android_vector"))
                assertTrue(!record.isNull("android_reason"))
            }
            val canonical = "base\t" + sample.getString("sha256") + "\n"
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

        assertEquals(inputs.length(), candidateOutputs.length())
        File(dir, "candidate-yara-results.json").writeText(
            JSONObject().put("samples", candidateOutputs).toString()
        )
        candidateScanner.close()

        File(dir, "batch-results.json").writeText(JSONObject().put("samples", outputs).toString())
    }

    private fun encodeCandidateMatches(
        result: CandidateYaraScanResult,
        rules: Map<String, Set<String>>
    ): JSONArray {
        val encoded = JSONArray()
        for (match in result.matches) {
            assertTrue(rules.containsKey(match.ruleId))
            assertTrue(isAllowedComponentName(match.componentName))
            assertTrue(match.matchedPatterns.isNotEmpty())
            val encodedPatterns = JSONArray()
            for (pattern in match.matchedPatterns) {
                assertTrue(pattern.patternId in rules[match.ruleId].orEmpty())
                assertTrue(pattern.matchCount in 1..32)
                assertTrue(pattern.locations.isNotEmpty())
                assertTrue(pattern.locations.size <= 8)
                assertTrue(pattern.locations.size <= pattern.matchCount)
                val locations = JSONArray()
                for (location in pattern.locations) {
                    assertTrue(location.offset >= 0)
                    assertTrue(location.length in 1..4096)
                    locations.put(
                        JSONObject()
                            .put("offset", location.offset)
                            .put("length", location.length)
                    )
                }
                encodedPatterns.put(
                    JSONObject()
                        .put("pattern_id", pattern.patternId)
                        .put("match_count", pattern.matchCount)
                        .put("locations", locations)
                )
            }
            encoded.put(
                JSONObject()
                    .put("rule_id", match.ruleId)
                    .put("component_name", match.componentName)
                    .put("matched_patterns", encodedPatterns)
            )
        }
        assertEquals(result.state == "MATCHES", encoded.length() > 0)
        return encoded
    }

    private fun encodeCandidateStringPresence(
        presence: Map<String, Map<String, Boolean>>,
        rules: Map<String, Set<String>>
    ): JSONObject {
        assertEquals(rules.keys, presence.keys)
        val output = JSONObject()
        for (ruleId in rules.keys.sorted()) {
            val values = presence[ruleId]
                ?: error("Candidate string-presence output omitted a rule.")
            assertEquals(rules[ruleId].orEmpty(), values.keys)
            val encoded = JSONObject()
            for (patternId in values.keys.sorted()) {
                val present = values[patternId]
                assertTrue(present is Boolean)
                encoded.put(patternId, present)
            }
            output.put(ruleId, encoded)
        }
        return output
    }

    /** Candidate output is restricted to sample IDs, rule/component IDs, booleans and bounded locations. */
    private fun assertCandidateTelemetryPrivacy(
        record: JSONObject,
        expectedSha256: String,
        apk: File,
        directory: File,
        rules: Map<String, Set<String>>
    ) {
        assertEquals(
            setOf("sample_id", "label", "candidate_yara_state",
                "candidate_yara_rule_matches", "candidate_yara_string_presence", "android_status"),
            jsonKeys(record)
        )
        assertTrue(record.getString("sample_id").matches(Regex("(fdroid-b|malware-m)[0-9]{4}")))
        assertTrue(record.getString("label") == "benign" || record.getString("label") == "malicious")
        assertTrue(record.getString("android_status") == "FEATURES" ||
            record.getString("android_status") == "UNSCANNABLE")
        assertTrue(record.getString("candidate_yara_state") == "MATCHES" ||
            record.getString("candidate_yara_state") == "NO_MATCH")
        val matches = record.getJSONArray("candidate_yara_rule_matches")
        val observedRules = mutableSetOf<String>()
        for (index in 0 until matches.length()) {
            val match = matches.getJSONObject(index)
            assertEquals(setOf("rule_id", "component_name", "matched_patterns"), jsonKeys(match))
            val ruleId = match.getString("rule_id")
            assertTrue(rules.containsKey(ruleId))
            observedRules += ruleId
            assertTrue(isAllowedComponentName(match.getString("component_name")))
            val patterns = match.getJSONArray("matched_patterns")
            assertTrue(patterns.length() > 0)
            for (patternIndex in 0 until patterns.length()) {
                val pattern = patterns.getJSONObject(patternIndex)
                assertEquals(setOf("pattern_id", "match_count", "locations"), jsonKeys(pattern))
                val patternId = pattern.getString("pattern_id")
                assertTrue(rules[ruleId]!!.contains(patternId))
                val matchCount = pattern.getInt("match_count")
                assertTrue(matchCount in 1..32)
                val locations = pattern.getJSONArray("locations")
                assertTrue(locations.length() in 1..8)
                assertTrue(locations.length() <= matchCount)
                for (locationIndex in 0 until locations.length()) {
                    val location = locations.getJSONObject(locationIndex)
                    assertEquals(setOf("offset", "length"), jsonKeys(location))
                    val offset = location.getInt("offset")
                    val length = location.getInt("length")
                    assertTrue(offset in 0 until (64 * 1024 * 1024))
                    assertTrue(length in 1..4096)
                    assertTrue(offset <= (64 * 1024 * 1024) - length)
                }
            }
        }
        val stringPresence = record.getJSONObject("candidate_yara_string_presence")
        assertEquals(rules.keys, jsonKeys(stringPresence))
        for (ruleId in rules.keys) {
            val perRule = stringPresence.getJSONObject(ruleId)
            assertEquals(rules[ruleId].orEmpty(), jsonKeys(perRule))
            for (patternId in rules[ruleId].orEmpty()) {
                assertTrue(perRule.opt(patternId) is Boolean)
            }
        }
        for (index in 0 until matches.length()) {
            val match = matches.getJSONObject(index)
            val perRule = stringPresence.getJSONObject(match.getString("rule_id"))
            val patterns = match.getJSONArray("matched_patterns")
            for (patternIndex in 0 until patterns.length()) {
                val patternId = patterns.getJSONObject(patternIndex).getString("pattern_id")
                assertTrue("Matched pattern must be marked present.", perRule.getBoolean(patternId))
            }
        }
        assertEquals(record.getString("candidate_yara_state") == "MATCHES", matches.length() > 0)
        assertTrue(!record.toString().contains("AccessibilityService"))
        assertTrue(!record.toString().contains("WindowManager"))
        assertTrue(!record.toString().contains("DexClassLoader"))
        assertTrue(!record.toString().contains("HttpURLConnection"))
        assertTrue(!record.toString().contains(expectedSha256))
        assertTrue(!record.toString().contains(apk.canonicalPath))
        assertTrue(!record.toString().contains(directory.canonicalPath))
        assertTrue(!record.toString().contains(apk.name))
    }

    /** Read the exact GZIP-packaged production source; no duplicated hard-coded rule list. */
    private fun readPackagedRuleStrings(context: Context): Map<String, Map<String, String>> {
        val source = GZIPInputStream(
            context.assets.open("yara/safemobile_android_dex.yar.dat")
        ).bufferedReader(Charsets.UTF_8).use { it.readText() }
        val ruleRegex = Regex("""(?s)\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\}""")
        val patternRegex = Regex("""(?m)^\s*(\$\w+)\s*=\s*"([^"]+)"\s+ascii\s*$""")
        val parsed = linkedMapOf<String, Map<String, String>>()
        for (match in ruleRegex.findAll(source)) {
            val ruleId = match.groupValues[1]
            val body = match.groupValues[2]
            check(body.contains("strings:") && body.contains("condition:")) {
                "Rule source is missing a strings or condition section."
            }
            val stringsSection = body.substringAfter("strings:").substringBefore("condition:")
            val patterns = linkedMapOf<String, String>()
            for (pattern in patternRegex.findAll(stringsSection)) {
                val patternId = pattern.groupValues[1]
                check(patterns.put(patternId, pattern.groupValues[2]) == null) {
                    "Duplicate YARA pattern identifier."
                }
            }
            check(patterns.isNotEmpty()) { "A shipped YARA rule has no parsed ASCII indicators." }
            check(parsed.put(ruleId, patterns.toSortedMap()) == null) {
                "Duplicate YARA rule identifier."
            }
        }
        check(parsed.isNotEmpty()) { "No shipped YARA rule strings could be read." }
        return parsed.toSortedMap()
    }

    private fun encodeRuleMatches(
        result: YaraXScanResult,
        rules: Map<String, Map<String, String>>
    ): JSONArray {
        val output = JSONArray()
        val ordered = result.matches.sortedWith(
            compareBy<YaraXRuleMatch> { it.ruleIdentifier }.thenBy { it.componentName }
        )
        for (match in ordered) {
            check(rules.containsKey(match.ruleIdentifier)) { "YARA returned an unknown rule identifier." }
            check(isAllowedComponentName(match.componentName)) {
                "YARA returned a component name outside the root manifest/DEX scan scope."
            }
            val patternIds = match.matchedPatterns.map { canonicalPatternId(it) }.distinct().sorted()
            check(patternIds.isNotEmpty()) { "YARA match did not expose any matched pattern identifiers." }
            check(patternIds.all { rules[match.ruleIdentifier]!!.containsKey(it) }) {
                "YARA returned a pattern identifier not present in the shipped rule."
            }
            val encodedPatterns = JSONArray()
            patternIds.forEach { encodedPatterns.put(it) }
            output.put(JSONObject()
                .put("rule_id", match.ruleIdentifier)
                .put("component_name", match.componentName)
                .put("matched_pattern_ids", encodedPatterns))
        }
        return output
    }

    private suspend fun inspectStringPresence(
        apk: File,
        rules: Map<String, Map<String, String>>
    ): JSONObject {
        val found = linkedMapOf<String, MutableMap<String, Boolean>>()
        for ((ruleId, patterns) in rules) {
            found[ruleId] = patterns.keys.associateWithTo(linkedMapOf()) { false }
        }
        val extraction = ApkContentExtractor().forEachComponent(
            apk, allowManifestOnly = true
        ) { component ->
            check(isAllowedComponentName(component.entryName)) {
                "The bounded APK extractor returned an unexpected component name."
            }
            for ((ruleId, patterns) in rules) {
                val values = found[ruleId]!!
                for ((patternId, literal) in patterns) {
                    if (!values[patternId]!! && containsAscii(component.bytes, literal)) {
                        values[patternId] = true
                    }
                }
            }
            true
        }
        check(extraction is ApkExtractionOutcome.Complete) {
            "The diagnostic string-presence pass did not complete."
        }
        val result = JSONObject()
        for ((ruleId, values) in found.toSortedMap()) {
            val encoded = JSONObject()
            for ((patternId, present) in values.toSortedMap()) {
                encoded.put(patternId, present)
            }
            result.put(ruleId, encoded)
        }
        return result
    }

    /** Bounded exact ASCII search; component bytes are discarded after the callback. */
    private fun containsAscii(haystack: ByteArray, value: String): Boolean {
        val needle = value.toByteArray(StandardCharsets.US_ASCII)
        if (needle.isEmpty() || needle.size > haystack.size) return false
        outer@ for (start in 0..(haystack.size - needle.size)) {
            if (haystack[start] != needle[0]) continue
            for (offset in 1 until needle.size) {
                if (haystack[start + offset] != needle[offset]) continue@outer
            }
            return true
        }
        return false
    }

    private fun canonicalPatternId(identifier: String): String =
        if (identifier.startsWith("$")) identifier else "\$" + identifier

    private fun isAllowedComponentName(value: String): Boolean =
        value == "AndroidManifest.xml" ||
            Regex("""classes(?:[0-9]+)?\.dex""").matches(value)

    private fun jsonKeys(value: JSONObject): Set<String> {
        val result = mutableSetOf<String>()
        val iterator = value.keys()
        while (iterator.hasNext()) result += iterator.next()
        return result
    }

    /** The debug export contains identifiers/counts only, never package or file/user data. */
    private fun assertTelemetryPrivacy(
        record: JSONObject,
        apk: File,
        directory: File,
        rules: Map<String, Map<String, String>>
    ) {
        val forbiddenKeyFragments = listOf(
            "package", "path", "bytes", "signer", "certificate", "user_data", "userdata"
        )
        for (key in jsonKeys(record)) {
            assertTrue(
                "Diagnostic output contains a forbidden data field.",
                forbiddenKeyFragments.none { key.contains(it, ignoreCase = true) }
            )
        }
        val ruleIds = record.getJSONArray("yara_rule_ids")
        val matches = record.getJSONArray("yara_rule_matches")
        val observedRuleIds = mutableSetOf<String>()
        for (index in 0 until matches.length()) {
            val item = matches.getJSONObject(index)
            assertEquals(setOf("rule_id", "component_name", "matched_pattern_ids"), jsonKeys(item))
            val ruleId = item.getString("rule_id")
            assertTrue(rules.containsKey(ruleId))
            observedRuleIds += ruleId
            assertTrue(isAllowedComponentName(item.getString("component_name")))
            val patterns = item.getJSONArray("matched_pattern_ids")
            assertTrue(patterns.length() > 0)
            for (patternIndex in 0 until patterns.length()) {
                assertTrue(rules[ruleId]!!.containsKey(patterns.getString(patternIndex)))
            }
        }
        val recordedRuleIds = (0 until ruleIds.length()).map { ruleIds.getString(it) }.toSet()
        assertEquals(recordedRuleIds, observedRuleIds)

        val presence = record.getJSONObject("yara_string_presence")
        if (record.getString("yara_state") == YaraXScanState.NO_MATCH.name) {
            assertEquals(rules.keys, jsonKeys(presence))
            for ((ruleId, patterns) in rules) {
                val values = presence.getJSONObject(ruleId)
                assertEquals(patterns.keys, jsonKeys(values))
                for (patternId in patterns.keys) {
                    assertTrue(values.opt(patternId) is Boolean)
                }
            }
        } else {
            assertEquals(0, presence.length())
        }
        val encoded = record.toString()
        assertTrue(!encoded.contains(apk.canonicalPath))
        assertTrue(!encoded.contains(directory.canonicalPath))
        assertTrue(!encoded.contains(apk.name))
    }
}
