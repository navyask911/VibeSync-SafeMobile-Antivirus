package com.vibesync.antivirus.core.engine

import android.content.res.AssetManager
import com.vibesync.antivirus.core.engine.yara.ApkContentExtractor
import com.vibesync.antivirus.core.engine.yara.ApkExtractionOutcome
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.revengi.abhi.yarax.Compiler
import org.revengi.abhi.yarax.Rules
import org.revengi.abhi.yarax.Scanner
import java.io.File

internal data class CandidateYaraMatchLocation(
    val offset: Int,
    val length: Int
)

internal data class CandidateYaraPatternMatch(
    val patternId: String,
    val matchCount: Int,
    val locations: List<CandidateYaraMatchLocation>
)

internal data class CandidateYaraRuleMatch(
    val ruleId: String,
    val componentName: String,
    val matchedPatterns: List<CandidateYaraPatternMatch>
)

internal data class CandidateYaraStringDefinition(
    val literal: String,
    val caseInsensitive: Boolean
)

internal data class CandidateYaraScanResult(
    val state: String,
    val matches: List<CandidateYaraRuleMatch>
)

/**
 * Instrumentation APK-only YARA-X compiler/scanner.
 *
 * The source is loaded from androidTest assets; this helper never reads or
 * modifies BundledYaraEngine or the production YaraRuleManager.
 */
internal class CandidateYaraXScanner(assets: AssetManager) : AutoCloseable {
    private val rules: Rules
    val rulePatternDefinitions: Map<String, Map<String, CandidateYaraStringDefinition>>
    val rulePatterns: Map<String, Set<String>>

    init {
        val source = assets.open(ASSET_PATH).bufferedReader(Charsets.UTF_8).use { it.readText() }
        require(source.isNotBlank()) { "Candidate YARA source is empty." }
        rulePatternDefinitions = parseRulePatterns(source)
        rulePatterns = rulePatternDefinitions.mapValues { (_, definitions) -> definitions.keys }
        require(rulePatterns.keys == EXPECTED_RULE_IDS) {
            "Candidate YARA rule inventory does not match the approved four-rule set."
        }

        val compiler = Compiler()
        var consumed = false
        try {
            compiler.newNamespace(RULE_NAMESPACE)
            val error = compiler.addSource(source)
            check(error.isNullOrBlank()) {
                "YARA-X rejected the instrumentation candidate rules: ${error.orEmpty().take(400)}"
            }
            rules = compiler.build()
            consumed = true
        } finally {
            if (!consumed) compiler.close()
        }
    }

    suspend fun scanApk(apk: File): CandidateYaraScanResult = withContext(Dispatchers.IO) {
        val matches = mutableListOf<CandidateYaraRuleMatch>()
        val extraction = ApkContentExtractor().forEachComponent(
            apk,
            allowManifestOnly = true
        ) { component ->
            check(isAllowedComponentName(component.entryName)) {
                "Candidate scanner received a component outside the bounded manifest/DEX scope."
            }
            matches += scanComponent(component.entryName, component.bytes)
            true
        }
        if (extraction !is ApkExtractionOutcome.Complete) {
            CandidateYaraScanResult("NOT_SCANNED", matches.distinctBy {
                "${it.ruleId}:${it.componentName}"
            })
        } else {
            val ordered = matches.distinctBy { "${it.ruleId}:${it.componentName}" }
                .sortedWith(compareBy<CandidateYaraRuleMatch> { it.ruleId }.thenBy { it.componentName })
            CandidateYaraScanResult(if (ordered.isEmpty()) "NO_MATCH" else "MATCHES", ordered)
        }
    }

    /**
     * Emit only per-pattern booleans for every candidate rule. This is a second
     * bounded pass over the same manifest/DEX scope and never exports literals
     * or component bytes. It runs for MATCHES and NO_MATCH samples so the
     * aggregator can calculate complete per-string prevalence.
     */
    internal suspend fun inspectStringPresence(
        apk: File
    ): Map<String, Map<String, Boolean>> = withContext(Dispatchers.IO) {
        val found = rulePatternDefinitions.mapValues { (_, definitions) ->
            definitions.keys.associateWithTo(linkedMapOf()) { false }
        }
        val extraction = ApkContentExtractor().forEachComponent(
            apk,
            allowManifestOnly = true
        ) { component ->
            check(isAllowedComponentName(component.entryName)) {
                "Candidate string probe received a component outside the bounded manifest/DEX scope."
            }
            for ((ruleId, definitions) in rulePatternDefinitions) {
                val values = found[ruleId]!!
                for ((patternId, definition) in definitions) {
                    if (values[patternId] != true &&
                        containsAscii(component.bytes, definition)
                    ) {
                        values[patternId] = true
                    }
                }
            }
            true
        }
        check(extraction is ApkExtractionOutcome.Complete) {
            "Candidate string-presence pass did not complete."
        }
        found.toSortedMap().mapValues { (_, values) -> values.toSortedMap() }
    }

    override fun close() {
        rules.close()
    }

    /**
     * Scan one bounded manifest/DEX component. Exposed internally so the
     * instrumentation integration test can verify exact match telemetry.
     */
    internal fun scanComponent(
        componentName: String,
        bytes: ByteArray
    ): List<CandidateYaraRuleMatch> {
        check(isAllowedComponentName(componentName)) {
            "Candidate scanner received a component outside the bounded manifest/DEX scope."
        }
        require(bytes.isNotEmpty()) { "Candidate YARA-X cannot scan an empty component." }
        val scanner = Scanner(rules)
        try {
            check(scanner.setTimeout(SCAN_TIMEOUT_SECONDS).isNullOrEmpty()) {
                "Candidate YARA-X timeout configuration failed."
            }
            check(scanner.setMaxMatchesPerPattern(MAX_MATCHES_PER_PATTERN).isNullOrEmpty()) {
                "Candidate YARA-X match limit configuration failed."
            }
            check(scanner.useMmap(false).isNullOrEmpty()) {
                "Candidate YARA-X memory-mapping disablement failed."
            }
            val response = scanner.scanBytes(bytes)
                ?: throw IllegalStateException("Candidate YARA-X returned no scan response.")
            return parseMatches(response, componentName, bytes.size)
        } finally {
            scanner.close()
        }
    }

    private fun parseMatches(
        response: String,
        componentName: String,
        componentSize: Int
    ): List<CandidateYaraRuleMatch> {
        val json = JSONObject(response)
        check(!json.has("error")) { "Candidate YARA-X reported a scan error." }
        val rows = json.optJSONArray("matches")
            ?: error("Candidate YARA-X response omitted its matches array.")
        return buildList {
            for (index in 0 until rows.length()) {
                val row = rows.optJSONObject(index)
                    ?: error("Candidate YARA-X returned a malformed match.")
                val ruleId = row.optString("identifier").takeIf(String::isNotBlank)
                    ?: error("Candidate YARA-X match omitted its rule identifier.")
                val declaredPatterns = rulePatterns[ruleId]
                    ?: error("Candidate YARA-X returned an unknown rule identifier.")
                val rawPatterns = row.optJSONArray("patterns")
                    ?: error("Candidate YARA-X match omitted its pattern list.")
                val matchedPatterns = buildList {
                    for (patternIndex in 0 until rawPatterns.length()) {
                        val pattern = rawPatterns.optJSONObject(patternIndex)
                            ?: error("Candidate YARA-X returned a malformed pattern.")
                        val rawId = pattern.optString("identifier")
                            .takeIf(String::isNotBlank)
                            ?: error("Candidate YARA-X returned an unnamed pattern.")
                        val patternId = if (rawId.startsWith("$")) rawId else "\$" + rawId
                        check(patternId in declaredPatterns) {
                            "Candidate YARA-X returned a pattern outside the candidate rule source."
                        }

                        // The nested matches array contains actual occurrences;
                        // the pattern inventory itself is not evidence.
                        val rawMatches = pattern.optJSONArray("matches")
                            ?: error("Candidate YARA-X pattern omitted its matches array.")
                        if (rawMatches.length() == 0) continue
                        check(rawMatches.length() <= MAX_MATCHES_PER_PATTERN) {
                            "Candidate YARA-X exceeded the configured per-pattern match cap."
                        }

                        val locations = buildList {
                            for (matchIndex in 0 until rawMatches.length()) {
                                val occurrence = rawMatches.optJSONObject(matchIndex)
                                    ?: error("Candidate YARA-X returned a malformed pattern occurrence.")
                                // yarax_android emits offset/length directly and also
                                // serializes matched bytes as data/data_str. Never read or
                                // propagate those byte fields into candidate telemetry.
                                val offset = occurrence.optLong("offset", -1L)
                                val length = occurrence.optLong("length", -1L)
                                check(
                                    offset >= 0L &&
                                        length > 0L &&
                                        offset <= componentSize.toLong() - length
                                ) {
                                    "Candidate YARA-X returned an out-of-bounds match location."
                                }
                                check(length <= MAX_MATCH_LENGTH_BYTES.toLong()) {
                                    "Candidate YARA-X returned an oversized match length."
                                }
                                // Validate every occurrence but emit at most eight
                                // offset/length pairs per matched pattern.
                                if (matchIndex < MAX_REPORTED_MATCH_LOCATIONS_PER_PATTERN) {
                                    add(
                                        CandidateYaraMatchLocation(
                                            offset = offset.toInt(),
                                            length = length.toInt()
                                        )
                                    )
                                }
                            }
                        }
                        check(locations.isNotEmpty()) {
                            "Candidate YARA-X matched pattern has no bounded locations."
                        }
                        add(
                            CandidateYaraPatternMatch(
                                patternId = patternId,
                                matchCount = rawMatches.length(),
                                locations = locations
                            )
                        )
                    }
                }.sortedBy(CandidateYaraPatternMatch::patternId)

                check(matchedPatterns.isNotEmpty()) {
                    "Candidate YARA-X rule match contained no actual pattern occurrences."
                }
                add(CandidateYaraRuleMatch(ruleId, componentName, matchedPatterns))
            }
        }
    }

    private fun parseRulePatterns(
        source: String
    ): Map<String, Map<String, CandidateYaraStringDefinition>> {
        val ruleRegex = Regex("""(?s)\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\}""")
        val patternRegex = Regex("""(?m)^\s*(\$\w+)\s*=\s*"([^"\r\n]+)"\s+ascii(?:\s+(nocase))?\s*$""")
        val parsed = linkedMapOf<String, Map<String, CandidateYaraStringDefinition>>()
        for (match in ruleRegex.findAll(source)) {
            val ruleId = match.groupValues[1]
            val body = match.groupValues[2]
            check(body.contains("strings:") && body.contains("condition:")) {
                "Candidate rule lacks a strings or condition section."
            }
            val section = body.substringAfter("strings:").substringBefore("condition:")
            val definitions = linkedMapOf<String, CandidateYaraStringDefinition>()
            for (pattern in patternRegex.findAll(section)) {
                val patternId = pattern.groupValues[1]
                val definition = CandidateYaraStringDefinition(
                    literal = pattern.groupValues[2],
                    caseInsensitive = pattern.groupValues[3].equals("nocase", ignoreCase = true)
                )
                check(definitions.put(patternId, definition) == null) {
                    "Candidate pattern identifier is duplicated."
                }
            }
            check(definitions.isNotEmpty()) { "Candidate rule has no supported ASCII indicators." }
            check(parsed.put(ruleId, definitions.toSortedMap()) == null) {
                "Candidate rule identifier is duplicated."
            }
        }
        check(parsed.isNotEmpty()) { "No instrumentation candidate rules were parsed." }
        return parsed.toSortedMap()
    }

    /** Exact ASCII indicator probe; honors candidate rule nocase modifiers. */
    private fun containsAscii(
        haystack: ByteArray,
        definition: CandidateYaraStringDefinition
    ): Boolean {
        val needle = definition.literal.toByteArray(Charsets.US_ASCII)
        if (needle.isEmpty() || needle.size > haystack.size) return false
        for (start in 0..(haystack.size - needle.size)) {
            var equal = true
            for (offset in needle.indices) {
                val actual = haystack[start + offset].toInt() and 0xff
                val expected = needle[offset].toInt() and 0xff
                val left = if (definition.caseInsensitive) foldAscii(actual) else actual
                val right = if (definition.caseInsensitive) foldAscii(expected) else expected
                if (left != right) {
                    equal = false
                    break
                }
            }
            if (equal) return true
        }
        return false
    }

    private fun foldAscii(value: Int): Int =
        if (value in 65..90) value + 32 else value

    private fun isAllowedComponentName(value: String): Boolean =
        value == "AndroidManifest.xml" || Regex("""classes(?:[0-9]+)?\.dex""").matches(value)

    private companion object {
        const val ASSET_PATH = "yara/safemobile_android_dex_candidate.yar"
        const val RULE_NAMESPACE = "safemobile_android_dex_candidate"
        const val SCAN_TIMEOUT_SECONDS = 30
        const val MAX_MATCHES_PER_PATTERN = 32
        const val MAX_REPORTED_MATCH_LOCATIONS_PER_PATTERN = 8
        const val MAX_MATCH_LENGTH_BYTES = 4096
        val EXPECTED_RULE_IDS = setOf(
            "Takopii_Overlay_Banker_DEX",
            "Takopii_RAT_Composite_DEX",
            "Takopii_DCL_Reflection_Indicator",
            "Takopii_Dropper_Config_DEX"
        )
    }
}
