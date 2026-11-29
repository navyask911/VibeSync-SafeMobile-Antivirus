package com.vibesync.antivirus.core.engine
enum class ScanVerdict { THREAT, SUSPICIOUS, NO_MATCH, NOT_SCANNED }

enum class DetectionSource {
    NONE,
    HASH,
    SIGNED_DATABASE,
    THREAT_INTELLIGENCE_FEED,
    YARA,
    ML,
    ENSEMBLE,
    HEURISTIC
}

/** Where this installed-app result came from; separate from the engine that produced its verdict. */
enum class ScanSource {
    FRESH,
    CACHE_HIT,
    GOOGLE_VERIFIED,
    USER_TRUSTED
}
data class ScanResult(
 val packageOrPath: String,
 val displayName: String,
 val sha256: String?,
 val md5: String?,
 val verdict: ScanVerdict,
 val reasons: List<String>,
 val durationMs: Long,
 val packageName: String? = null,
 val sourceUri: String? = null,
 val sourceLocalPath: String? = null,
 /** UUIDv4 shared by all assessments that belong to a single scan operation. */
 val scanSessionId: String? = null,
 /** Separate UUIDv4 identifier for each confirmed local signature match. */
 val threatEventId: String? = null,
 /** Normalized local triage score; heuristics alone do not establish malware. */
 val riskScore: Float = 0f,
 /** SHA-1 digest computed in the same streaming pass when available. */
 val sha1: String? = null,
 /** Structured, local-only static analysis findings; not persisted as an unencrypted database object. */
 val riskReport: RiskReport? = null,
 /** Optional on-device model probability. Presence indicates inference ran, not independent model validation. */
 val mlProbability: Float? = null,
 /** User override; no detection engine was executed. */
 val trustedByUser: Boolean = false,
 /** Resource-backed copy is resolved against the current Activity locale. */
 val reasonTexts: List<com.vibesync.antivirus.core.locale.UiText> = emptyList(),
 /** Detection engine that produced a conclusive or advisory result. */
 val detectionSource: DetectionSource = DetectionSource.NONE,
 /** Matched signature/rule label when the engine supplies one. */
 val malwareName: String? = null,
 /** Raw YARA result retained separately from the fused verdict. */
 val yaraVerdict: ScanVerdict? = null,
 /** Confidence assigned by the conclusive detection layer or ensemble. */
 val confidence: Float = 0.0f,
 /** Sum of installed base and readable split APKs, when available. */
 val apkSizeBytes: Long? = null,
 /** Fresh engine execution, cache reuse, or an explicitly trusted package path. */
 val scanSource: ScanSource = ScanSource.FRESH,
 /** Explicit completed/incomplete analysis stages for the report. */
 val analysisStages: List<String> = emptyList()
)


/** Shared severity order for Scan & Lab active results and restored completed sessions. */
object ScanResultOrdering {
    fun sort(results: List<ScanResult>): List<ScanResult> = results.sortedBy { result ->
        when (result.verdict) {
            ScanVerdict.THREAT -> 0
            ScanVerdict.SUSPICIOUS -> 1
            ScanVerdict.NOT_SCANNED -> 2
            ScanVerdict.NO_MATCH -> 3
        }
    }
}
