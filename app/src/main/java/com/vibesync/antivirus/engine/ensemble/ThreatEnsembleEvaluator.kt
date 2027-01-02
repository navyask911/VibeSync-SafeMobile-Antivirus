package com.vibesync.antivirus.engine.ensemble

import com.vibesync.antivirus.core.engine.DetectionSource
import com.vibesync.antivirus.core.engine.MachineLearningScanner
import com.vibesync.antivirus.core.engine.RiskSeverity
import com.vibesync.antivirus.core.engine.ScanResult
import com.vibesync.antivirus.core.engine.ScanVerdict
import com.vibesync.antivirus.core.engine.hash.HashMatcher
import java.security.MessageDigest
import java.util.UUID

/**
 * Deterministic, local-only fusion of exact-hash, YARA and validated ML signals.
 * ML is advisory: it can raise a result to SUSPICIOUS, but cannot create THREAT
 * without qualifying independent YARA evidence.
 */
object ThreatEnsembleEvaluator {
    /** Validated-advisory review floor; ML alone can only request review. */
    const val ML_ADVISORY_THRESHOLD = 0.50f
    /** Higher score floor; qualifying YARA evidence is still mandatory for THREAT. */
    const val ML_YARA_CORROBORATION_THRESHOLD = 0.85f

    const val ML_SUSPICIOUS_THRESHOLD = ML_ADVISORY_THRESHOLD
    const val ML_THREAT_THRESHOLD = ML_YARA_CORROBORATION_THRESHOLD
    private const val YARA_RULE_PREFIX = "YARAX_"

    fun containsEicarTestPayload(payload: ByteArray): Boolean {
        val digest = MessageDigest.getInstance("SHA-256").digest(payload)
        val sha256 = digest.joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
        return sha256 == HashMatcher.EICAR_SHA256
    }

    fun evaluateTextPayload(scanResult: ScanResult, payload: ByteArray): ScanResult {
        if (scanResult.trustedByUser || !containsEicarTestPayload(payload)) return scanResult
        val label = HashMatcher.EICAR_MALWARE_NAME
        return scanResult.copy(
            verdict = ScanVerdict.THREAT,
            detectionSource = DetectionSource.HASH,
            confidence = 1.0f,
            riskScore = 1.0f,
            threatEventId = scanResult.threatEventId ?: UUID.randomUUID().toString(),
            malwareName = label,
            reasons = (scanResult.reasons + label).distinct()
        )
    }

    private val exactHashSources = setOf(
        DetectionSource.HASH,
        DetectionSource.SIGNED_DATABASE
    )

    private fun hasQualifyingYaraSignal(scanResult: ScanResult): Boolean {
        val findings = scanResult.riskReport?.findings.orEmpty()
            .filter { it.ruleId.startsWith(YARA_RULE_PREFIX) }
        val lowSeverityCount = findings.count { it.severity == RiskSeverity.LOW }
        val hasMediumOrHighSeverity = findings.any { it.severity != RiskSeverity.LOW }
        return hasMediumOrHighSeverity || lowSeverityCount >= 2
    }

    fun evaluate(
        scanResult: ScanResult,
        isSystemApp: Boolean = false,
        mlAvailability: MachineLearningScanner.Availability = MachineLearningScanner.Availability.UNAVAILABLE
    ): ScanResult {
        val mlMayInfluenceVerdict = mlAvailability.supportsProtectionScoring
        // Unapproved caller-supplied scores are discarded before fusion. Hash and YARA
        // verdicts keep their established precedence and do not depend on ML eligibility.
        val scoredResult = if (mlMayInfluenceVerdict) scanResult
            else scanResult.copy(
                mlProbability = null,
                riskReport = scanResult.riskReport?.copy(mlProbability = null)
            )
        // User-configured HTTPS JSON/CSV feeds are not authenticated by the
        // Ed25519 database trust root. Preserve their match as a review signal,
        // never as a confirmed malware verdict.
        val eligibleResult = if (
            scoredResult.detectionSource == DetectionSource.THREAT_INTELLIGENCE_FEED &&
            scoredResult.verdict == ScanVerdict.THREAT
        ) {
            scoredResult.copy(
                verdict = ScanVerdict.SUSPICIOUS,
                confidence = maxOf(scoredResult.confidence, 0.55f),
                riskScore = maxOf(scoredResult.riskScore, 0.55f),
                threatEventId = null
            )
        } else {
            scoredResult
        }

        if (eligibleResult.detectionSource == DetectionSource.HASH &&
            eligibleResult.verdict == ScanVerdict.THREAT
        ) return eligibleResult.copy(confidence = 1.0f)

        if (eligibleResult.detectionSource == DetectionSource.YARA &&
            eligibleResult.verdict == ScanVerdict.THREAT
        ) return eligibleResult.copy(confidence = 0.9f)

        if (eligibleResult.detectionSource in exactHashSources &&
            eligibleResult.verdict == ScanVerdict.THREAT
        ) return eligibleResult.copy(confidence = 1.0f)

        if (eligibleResult.verdict == ScanVerdict.NOT_SCANNED || eligibleResult.trustedByUser) {
            return eligibleResult
        }

        if ((isSystemApp || eligibleResult.packageName == "com.google.android.gms") &&
            eligibleResult.mlProbability != null
        ) {
            return eligibleResult.copy(
                verdict = ScanVerdict.NO_MATCH,
                detectionSource = DetectionSource.NONE,
                confidence = 0.0f,
                riskScore = 0.0f,
                mlProbability = null,
                threatEventId = null
            )
        }

        val probability = eligibleResult.mlProbability
            ?.takeIf { it.isFinite() && it in 0.0f..1.0f }
        val yaraSuspicious = hasQualifyingYaraSignal(eligibleResult)

        return when {
            yaraSuspicious && probability != null &&
                probability >= ML_YARA_CORROBORATION_THRESHOLD -> {
                eligibleResult.copy(
                    verdict = ScanVerdict.THREAT,
                    detectionSource = DetectionSource.ENSEMBLE,
                    confidence = probability,
                    riskScore = 1.0f,
                    threatEventId = eligibleResult.threatEventId ?: UUID.randomUUID().toString()
                )
            }

            yaraSuspicious || (probability != null && probability >= ML_ADVISORY_THRESHOLD) -> {
                eligibleResult.copy(
                    verdict = ScanVerdict.SUSPICIOUS,
                    detectionSource = DetectionSource.ENSEMBLE,
                    confidence = probability ?: 0.0f
                )
            }

            eligibleResult.verdict == ScanVerdict.SUSPICIOUS &&
                eligibleResult.detectionSource in setOf(
                    DetectionSource.HEURISTIC,
                    DetectionSource.THREAT_INTELLIGENCE_FEED
                ) -> eligibleResult

            else -> eligibleResult.copy(
                verdict = ScanVerdict.NO_MATCH,
                detectionSource = DetectionSource.NONE,
                confidence = 0.0f
            )
        }
    }
}
