package com.vibesync.antivirus.presentation

import android.util.Log
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.vibesync.antivirus.R
import com.vibesync.antivirus.core.engine.BundledYaraEngine
import com.vibesync.antivirus.core.engine.DetectionCoverage
import com.vibesync.antivirus.core.engine.DetectionLayerState
import com.vibesync.antivirus.core.engine.MachineLearningScanner
import com.vibesync.antivirus.core.hashdb.HashDatabaseCapability
import com.vibesync.antivirus.core.locale.SecurityText
import com.vibesync.antivirus.ui.components.CyberCard as Card
import kotlinx.coroutines.CancellationException

@Composable
fun DetectionCapabilitiesScreen(
    hashDatabaseCapability: HashDatabaseCapability,
    initialSyncPending: Boolean,
    yaraMatchCount: Int = 0,
    yaraMatchedRuleNames: List<String> = emptyList(),
    onImportYaraRulesForReview: () -> Unit,
    onRefreshHashDatabase: () -> Unit = {},
    threatIntelligenceState: ThreatIntelligenceUiState = ThreatIntelligenceUiState(),
    onRefreshThreatIntelligence: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var mlReadiness by remember(context) {
        mutableStateOf(MachineLearningScanner.Availability.UNAVAILABLE)
    }

    LaunchedEffect(context, lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            try {
                mlReadiness = MachineLearningScanner(context).availability()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.w("DetectionCapabilities", "ML readiness is unavailable.", error)
                mlReadiness = MachineLearningScanner.Availability.UNAVAILABLE
            }
        }
    }

    // The screen is hosted inside a bounded navigation destination. A single LazyColumn
    // owns scrolling; section cards are ordinary non-scrollable children.
    val runWhenStarted: (() -> Unit) -> Unit = { action ->
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            runCatching(action).onFailure {
                Log.w("DetectionCapabilities", "Ignoring a failed status-screen action.", it)
            }
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize().testTag("detection-capabilities.list"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "detection-header") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    stringResource(R.string.detection_capabilities_title),
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    stringResource(R.string.detection_capabilities_description),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        item(key = "threat-intelligence-engine") {
            ThreatIntelligenceCard(
                state = threatIntelligenceState,
                onRefresh = { runWhenStarted(onRefreshThreatIntelligence) },
                showRefreshAction = true
            )
        }

        item(key = "hash-database-status") {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(
                    Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        stringResource(R.string.hash_database_sync_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        stringResource(
                            if (initialSyncPending) R.string.hash_database_initial_syncing
                            else R.string.hash_database_sync_description
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        stringResource(R.string.hash_database_sync_interval),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    val indicatorCount = hashDatabaseCapability.indicatorCount.coerceAtLeast(0)
                    Text(
                        if (hashDatabaseCapability.enabled) {
                            stringResource(
                                R.string.format_package_version,
                                pluralStringResource(R.plurals.l10n_indicators, indicatorCount, indicatorCount),
                                hashDatabaseCapability.version?.let { localizedNumber(it) } ?: "—"
                            )
                        } else {
                            SecurityText.hashStatus(hashDatabaseCapability).resolve(context)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                OutlinedButton(
                    onClick = { runWhenStarted(onRefreshHashDatabase) },
                    enabled = !initialSyncPending,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.posture_refresh))
                }
            }
        }

        item(key = "yara-engine-status") {
            val yaraCapability = BundledYaraEngine.capability
            val matchCount = yaraMatchCount.coerceAtLeast(0)
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(
                    Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Text(
                        stringResource(R.string.ui_yara_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        if (yaraCapability.active) {
                            pluralStringResource(R.plurals.l10n_rules, yaraCapability.ruleCount.coerceAtLeast(0), yaraCapability.ruleCount.coerceAtLeast(0))
                        } else {
                            stringResource(R.string.ui_yara_disabled)
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        pluralStringResource(R.plurals.l10n_rule_matches, matchCount, matchCount),
                        style = MaterialTheme.typography.bodySmall
                    )
                    yaraMatchedRuleNames.take(8).filter { it.isNotBlank() }.takeIf { it.isNotEmpty() }?.let { names ->
                        Text(
                            names.joinToString(", "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        items(
            items = DetectionCoverage.layers,
            key = { declared -> declared.id }
        ) { declared ->
            val layer = runCatching { DetectionCoverage.status(declared.id) ?: declared }
                .getOrDefault(declared)
            // A future layer without localized copy is omitted safely instead of throwing
            // from Map.getValue while the screen is being composed.
            val copy = SecurityText.coverage[layer.id]
            if (copy != null) {
                val statusText = when (layer.id) {
                    "signed-multi-hash-database" -> {
                        if (hashDatabaseCapability.enabled) {
                            stringResource(R.string.detection_capabilities_enabled)
                        } else {
                            stringResource(R.string.detection_capabilities_disabled)
                        }
                    }
                    "tflite-permission-model" -> when (mlReadiness) {
                        MachineLearningScanner.Availability.RESEARCH_CANDIDATE ->
                            stringResource(R.string.ml_engine_research_status)
                        MachineLearningScanner.Availability.VALIDATED_ADVISORY ->
                            stringResource(R.string.ml_engine_active_status)
                        MachineLearningScanner.Availability.PRODUCTION ->
                            stringResource(R.string.ml_engine_production_status)
                        MachineLearningScanner.Availability.UNAVAILABLE ->
                            stringResource(R.string.detection_capabilities_disabled)
                    }
                    else -> when (layer.state) {
                        DetectionLayerState.ACTIVE_LIMITED ->
                            stringResource(R.string.detection_capabilities_limited)
                        DetectionLayerState.HEURISTIC ->
                            stringResource(R.string.detection_capabilities_advisory)
                        DetectionLayerState.DISABLED ->
                            stringResource(R.string.detection_capabilities_disabled)
                        DetectionLayerState.CONDITIONAL ->
                            stringResource(R.string.detection_capabilities_conditional)
                    }
                }
                val reason = when (layer.id) {
                    "signed-multi-hash-database" -> SecurityText.hashStatus(hashDatabaseCapability).resolve(context)
                    "yara-dex-and-assets" -> stringResource(
                        if (BundledYaraEngine.capability.active) R.string.coverage_rules_body
                        else R.string.coverage_rules_unavailable
                    )
                    "tflite-permission-model" -> when (mlReadiness) {
                        MachineLearningScanner.Availability.RESEARCH_CANDIDATE ->
                            stringResource(R.string.ml_research_only_body)
                        MachineLearningScanner.Availability.VALIDATED_ADVISORY ->
                            stringResource(R.string.ml_active_body)
                        MachineLearningScanner.Availability.PRODUCTION ->
                            stringResource(R.string.ml_production_body)
                        MachineLearningScanner.Availability.UNAVAILABLE ->
                            stringResource(R.string.coverage_model_body)
                    }
                    else -> stringResource(copy.second)
                }
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    Column(
                        Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            stringResource(copy.first),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            statusText,
                            modifier = if (layer.id == "tflite-permission-model") {
                                Modifier.testTag("detection-capabilities.ml-status")
                            } else {
                                Modifier
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            reason,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        item(key = "import-yara-rules") {
            OutlinedButton(
                onClick = { runWhenStarted(onImportYaraRulesForReview) },
                modifier = Modifier.fillMaxWidth().testTag("detection-capabilities.import-yara")
            ) {
                Text(stringResource(R.string.detection_capabilities_import_yara))
            }
        }
    }
}
