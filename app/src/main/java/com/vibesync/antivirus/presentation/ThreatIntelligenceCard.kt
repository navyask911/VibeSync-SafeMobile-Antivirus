package com.vibesync.antivirus.presentation

import android.content.Intent
import android.net.Uri
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Insights
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.platform.testTag
import com.vibesync.antivirus.R
import com.vibesync.antivirus.ui.components.CyberCard
import java.time.Instant
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.text.NumberFormat
import java.util.Locale

private const val LIVE_DASHBOARD_URL = "https://navyask911.github.io/safemobile-Antivirus-Trained-ML-Data-of-Android-malware/"

@Composable
internal fun ThreatIntelligenceCard(
    state: ThreatIntelligenceUiState = ThreatIntelligenceUiState(),
    onRefresh: () -> Unit = {},
    showRefreshAction: Boolean = false,
    showDeviceTitle: Boolean = true
) {
    ThreatIntelligenceCardContent(state, onRefresh, showRefreshAction, showDeviceTitle)
}

/** Release research statistics and this device's local feed state are deliberately shown separately. */
@Composable
internal fun ThreatIntelligenceCardContent(
    state: ThreatIntelligenceUiState,
    onRefresh: () -> Unit = {},
    showRefreshAction: Boolean = false,
    showDeviceTitle: Boolean = true
) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    val configuration = LocalConfiguration.current
    val locale = configuration.locales[0]
    // Resolve on recomposition so a system timezone change is reflected after refresh.
    val zone = ZoneId.systemDefault()
    val integers = remember(locale) { NumberFormat.getIntegerInstance(locale) }
    val percent = remember(locale) {
        NumberFormat.getPercentInstance(locale).apply { maximumFractionDigits = 2 }
    }
    CyberCard(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = colors.surface)) {
        Column(Modifier.background(Brush.linearGradient(listOf(
            colors.primaryContainer.copy(alpha = 0.55f), colors.surface
        ))).padding(18.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.background(colors.primary.copy(alpha = 0.12f), RoundedCornerShape(14.dp))
                    .padding(12.dp), contentAlignment = Alignment.Center) {
                    Icon(Icons.Outlined.Hub, contentDescription = null, tint = colors.primary,
                        modifier = Modifier.size(26.dp))
                }
                Text(stringResource(R.string.threat_intelligence_title), modifier = Modifier.weight(1f).semantics { heading() },
                    style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
            val release = state.releaseStats
            if (release == null) {
                Text(
                    when {
                        state.statsSyncPending -> stringResource(R.string.threat_intelligence_sync_pending)
                        state.statsSyncRunning -> stringResource(R.string.threat_intelligence_sync_running)
                        state.releaseStatsLoaded -> stringResource(R.string.threat_intelligence_unavailable)
                        else -> stringResource(R.string.threat_intelligence_updating)
                    },
                    style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant
                )
                IntelligenceTextRow(
                    stringResource(R.string.threat_intelligence_last_checked),
                    stringResource(R.string.threat_intelligence_sync_not_synced)
                )
            } else {
                IntelligenceMetric(
                    R.string.threat_intelligence_accuracy_research,
                    percent.format(release.accuracyFraction),
                    Icons.Outlined.Insights,
                    stringResource(R.string.threat_intelligence_accuracy_caveat)
                )
                IntelligenceTextRow(
                    stringResource(R.string.threat_intelligence_last_checked),
                    release.lastSyncEpochMs?.let { formatFeedTimestamp(it, locale, zone) }
                        ?: stringResource(R.string.threat_intelligence_sync_not_synced)
                )
                if (state.statsSyncPending) {
                    Text(stringResource(R.string.threat_intelligence_sync_pending),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                } else if (state.statsSyncRunning) {
                    Text(stringResource(R.string.threat_intelligence_sync_running),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                }
                release.modelVersion?.let {
                    Text(stringResource(R.string.threat_intelligence_model_version, it),
                        style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
                }
            }

            if (state.feedStateLoaded) {
                HorizontalDivider(color = colors.primary.copy(alpha = 0.15f))
                if (showDeviceTitle) {
                    Text(stringResource(R.string.threat_intelligence_device_title), style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold)
                }
                IntelligenceTextRow(stringResource(R.string.threat_intelligence_active_local_indicators),
                    state.activeLocalIndicatorCount?.let { integers.format(it.toLong()) } ?: stringResource(R.string.threat_intelligence_not_available))
                val status = feedStatusLabel(state, locale)
                IntelligenceTextRow(stringResource(R.string.threat_intelligence_configured_feed_status), status)
                val lastSuccess = when (state.feedRemoteMode) {
                    ThreatFeedRemoteMode.OFFLINE_BUILD -> stringResource(R.string.threat_intelligence_feed_not_used_offline)
                    ThreatFeedRemoteMode.NOT_CONFIGURED ->
                        stringResource(R.string.threat_intelligence_feed_not_configured_last_sync)
                    ThreatFeedRemoteMode.CONSENT_DISABLED ->
                        stringResource(R.string.threat_intelligence_feed_consent_disabled_last_sync)
                    ThreatFeedRemoteMode.VERIFICATION_KEY_UNAVAILABLE ->
                        stringResource(R.string.threat_intelligence_feed_key_missing_last_sync)
                    ThreatFeedRemoteMode.ENABLED -> (state.feedLastSyncEpochMs ?: state.feedLastSuccessAt)?.let {
                        formatFeedTimestamp(it, locale, zone)
                    } ?: stringResource(R.string.threat_intelligence_feed_never_synced)
                }
                IntelligenceTextRow(stringResource(R.string.threat_intelligence_last_successful_sync), lastSuccess)
                state.feedServerPublishedAt?.let {
                    IntelligenceTextRow(
                        stringResource(R.string.threat_intelligence_feed_published_at),
                        formatResearchTimestamp(it, locale, zone)
                    )
                }
                state.feedLastAttemptAt?.let {
                    IntelligenceTextRow(stringResource(R.string.threat_intelligence_last_sync_attempt),
                        formatFeedTimestamp(it, locale, zone))
                }
                state.feedImportedCount?.let {
                    IntelligenceTextRow(stringResource(R.string.threat_intelligence_indicators_imported),
                        integers.format(it.toLong()))
                }
                Text(
                    if (state.feedSyncPending && state.feedRemoteMode == ThreatFeedRemoteMode.ENABLED) {
                        stringResource(R.string.threat_intelligence_feed_pending_note)
                    } else {
                        feedModeNote(state.feedRemoteMode)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant
                )
                state.feedSyncError?.takeIf {
                    it.isNotBlank() && state.feedRemoteMode == ThreatFeedRemoteMode.ENABLED &&
                        (state.feedSyncStatus == "FAILED" || state.feedSyncStatus == "RETRY")
                }?.let {
                    Text(stringResource(R.string.threat_intelligence_latest_sync_note, it),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                }
                if (state.feedIsStale && state.feedRemoteMode == ThreatFeedRemoteMode.ENABLED) {
                    Text(stringResource(R.string.threat_intelligence_feed_stale),
                        style = MaterialTheme.typography.labelSmall, color = colors.tertiary)
                }
            }

            if (showRefreshAction) {
                TextButton(
                    onClick = onRefresh,
                    enabled = !state.isRefreshing && !state.statsSyncPending && !state.statsSyncRunning,
                    modifier = Modifier.align(Alignment.Start).testTag("threat-intelligence.refresh")
                ) {
                    Text(if (state.isRefreshing || state.statsSyncPending || state.statsSyncRunning)
                        stringResource(R.string.threat_intelligence_refreshing_button)
                        else stringResource(R.string.threat_intelligence_refresh_button))
                }
                when (state.refreshFeedback) {
                    ThreatIntelligenceRefreshFeedback.NONE -> Unit
                    ThreatIntelligenceRefreshFeedback.RELOADED -> Text(
                        stringResource(R.string.threat_intelligence_refresh_reloaded),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    ThreatIntelligenceRefreshFeedback.NO_VERIFIED_SNAPSHOT -> Text(
                        stringResource(R.string.threat_intelligence_refresh_no_snapshot),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    ThreatIntelligenceRefreshFeedback.FAILED -> Text(
                        stringResource(R.string.threat_intelligence_refresh_failed),
                        style = MaterialTheme.typography.bodySmall, color = colors.error)
                }
                when (state.statsSyncStatus) {
                    com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.IDLE -> Unit
                    com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.RUNNING ->
                        if (!state.statsSyncRunning) Text(
                            stringResource(R.string.threat_intelligence_sync_running),
                            style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.UPDATED -> Text(
                        stringResource(R.string.threat_intelligence_stats_updated),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.UNCHANGED -> Text(
                        stringResource(R.string.threat_intelligence_stats_unchanged),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.RETRYING,
                    com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.FAILED -> {
                        Text(
                            if (state.statsSyncStatus ==
                                com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.RETRYING) {
                                stringResource(R.string.threat_intelligence_stats_retrying)
                            } else {
                                stringResource(R.string.threat_intelligence_stats_failed)
                            },
                            style = MaterialTheme.typography.bodySmall, color = colors.error)
                        state.statsSyncError?.takeIf { it.isNotBlank() }?.let {
                            Text(it, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                        }
                    }
                }
            }

            HorizontalDivider(color = colors.primary.copy(alpha = 0.15f))
            TextButton(onClick = {
                // Informational and user-initiated only; scanning stays offline.
                // The OS opens the external browser, not an in-app WebView.
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(LIVE_DASHBOARD_URL))
                    .addCategory(Intent.CATEGORY_BROWSABLE)
                runCatching { context.startActivity(intent) }
            }, modifier = Modifier.align(Alignment.Start)) {
                Text(stringResource(R.string.threat_intelligence_live_dashboard_link),
                    style = MaterialTheme.typography.labelMedium)
            }
            Text(
                stringResource(R.string.threat_intelligence_research_note),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun feedStatusLabel(state: ThreatIntelligenceUiState, locale: Locale): String {
    val status = when (state.feedRemoteMode) {
        ThreatFeedRemoteMode.OFFLINE_BUILD -> stringResource(R.string.threat_intelligence_feed_offline_status)
        ThreatFeedRemoteMode.NOT_CONFIGURED -> stringResource(R.string.threat_intelligence_feed_not_configured_status)
        ThreatFeedRemoteMode.CONSENT_DISABLED -> stringResource(R.string.threat_intelligence_feed_consent_disabled_status)
        ThreatFeedRemoteMode.VERIFICATION_KEY_UNAVAILABLE -> stringResource(R.string.threat_intelligence_feed_key_missing_status)
        ThreatFeedRemoteMode.ENABLED -> state.feedSyncStatus?.replace('_', ' ')?.uppercase(locale)
            ?: if (state.feedSyncPending) stringResource(R.string.threat_intelligence_feed_pending_status)
            else stringResource(R.string.threat_intelligence_feed_awaiting_status)
    }
    return status
}

@Composable
private fun feedModeNote(mode: ThreatFeedRemoteMode): String = when (mode) {
    ThreatFeedRemoteMode.OFFLINE_BUILD -> stringResource(R.string.threat_intelligence_feed_offline_note)
    ThreatFeedRemoteMode.NOT_CONFIGURED -> stringResource(R.string.threat_intelligence_feed_not_configured_note)
    ThreatFeedRemoteMode.CONSENT_DISABLED -> stringResource(R.string.threat_intelligence_feed_consent_disabled_note)
    ThreatFeedRemoteMode.VERIFICATION_KEY_UNAVAILABLE -> stringResource(R.string.threat_intelligence_feed_key_missing_note)
    ThreatFeedRemoteMode.ENABLED -> stringResource(R.string.threat_intelligence_feed_enabled_note)
}

private fun formatResearchTimestamp(value: String, locale: Locale, zone: ZoneId): String {
    val dateTimeFormatter = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withLocale(locale).withZone(zone)
    val instant = runCatching { OffsetDateTime.parse(value).toInstant() }.getOrNull()
    if (instant != null) return dateTimeFormatter.format(instant)
    return runCatching {
        DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale).format(LocalDate.parse(value))
    }.getOrElse { value }
}

private fun formatFeedTimestamp(timestamp: Long, locale: Locale, zone: ZoneId): String =
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withLocale(locale).withZone(zone).format(Instant.ofEpochMilli(timestamp))

@Composable
private fun IntelligenceTextRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            modifier = Modifier.weight(0.46f).widthIn(min = 0.dp),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            softWrap = false
        )
        Text(
            value,
            modifier = Modifier.weight(0.54f).widthIn(min = 0.dp),
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.End,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            softWrap = false
        )
    }
}

@Composable
private fun IntelligenceMetric(
    @StringRes label: Int,
    value: String,
    icon: ImageVector,
    supportingText: String? = null
) {
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(22.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(stringResource(label), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            supportingText?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}
