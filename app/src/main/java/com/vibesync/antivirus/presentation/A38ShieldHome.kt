package com.vibesync.antivirus.presentation

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Psychology
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vibesync.antivirus.BuildConfig
import com.vibesync.antivirus.R
import com.vibesync.antivirus.core.engine.BundledYaraEngine
import com.vibesync.antivirus.core.security.SecurityVerificationState
import com.vibesync.antivirus.core.security.SecurityVerificationStatus
import com.vibesync.antivirus.ui.theme.SecurityTokens

@Composable
internal fun A38ShieldHome(
    isDark: Boolean,
    securityScore: Int,
    isPro: Boolean,
    activeGuards: Int,
    totalGuardChecks: Int,
    isScanning: Boolean,
    onStartScan: () -> Unit,
    folderMonitorActive: Boolean,
    monitoredFolderCount: Int,
    hashDatabaseActive: Boolean,
    signedThreatIndicatorCount: Int,
    yaraEngineActive: Boolean,
    integrityState: SecurityVerificationState,
    advisorState: ProtectionAdvisorState,
    onOpenAdvisorIssue: (AdvisorIssueItem) -> Unit,
    onSnoozeAdvisorIssue: (String) -> Unit,
    onRestoreAdvisorIssue: (String) -> Unit,
    liveSentinelActive: Boolean,
    posturePassed: Int?,
    quarantinedFilesCount: Int,
    onOpenSetup: () -> Unit,
    onOpenLiveSentinel: () -> Unit,
    onOpenPosture: () -> Unit,
    onOpenDetection: () -> Unit,
    onOpenThreatDb: () -> Unit,
    onOpenPrivacy: () -> Unit,
    onOpenSettings: () -> Unit,
    threatIntelligenceState: ThreatIntelligenceUiState,
    onRefreshThreatIntelligence: () -> Unit,
    mlReadinessLabel: String,
    mlReadinessBadge: String,
    yaraRuleCount: Int
) {
    val scheme = MaterialTheme.colorScheme
    val foreground = scheme.onSurface
    val muted = if (isDark) scheme.onSurfaceVariant else SecurityTokens.mutedText
    val green = if (isDark) Color(0xFF34D399) else SecurityTokens.brandGreen
    val mintBackground = if (isDark) green.copy(alpha = 0.16f) else SecurityTokens.mintBackground
    val mintForeground = if (isDark) Color(0xFFBBF7D0) else SecurityTokens.mintForeground
    val guardCapacity = totalGuardChecks.coerceAtLeast(0)
    val activeGuardCount = activeGuards.coerceIn(0, guardCapacity)
    val activeYaraRules = if (yaraEngineActive) yaraRuleCount.coerceAtLeast(0) else 0
    val activeIndicators = if (hashDatabaseActive) signedThreatIndicatorCount.coerceAtLeast(0) else 0
    val feedMode = when (threatIntelligenceState.feedRemoteMode) {
        ThreatFeedRemoteMode.OFFLINE_BUILD -> stringResource(R.string.threat_intelligence_feed_offline_status)
        ThreatFeedRemoteMode.NOT_CONFIGURED -> stringResource(R.string.threat_intelligence_feed_not_configured_status)
        ThreatFeedRemoteMode.CONSENT_DISABLED -> stringResource(R.string.threat_intelligence_feed_consent_disabled_status)
        ThreatFeedRemoteMode.VERIFICATION_KEY_UNAVAILABLE -> stringResource(R.string.threat_intelligence_feed_key_missing_status)
        ThreatFeedRemoteMode.ENABLED -> threatIntelligenceState.feedSyncStatus?.replace('_', ' ')
            ?: stringResource(R.string.threat_intelligence_feed_awaiting_status)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(scheme.background)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 480.dp)
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Surface(
                    modifier = Modifier.size(40.dp),
                    color = mintBackground,
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            Icons.Outlined.Shield,
                            contentDescription = null,
                            tint = green,
                            modifier = Modifier.size(24.dp)
                        )
                    }
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(3.dp)
                ) {
                    Text(
                        stringResource(R.string.a38_hub_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = foreground
                    )
                    Text(
                        stringResource(R.string.a38_hub_subtitle),
                        style = MaterialTheme.typography.bodySmall,
                        color = muted
                    )
                }
            }

            A38SurfaceCard {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    A38ScoreRing(score = securityScore, isDark = isDark)
                    Surface(
                        color = mintBackground,
                        shape = CircleShape
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                Icons.Outlined.Shield,
                                contentDescription = null,
                                tint = mintForeground,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                if (isPro) "${stringResource(R.string.a38_status_label)} · PRO" else stringResource(R.string.a38_status_label),
                                color = mintForeground,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                    Text(
                        stringResource(R.string.a38_score_title),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = foreground
                    )
                    Text(
                        stringResource(R.string.a38_score_description),
                        style = MaterialTheme.typography.bodyMedium,
                        color = muted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        stringResource(
                            R.string.a38_score_meta,
                            activeGuardCount,
                            guardCapacity,
                            BuildConfig.VERSION_NAME
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        color = muted
                    )
                    Button(
                        onClick = onStartScan,
                        enabled = !isScanning,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = androidx.compose.foundation.layout.PaddingValues(
                            horizontal = 18.dp,
                            vertical = 14.dp
                        )
                    ) {
                        if (isScanning) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                        } else {
                            Icon(Icons.Outlined.Security, contentDescription = null)
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            stringResource(
                                if (isScanning) R.string.scan_running else R.string.security_scan_now
                            )
                        )
                    }
                }
            }

            SecurityAdvisorScreen(
                state = advisorState,
                onOpenIssue = onOpenAdvisorIssue,
                onSnooze = onSnoozeAdvisorIssue,
                onRestore = onRestoreAdvisorIssue,
                showScoreSummary = false
            )

            V17PlayProtectStatusCard(isDark)

            A38SectionHeading(
                title = stringResource(R.string.a38_why_title),
                subtitle = null,
                icon = Icons.Outlined.Shield,
                tint = green
            )
            A38FeatureCard(
                title = stringResource(R.string.a38_privacy_title),
                description = stringResource(R.string.a38_privacy_description),
                badge = stringResource(R.string.a38_badge_on_device),
                icon = Icons.Outlined.Lock,
                tint = green,
                isDark = isDark,
                onClick = onOpenPrivacy
            )
            A38FeatureCard(
                title = stringResource(R.string.a38_sentinel_title),
                description = stringResource(
                    R.string.a38_sentinel_description
                ) + " " + stringResource(R.string.ui_sentinel_best_effort),
                badge = when {
                    folderMonitorActive -> stringResource(R.string.a38_badge_folders, monitoredFolderCount)
                    liveSentinelActive -> stringResource(R.string.a38_badge_install_active)
                    else -> stringResource(R.string.a38_badge_on_demand)
                },
                icon = Icons.Outlined.FolderOpen,
                tint = green,
                isDark = isDark,
                onClick = onOpenLiveSentinel
            )
            A38FeatureCard(
                title = stringResource(R.string.a38_posture_title),
                description = stringResource(R.string.a38_posture_description),
                badge = if (posturePassed != null) stringResource(R.string.a38_badge_report_ready) else stringResource(R.string.a38_badge_check),
                icon = Icons.Outlined.Smartphone,
                tint = scheme.secondary,
                isDark = isDark,
                onClick = onOpenPosture
            )
            A38FeatureCard(
                title = stringResource(R.string.a38_engine_title),
                description = stringResource(R.string.a38_engine_description) + " " +
                    (if (hashDatabaseActive) stringResource(R.string.a38_hash_db_active, activeIndicators) else stringResource(R.string.a38_hash_db_inactive)) +
                    " · " +
                    (if (yaraEngineActive) stringResource(R.string.a38_yara_active, activeYaraRules) else stringResource(R.string.a38_yara_inactive)) +
                    " · " + mlReadinessLabel,
                badge = mlReadinessBadge,
                icon = Icons.Outlined.Psychology,
                tint = scheme.secondary,
                isDark = isDark,
                onClick = onOpenDetection
            )
            A38FeatureCard(
                title = stringResource(R.string.a38_vault_title),
                description = stringResource(R.string.a38_vault_description),
                badge = if (quarantinedFilesCount > 0) stringResource(R.string.a38_badge_isolated, quarantinedFilesCount) else stringResource(R.string.a38_badge_ready),
                icon = Icons.Outlined.Storage,
                tint = green,
                isDark = isDark,
                onClick = onOpenThreatDb
            )

            A38SurfaceCard {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Icon(
                        Icons.Outlined.Security,
                        contentDescription = null,
                        tint = green,
                        modifier = Modifier.size(22.dp)
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            stringResource(R.string.a38_android_notice_title),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = foreground
                        )
                        Text(
                            stringResource(R.string.a38_android_notice_description),
                            style = MaterialTheme.typography.bodySmall,
                            color = muted
                        )
                    }
                }
            }

            A38SectionHeading(
                title = stringResource(R.string.a38_threat_world_title),
                subtitle = stringResource(R.string.a38_threat_world_subtitle),
                icon = Icons.Outlined.Hub,
                tint = green
            )
            BenchmarkResultsPanel()
            A38SurfaceCard {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        stringResource(R.string.threat_intelligence_device_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = foreground
                    )
                    A38MetricRow(
                        label = stringResource(R.string.a38_local_indicators),
                        value = activeIndicators.toString()
                    )
                    A38MetricRow(
                        label = stringResource(R.string.a38_yara_rules),
                        value = activeYaraRules.toString()
                    )
                    A38MetricRow(
                        label = stringResource(R.string.a38_feed_mode),
                        value = feedMode
                    )
                }
            }
            ThreatIntelligenceCard(
                state = threatIntelligenceState,
                onRefresh = onRefreshThreatIntelligence,
                showRefreshAction = true
            )

            if (activeGuardCount < guardCapacity) {
                A38SurfaceCard {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(role = Role.Button, onClick = onOpenSetup)
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            Icons.Outlined.Tune,
                            contentDescription = null,
                            tint = scheme.tertiary,
                            modifier = Modifier.size(24.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                stringResource(R.string.a38_protection_setup_title, activeGuardCount, guardCapacity),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = foreground
                            )
                            Text(
                                stringResource(R.string.a38_protection_setup_description),
                                style = MaterialTheme.typography.bodySmall,
                                color = muted
                            )
                        }
                        OutlinedButton(onClick = onOpenSetup, shape = RoundedCornerShape(12.dp)) {
                            Text(stringResource(R.string.ui_sentinel_setup))
                        }
                    }
                }
            }

            A38IntegrityStatus(
                integrityState = integrityState,
                onClick = onOpenSettings
            )
        }
    }
}

@Composable
private fun A38ScoreRing(score: Int, isDark: Boolean) {
    val scheme = MaterialTheme.colorScheme
    val progress by animateFloatAsState(
        targetValue = score.coerceIn(0, 100) / 100f,
        animationSpec = tween(500),
        label = "a38-protection-score"
    )
    val track = if (isDark) scheme.outlineVariant else SecurityTokens.cardBorder
    val active = if (isDark) Color(0xFF34D399) else SecurityTokens.activeGreen
    Box(
        modifier = Modifier.size(180.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val stroke = 14.dp.toPx()
            val arcSize = androidx.compose.ui.geometry.Size(
                size.width - stroke,
                size.height - stroke
            )
            val topLeft = Offset(stroke / 2f, stroke / 2f)
            drawArc(
                color = track,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            drawArc(
                color = active,
                startAngle = -90f,
                sweepAngle = progress * 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                score.coerceIn(0, 100).toString(),
                style = MaterialTheme.typography.displayLarge.copy(
                    fontSize = 48.sp,
                    lineHeight = 54.sp
                ),
                fontWeight = FontWeight.ExtraBold,
                color = scheme.onSurface
            )
            Text(
                stringResource(R.string.a38_score_label),
                style = MaterialTheme.typography.labelSmall.copy(
                    letterSpacing = 0.8.sp
                ),
                color = scheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun A38SurfaceCard(content: @Composable () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = scheme.surface,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, if (scheme.background == Color.White) SecurityTokens.cardBorder else scheme.outlineVariant),
        shadowElevation = 1.dp
    ) {
        content()
    }
}

@Composable
private fun A38SectionHeading(
    title: String,
    subtitle: String?,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Surface(
            modifier = Modifier.size(40.dp),
            color = tint.copy(alpha = 0.12f),
            shape = RoundedCornerShape(12.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(22.dp))
            }
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface
            )
            if (subtitle != null) {
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun A38FeatureCard(
    title: String,
    description: String,
    badge: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    isDark: Boolean,
    onClick: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(role = Role.Button, onClick = onClick),
        color = scheme.surface,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, if (isDark) scheme.outlineVariant else SecurityTokens.cardBorder),
        shadowElevation = 1.dp
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                modifier = Modifier.size(40.dp),
                color = tint.copy(alpha = 0.12f),
                shape = RoundedCornerShape(12.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(21.dp))
                }
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        title,
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = scheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Surface(
                        color = tint.copy(alpha = 0.12f),
                        shape = CircleShape
                    ) {
                        Text(
                            badge,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = tint,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Text(
                    description,
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun A38MetricRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            label,
            modifier = Modifier.weight(1f),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            value,
            modifier = Modifier.padding(start = 12.dp),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun A38IntegrityStatus(
    integrityState: SecurityVerificationState,
    onClick: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val (label, tint) = when (integrityState.status) {
        SecurityVerificationStatus.VERIFIED -> R.string.play_integrity_status_verified to Color(0xFF16A34A)
        SecurityVerificationStatus.NOT_VERIFIED -> R.string.play_integrity_status_not_verified to scheme.error
        SecurityVerificationStatus.REQUESTING_TOKEN -> R.string.play_integrity_status_requesting to scheme.tertiary
        SecurityVerificationStatus.AWAITING_SERVER_VERDICT -> R.string.play_integrity_status_server_unconfigured to scheme.onSurfaceVariant
        SecurityVerificationStatus.ERROR -> R.string.play_integrity_status_error to scheme.error
        SecurityVerificationStatus.NOT_CHECKED -> R.string.play_integrity_status_not_checked to scheme.onSurfaceVariant
        SecurityVerificationStatus.LOCAL_BASELINE_PASSED -> R.string.device_integrity_status_local_passed to Color(0xFF16A34A)
        SecurityVerificationStatus.LOCAL_BASELINE_FAILED -> R.string.device_integrity_status_local_failed to scheme.error
        SecurityVerificationStatus.LOCAL_BASELINE_INCONCLUSIVE -> R.string.play_integrity_status_error to scheme.onSurfaceVariant
    }
    Surface(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp))
            .clickable(role = Role.Button, onClick = onClick),
        color = scheme.surface,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        shadowElevation = 1.dp
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                if (integrityState.integrityCheckPassed == true) Icons.Outlined.Shield else Icons.Outlined.Security,
                contentDescription = null,
                tint = tint,
                modifier = Modifier.size(22.dp)
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    stringResource(R.string.device_integrity_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = scheme.onSurface
                )
                Text(
                    stringResource(label),
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant
                )
            }
        }
    }
}
