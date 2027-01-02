package com.vibesync.antivirus.presentation

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import com.vibesync.antivirus.R
import com.vibesync.antivirus.core.engine.ScanResult
import com.vibesync.antivirus.core.engine.ScanVerdict
import com.vibesync.antivirus.core.hashdb.HashDatabaseCapability
import com.vibesync.antivirus.core.security.SecurityVerificationState
import com.vibesync.antivirus.ui.theme.AppTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DashboardWiringTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val context
        get() = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext

    private fun render(content: @Composable () -> Unit) {
        composeRule.setContent {
            SafeMobileTheme(theme = AppTheme.MIDNIGHT) {
                Box(Modifier.fillMaxSize()) { content() }
            }
        }
    }

    @Test
    fun shieldSetupBannerOpensUnifiedPermissionChecklist() {
        var opened = false
        render {
            V17ShieldScreen(
                isDark = true,
                securityScore = 72,
                isPro = false,
                activeGuards = 2,
                totalGuardChecks = 3,
                isScanning = false,
                onStartScan = {},
                folderMonitorActive = false,
                monitoredFolderCount = 0,
                hashDatabaseActive = true,
                signedThreatIndicatorCount = 0,
                yaraEngineActive = true,
                integrityState = SecurityVerificationState(),
                advisorState = ProtectionAdvisorState(score = 100, pendingCount = 0, issues = emptyList()),
                onOpenAdvisorIssue = {},
                onSnoozeAdvisorIssue = {},
                onRestoreAdvisorIssue = {},
                liveSentinelActive = false,
                posturePassed = null,
                quarantinedFilesCount = 0,
                onOpenSetup = { opened = true },
                onOpenLiveSentinel = {},
                onOpenPosture = {},
                onOpenDetection = {},
                onOpenThreatDb = {}
            )
        }

        composeRule.onNodeWithText("Protection setup: 2/3 checks active")
            .performScrollTo().performClick()
        assertTrue(opened)
    }

    @Test
    fun shieldBentoTilesOpenTheirMappedDestinations() {
        var destination = ""
        render {
            V17ShieldScreen(
                isDark = true,
                securityScore = 85,
                isPro = true,
                activeGuards = 3,
                totalGuardChecks = 6,
                isScanning = false,
                onStartScan = { destination = "scan" },
                folderMonitorActive = true,
                monitoredFolderCount = 2,
                hashDatabaseActive = true,
                signedThreatIndicatorCount = 2,
                yaraEngineActive = true,
                integrityState = SecurityVerificationState(),
                advisorState = ProtectionAdvisorState(score = 100, pendingCount = 0, issues = emptyList()),
                onOpenAdvisorIssue = {},
                onSnoozeAdvisorIssue = {},
                onRestoreAdvisorIssue = {},
                liveSentinelActive = true,
                posturePassed = 7,
                quarantinedFilesCount = 1,
                onOpenSetup = {},
                onOpenLiveSentinel = { destination = "sentinel" },
                onOpenPosture = { destination = "posture" },
                onOpenDetection = { destination = "capabilities" },
                onOpenThreatDb = { destination = "quarantine" }
            )
        }

        composeRule.onNodeWithText(context.getString(R.string.security_scan_now))
            .performScrollTo().performClick()
        assertEquals("scan", destination)
        destination = ""

        listOf(
            "Folder & File Sentinel" to "sentinel",
            "Device Posture" to "posture",
            "Detection Engine Status" to "capabilities",
            "Threat DB & Vault" to "quarantine"
        ).forEach { (label, expected) ->
            composeRule.onNodeWithText(label).performScrollTo().performClick()
            assertEquals(expected, destination)
        }
    }

    @Test
    fun shieldDashboardReportsResearchCandidateWithoutCallingItActiveProtection() {
        render {
            V17ShieldScreen(
                isDark = true,
                securityScore = 72,
                isPro = false,
                activeGuards = 2,
                totalGuardChecks = 3,
                isScanning = false,
                onStartScan = {},
                folderMonitorActive = false,
                monitoredFolderCount = 0,
                hashDatabaseActive = false,
                signedThreatIndicatorCount = 0,
                yaraEngineActive = false,
                integrityState = SecurityVerificationState(),
                advisorState = ProtectionAdvisorState(score = 100, pendingCount = 0, issues = emptyList()),
                onOpenAdvisorIssue = {},
                onSnoozeAdvisorIssue = {},
                onRestoreAdvisorIssue = {},
                liveSentinelActive = false,
                posturePassed = null,
                quarantinedFilesCount = 0,
                onOpenSetup = {},
                onOpenLiveSentinel = {},
                onOpenPosture = {},
                onOpenDetection = {},
                onOpenThreatDb = {},
                threatIntelligenceState = ThreatIntelligenceUiState(
                    feedStateLoaded = true,
                    activeLocalIndicatorCount = 42
                )
            )
        }

        composeRule.onNodeWithText(
            context.getString(R.string.ml_engine_research_status),
            substring = true
        ).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("ML RESEARCH ONLY").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(
            context.getString(R.string.threat_intelligence_title),
            substring = true
        ).performScrollTo().assertIsDisplayed()
        listOf(
            context.getString(R.string.threat_intelligence_device_title),
            context.getString(R.string.a38_threat_world_title),
            context.getString(R.string.a38_benchmark_title)
        ).forEach { obsoleteTitle ->
            assertTrue(
                composeRule.onAllNodesWithText(obsoleteTitle).fetchSemanticsNodes().isEmpty()
            )
        }
    }

    @Test
    fun detectionCapabilitiesReportsResearchCandidateAsNotActiveInScans() {
        var importRequested = false
        render {
            DetectionCapabilitiesScreen(
                hashDatabaseCapability = HashDatabaseCapability(
                    enabled = false,
                    reason = "No signed definitions are installed."
                ),
                initialSyncPending = false,
                onImportYaraRulesForReview = { importRequested = true }
            )
        }

        // DetectionCapabilitiesScreen uses a LazyColumn. Scroll the list to a
        // stable model-card title first so the off-screen item is composed before
        // querying the asynchronous ML readiness text.
        val detectionList = composeRule.onNode(hasScrollAction())
        detectionList.performScrollToNode(
            hasText(context.getString(R.string.coverage_model_title))
        )

        val researchStatus = context.getString(R.string.ml_engine_research_status)
        val researchOnlyBody = context.getString(R.string.ml_research_only_body)
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText(researchStatus, substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        detectionList.performScrollToNode(hasText(researchStatus, substring = true))
        composeRule.onNodeWithText(researchStatus, substring = true).assertIsDisplayed()

        detectionList.performScrollToNode(hasText(researchOnlyBody, substring = true))
        composeRule.onNodeWithText(researchOnlyBody, substring = true).assertIsDisplayed()

        val importYaraText = context.getString(R.string.detection_capabilities_import_yara)
        detectionList.performScrollToNode(hasText(importYaraText))
        composeRule.onNodeWithText(importYaraText).performClick()
        assertTrue(importRequested)
    }

    @Test
    fun scanLabQuickAndDeepModesInvokeTheCorrectExistingScanActions() {
        var quickScans = 0
        var deepScans = 0
        render {
            V17ScanLabScreen(
                isDark = true,
                state = SafeMobileUiState(),
                onStartQuickScan = { quickScans++ },
                onStartDeepScan = { deepScans++ },
                onCancelScan = {},
                onUninstall = {},
                onAppInfo = {},
                onQuarantine = {},
                onTrust = {},
                onRemoveTrust = {}
            )
        }

        composeRule.onNodeWithText(context.getString(com.vibesync.antivirus.R.string.scan_installed)).performScrollTo().performClick()
        composeRule.onNodeWithText("Deep Storage (Worker)").performScrollTo().performClick()
        composeRule.onNodeWithText(context.getString(com.vibesync.antivirus.R.string.cleaner_scan_storage)).performScrollTo().performClick()

        assertEquals(1, quickScans)
        assertEquals(1, deepScans)
    }

    @Test
    fun scanResultExpandsTheFourLayerEnsembleBreakdown() {
        val result = ScanResult(
            packageOrPath = "com.example.ensemble",
            displayName = "Ensemble sample",
            sha256 = null,
            md5 = null,
            verdict = ScanVerdict.SUSPICIOUS,
            reasons = listOf("Review required"),
            durationMs = 14L,
            packageName = "com.example.ensemble"
        )
        render {
            V17ScanLabScreen(
                isDark = true,
                state = SafeMobileUiState(results = listOf(result)),
                onStartQuickScan = {},
                onStartDeepScan = {},
                onCancelScan = {},
                onUninstall = {},
                onAppInfo = {},
                onQuarantine = {},
                onTrust = {},
                onRemoveTrust = {}
            )
        }

        composeRule.onNodeWithText("Ensemble sample").performScrollTo().performClick()
        composeRule.onNodeWithText("ThreatEnsembleEvaluator", substring = true).assertIsDisplayed()
        composeRule.onNodeWithText("1. SHA-256 Hash").assertIsDisplayed()
        composeRule.onNodeWithText("2. YARA Rules").assertIsDisplayed()
        composeRule.onNodeWithText("3. ML Behavioral Model").assertIsDisplayed()
        composeRule.onNodeWithText("4. Static / DEX Heuristics · No findings").assertIsDisplayed()
    }

    @Test
    fun threatIntelligenceCardRendersLiveFeedStateAndManualRefresh() {
        var refreshCount = 0
        val statsState = ThreatIntelligenceUiState(
            releaseStats = ThreatIntelligenceReleaseStatsUi(
                totalMalwareSamples = 5560L,
                accuracyFraction = 0.9745,
                totalDownloads = 12000L,
                lastUpdated = "2026-11-20T00:00:00Z",
                isStale = false
            ),
            releaseStatsLoaded = true,
            activeLocalIndicatorCount = 42,
            feedStateLoaded = true,
            feedRemoteMode = ThreatFeedRemoteMode.ENABLED,
            feedSyncStatus = "SUCCESS",
            feedLastSuccessAt = 1_800_000_000_000L,
            feedImportedCount = 42
        )
        render {
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                ThreatIntelligenceCardContent(
                    state = statsState,
                    onRefresh = { refreshCount++ },
                    showRefreshAction = true
                )
            }
        }

        composeRule.onNodeWithText("On-device threat intelligence").assertIsDisplayed()
        composeRule.onNodeWithText("Active local indicators").assertIsDisplayed()
        composeRule.onNodeWithText("SUCCESS").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("threat-intelligence.refresh")
            .performScrollTo()
            .assertIsDisplayed()
            .assertIsEnabled()
            .performClick()
        assertEquals(1, refreshCount)
    }

    @Test
    fun unconfiguredFeedIsNotMisreportedAsAnUnsuccessfulStatsRefresh() {
        var refreshCount = 0
        val statsState = ThreatIntelligenceUiState(
            releaseStats = ThreatIntelligenceReleaseStatsUi(
                totalMalwareSamples = 5_574L,
                accuracyFraction = 0.9745,
                totalDownloads = 2_515L,
                lastUpdated = "2026-11-04T13:28:23Z",
                isStale = true,
                modelVersion = "v1.0.1-model",
                publishedAt = "2026-10-29T10:08:37Z",
                lastSyncEpochMs = 1_800_000_000_000L
            ),
            releaseStatsLoaded = true,
            feedStateLoaded = true,
            feedRemoteMode = ThreatFeedRemoteMode.NOT_CONFIGURED,
            statsSyncStatus = com.vibesync.antivirus.core.worker.ThreatIntelligenceStatsSyncStatus.UNCHANGED
        )
        render {
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                ThreatIntelligenceCardContent(
                    state = statsState,
                    onRefresh = { refreshCount++ },
                    showRefreshAction = true
                )
            }
        }

        composeRule.onNodeWithText("NOT CONFIGURED").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Not applicable · no feed endpoint configured").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("No upstream change (HTTP 304).", substring = true).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("threat-intelligence.refresh")
            .performScrollTo()
            .assertIsEnabled()
            .performClick()
        assertEquals(1, refreshCount)
    }

    @Test
    fun toolsHubCardsNavigateToAllFiveTools() {
        var destination = ""
        render {
            V17ToolsHubScreen(isDark = true, onOpen = { destination = it })
        }

        listOf(
            "Device Posture" to "posture",
            "Link Checker" to "phishing",
            "Quarantine Vault" to "quarantine",
            "Folder Monitor" to "sentinel",
            "System App Guard" to "guardian",
        ).forEach { (label, expected) ->
            composeRule.onNodeWithText(label).performScrollTo().performClick()
            assertEquals(expected, destination)
        }
    }
}
