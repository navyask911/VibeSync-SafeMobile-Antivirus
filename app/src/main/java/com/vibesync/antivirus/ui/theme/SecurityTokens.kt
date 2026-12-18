package com.vibesync.antivirus.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** Native Compose design tokens for the VibeSync SafeMobile interface. */
object SecurityTokens {
    val pageBackground = Color(0xFFF8FAFC)
    val cardSurface = Color(0xFFFFFFFF)
    val cardBorder = Color(0xFFE2E8F0)
    val primaryText = Color(0xFF0F172A)
    val secondaryText = Color(0xFF475569)
    val mutedText = Color(0xFF64748B)
    val brandGreen = Color(0xFF16A34A)
    val activeGreen = Color(0xFF22C55E)
    val mintBackground = Color(0xFFDCFCE7)
    val mintForeground = Color(0xFF166534)
    val proOrangeStart = Color(0xFFF97316)
    val proOrangeEnd = Color(0xFFEA580C)
    val warningTint = Color(0xFFFEF3C7)
    val penaltyTint = Color(0xFFFEE2E2)

    // Retained for GlassCard, which continues to be used by existing settings panels.
    val glassTint = cardSurface
    val glassBorder = cardBorder
    const val glassSurfaceAlpha = 0.94f
    const val glassBorderAlpha = 0.22f
    val pageHorizontalPadding: Dp = 16.dp
    val pageTopPadding: Dp = 16.dp
    val pageVerticalPadding: Dp = 16.dp
    val sectionSpacing: Dp = 24.dp
    val tightSpacing: Dp = 4.dp
    val smallSpacing: Dp = 8.dp
    val mediumSpacing: Dp = 12.dp
    val standardSpacing: Dp = 16.dp
    val cardSpacing: Dp = 20.dp
    val largeSpacing: Dp = 24.dp
    val extraLargeSpacing: Dp = 32.dp
    val cardContentPadding: Dp = 20.dp
    val cardInnerSpacing: Dp = 12.dp
    val cardElevation: Dp = 1.dp
    val cardBorderWidth: Dp = 1.dp
    val cardShape = RoundedCornerShape(18.dp)
    val tileShape = RoundedCornerShape(18.dp)
    val iconTileShape = RoundedCornerShape(12.dp)
    val chipShape = RoundedCornerShape(50)

    // Verdicts always retain a text label as well as their semantic hue.
    val threat = Color(0xFFEF4444)
    val suspicious = Color(0xFFF59E0B)
    val noMatch = Color(0xFF475569)
    val notScanned = Color(0xFF475569)
}
