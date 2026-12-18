package com.vibesync.antivirus.presentation

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.vibesync.antivirus.R
import com.vibesync.antivirus.ui.theme.SecurityTokens
import java.util.Locale
import org.json.JSONObject

/**
 * Shows only the verified report bundled with the application.
 * This is a corpus-level research snapshot, not live on-device detection efficacy.
 */
@Composable
internal fun BenchmarkResultsPanel() {
    val context = LocalContext.current
    val report = remember(context) {
        runCatching {
            val text = context.assets.open("benchmark-report.md").bufferedReader().use { it.readText() }
            val raw = text.substringAfter("~~~json", "")
                .substringBefore("~~~", "").trim()
            JSONObject(raw)
        }.getOrNull()
    }

    val total = report?.optInt("total_apps", -1) ?: -1
    val benign = report?.optInt("benign_apps", -1) ?: -1
    val malicious = report?.optInt("malicious_apps", -1) ?: -1
    val notScanned = report?.optInt("not_scanned", -1) ?: -1
    val requiredMetrics = listOf(
        "tpr_percent", "fpr_percent", "triage_tpr_percent",
        "triage_fpr_percent", "mean_latency_ms"
    )
    val measured = report?.optString("status") == "MEASURED" &&
        total > 0 && benign >= 0 && malicious >= 0 && benign + malicious == total &&
        notScanned == 0 &&
        requiredMetrics.all { key ->
            report.has(key) && !report.isNull(key) && report.optDouble(key, Double.NaN).isFinite()
        }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(
            1.dp,
            if (MaterialTheme.colorScheme.background == SecurityTokens.pageBackground) {
                SecurityTokens.cardBorder
            } else {
                MaterialTheme.colorScheme.outlineVariant
            }
        ),
        shadowElevation = 1.dp
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                stringResource(R.string.a38_benchmark_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            if (!measured) {
                Text(
                    stringResource(R.string.benchmark_not_measured),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                val data = requireNotNull(report)
                val scanned = total - notScanned
                val confirmed = percentPair(data.optDouble("tpr_percent"), data.optDouble("fpr_percent"))
                val advisory = percentPair(data.optDouble("triage_tpr_percent"), data.optDouble("triage_fpr_percent"))
                val latency = String.format(Locale.getDefault(), "%.1f ms/APK", data.optDouble("mean_latency_ms"))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    A38BenchmarkMetric(
                        label = stringResource(R.string.a38_benchmark_scanned),
                        value = "$scanned / $total",
                        modifier = Modifier.weight(1f)
                    )
                    A38BenchmarkMetric(
                        label = stringResource(R.string.a38_benchmark_confirmed),
                        value = confirmed,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    A38BenchmarkMetric(
                        label = stringResource(R.string.a38_benchmark_advisory),
                        value = advisory,
                        modifier = Modifier.weight(1f)
                    )
                    A38BenchmarkMetric(
                        label = stringResource(R.string.a38_benchmark_latency),
                        value = latency,
                        modifier = Modifier.weight(1f)
                    )
                }
                Text(
                    stringResource(R.string.a38_benchmark_disclaimer),
                    color = MaterialTheme.colorScheme.tertiary,
                    style = MaterialTheme.typography.labelMedium
                )
                Text(
                    stringResource(R.string.benchmark_privacy_note),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
private fun A38BenchmarkMetric(label: String, value: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.62f),
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                value,
                style = MaterialTheme.typography.titleMedium.copy(fontSize = 16.sp),
                color = MaterialTheme.colorScheme.onSurface,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

private fun percentPair(first: Double, second: Double): String = String.format(
    Locale.getDefault(), "%.1f%% / %.1f%%", first, second
)
