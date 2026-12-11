package com.smsguard.egypt.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.data.local.ScamTypeCount
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.ui.theme.LocalGuardColors

/**
 * Animated radial risk gauge (0-100%) shown on the Message Detail hero card.
 */
@Composable
fun AnimatedRiskGauge(
    riskScore: Int,
    verdict: Verdict,
    modifier: Modifier = Modifier
) {
    val guard = LocalGuardColors.current
    var played by remember(riskScore) { mutableStateOf(false) }
    LaunchedEffect(riskScore) { played = true }

    val animProgress by animateFloatAsState(
        targetValue = if (played) (riskScore / 100f).coerceIn(0.02f, 1f) else 0f,
        animationSpec = tween(durationMillis = 850, easing = FastOutSlowInEasing),
        label = "risk_gauge_arc"
    )
    val animScore by animateIntAsState(
        targetValue = if (played) riskScore else 0,
        animationSpec = tween(durationMillis = 850, easing = FastOutSlowInEasing),
        label = "risk_gauge_num"
    )

    val (fg, _) = verdictColors(verdict)
    val trackColor = guard.trackBackground

    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier.size(116.dp)
    ) {
        Canvas(modifier = Modifier.size(116.dp)) {
            val stroke = 11.dp.toPx()
            val pad = stroke / 2f
            val arcSize = Size(size.width - stroke, size.height - stroke)
            drawArc(
                color = trackColor,
                startAngle = 140f,
                sweepAngle = 260f,
                useCenter = false,
                topLeft = Offset(pad, pad),
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            drawArc(
                brush = Brush.sweepGradient(
                    colors = listOf(guard.safeFg, fg, fg)
                ),
                startAngle = 140f,
                sweepAngle = 260f * animProgress,
                useCenter = false,
                topLeft = Offset(pad, pad),
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$animScore%",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.ExtraBold,
                color = fg
            )
            Text(
                text = "خطورة",
                style = MaterialTheme.typography.labelSmall,
                color = guard.mutedText
            )
        }
    }
}

/**
 * Animated Donut Chart displaying distribution of Safe / Suspicious / Unsure / Scam messages.
 */
@Composable
fun AnimatedVerdictDonutChart(
    safeCount: Int,
    suspiciousCount: Int,
    scamCount: Int,
    modifier: Modifier = Modifier
) {
    val guard = LocalGuardColors.current
    val total = (safeCount + suspiciousCount + scamCount).coerceAtLeast(1)
    var played by remember(total) { mutableStateOf(false) }
    LaunchedEffect(total) { played = true }

    val sweepFactor by animateFloatAsState(
        targetValue = if (played) 1f else 0f,
        animationSpec = tween(durationMillis = 900, easing = FastOutSlowInEasing),
        label = "donut_sweep"
    )

    val slices = listOf(
        Triple("آمن", safeCount, guard.safeFg),
        Triple("مشبوه / غير متأكد", suspiciousCount, guard.suspiciousFg),
        Triple("نصب", scamCount, guard.scamFg)
    )

    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(132.dp)) {
            Canvas(modifier = Modifier.size(132.dp)) {
                val stroke = 20.dp.toPx()
                val pad = stroke / 2f
                val arcSize = Size(size.width - stroke, size.height - stroke)
                if (safeCount + suspiciousCount + scamCount == 0) {
                    drawArc(
                        color = guard.trackBackground,
                        startAngle = 0f,
                        sweepAngle = 360f,
                        useCenter = false,
                        topLeft = Offset(pad, pad),
                        size = arcSize,
                        style = Stroke(width = stroke)
                    )
                } else {
                    var start = -90f
                    for ((_, cnt, col) in slices) {
                        if (cnt <= 0) continue
                        val sweep = (cnt.toFloat() / total.toFloat()) * 360f * sweepFactor
                        drawArc(
                            color = col,
                            startAngle = start,
                            sweepAngle = maxOf(2f, sweep - 2f),
                            useCenter = false,
                            topLeft = Offset(pad, pad),
                            size = arcSize,
                            style = Stroke(width = stroke, cap = StrokeCap.Butt)
                        )
                        start += sweep
                    }
                }
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = "${safeCount + suspiciousCount + scamCount}",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "إجمالي",
                    style = MaterialTheme.typography.labelSmall,
                    color = guard.mutedText
                )
            }
        }

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            slices.forEach { (label, count, color) ->
                val pct = if (safeCount + suspiciousCount + scamCount == 0) 0 else ((count * 100f) / total).toInt()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(color)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(label, style = MaterialTheme.typography.bodySmall)
                    }
                    Text(
                        text = "$count ($pct%)",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = color
                    )
                }
            }
        }
    }
}

/**
 * Animated 7-day activity line/area chart showing scanned vs flagged SMS counts over the past week.
 */
data class DailyActivityPoint(
    val dayLabel: String,
    val totalCount: Int,
    val riskyCount: Int
)

@Composable
fun AnimatedActivityTrendChart(
    points: List<DailyActivityPoint>,
    modifier: Modifier = Modifier
) {
    val guard = LocalGuardColors.current
    var played by remember(points) { mutableStateOf(false) }
    LaunchedEffect(points) { played = true }
    val anim by animateFloatAsState(
        targetValue = if (played) 1f else 0f,
        animationSpec = tween(durationMillis = 850, easing = FastOutSlowInEasing),
        label = "trend_anim"
    )

    val maxVal = (points.maxOfOrNull { maxOf(it.totalCount, it.riskyCount) } ?: 1).coerceAtLeast(1)

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(120.dp)
        ) {
            if (points.size < 2) return@Canvas
            val w = size.width
            val h = size.height
            val padX = 12.dp.toPx()
            val padY = 12.dp.toPx()
            val usableW = w - padX * 2
            val usableH = h - padY * 2
            val stepX = usableW / (points.size - 1).coerceAtLeast(1)

            // Subtle horizontal grid lines
            for (g in 0..2) {
                val y = padY + usableH * (g / 2f)
                drawLine(
                    color = guard.cardBorder,
                    start = Offset(padX, y),
                    end = Offset(w - padX, y),
                    strokeWidth = 1.dp.toPx()
                )
            }

            fun yFor(value: Int): Float =
                padY + usableH * (1f - (value.toFloat() / maxVal.toFloat()) * anim)

            // Total line + area fill
            val totalPath = Path()
            val areaPath = Path()
            points.forEachIndexed { idx, pt ->
                val x = padX + idx * stepX
                val y = yFor(pt.totalCount)
                if (idx == 0) {
                    totalPath.moveTo(x, y)
                    areaPath.moveTo(x, h - padY)
                    areaPath.lineTo(x, y)
                } else {
                    totalPath.lineTo(x, y)
                    areaPath.lineTo(x, y)
                }
                if (idx == points.lastIndex) {
                    areaPath.lineTo(x, h - padY)
                    areaPath.close()
                }
            }

            drawPath(
                path = areaPath,
                brush = Brush.verticalGradient(
                    colors = listOf(guard.brandPrimary.copy(alpha = 0.25f), Color.Transparent)
                )
            )
            drawPath(
                path = totalPath,
                color = guard.brandPrimary,
                style = Stroke(width = 2.8.dp.toPx(), cap = StrokeCap.Round)
            )

            // Risky line + dots
            val riskPath = Path()
            points.forEachIndexed { idx, pt ->
                val x = padX + idx * stepX
                val y = yFor(pt.riskyCount)
                if (idx == 0) riskPath.moveTo(x, y) else riskPath.lineTo(x, y)
            }
            drawPath(
                path = riskPath,
                color = guard.scamFg,
                style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round)
            )

            points.forEachIndexed { idx, pt ->
                val x = padX + idx * stepX
                drawCircle(guard.brandPrimary, radius = 3.5.dp.toPx(), center = Offset(x, yFor(pt.totalCount)))
                if (pt.riskyCount > 0) {
                    drawCircle(guard.scamFg, radius = 3.5.dp.toPx(), center = Offset(x, yFor(pt.riskyCount)))
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            points.forEach { pt ->
                Text(pt.dayLabel, style = MaterialTheme.typography.labelSmall, color = guard.mutedText)
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(8.dp).clip(CircleShape).background(guard.brandPrimary))
                Spacer(Modifier.width(6.dp))
                Text("إجمالي الرسائل", style = MaterialTheme.typography.labelSmall, color = guard.mutedText)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(8.dp).clip(CircleShape).background(guard.scamFg))
                Spacer(Modifier.width(6.dp))
                Text("نصب / مشبوه", style = MaterialTheme.typography.labelSmall, color = guard.mutedText)
            }
        }
    }
}

/**
 * Animated horizontal bars for scam category breakdown.
 */
@Composable
fun AnimatedScamTypesBarChart(
    breakdown: List<ScamTypeCount>,
    modifier: Modifier = Modifier
) {
    val guard = LocalGuardColors.current
    val maxCount = (breakdown.maxOfOrNull { it.count } ?: 1).coerceAtLeast(1)
    var played by remember(breakdown) { mutableStateOf(false) }
    LaunchedEffect(breakdown) { played = true }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        breakdown.forEach { item ->
            val targetFrac = (item.count.toFloat() / maxCount.toFloat()).coerceIn(0.05f, 1f)
            val animFrac by animateFloatAsState(
                targetValue = if (played) targetFrac else 0f,
                animationSpec = tween(durationMillis = 750, easing = FastOutSlowInEasing),
                label = "bar_${item.scamType}"
            )
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(scamTypeLabelAr(item.scamType), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                    Text("${item.count}", fontWeight = FontWeight.Bold, color = guard.scamFg, style = MaterialTheme.typography.labelMedium)
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(10.dp)
                        .clip(RoundedCornerShape(5.dp))
                        .background(guard.trackBackground)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(animFrac)
                            .height(10.dp)
                            .clip(RoundedCornerShape(5.dp))
                            .background(
                                Brush.horizontalGradient(
                                    colors = listOf(guard.scamFg, guard.suspiciousFg)
                                )
                            )
                    )
                }
            }
        }
    }
}
