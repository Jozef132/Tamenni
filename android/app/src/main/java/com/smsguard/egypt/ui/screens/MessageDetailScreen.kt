package com.smsguard.egypt.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Flag
import androidx.compose.material.icons.filled.ThumbDown
import androidx.compose.material.icons.filled.ThumbUp
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.domain.model.CompleteAnalysisResult
import com.smsguard.egypt.domain.reality.RealityCheckNavigator
import com.smsguard.egypt.ui.components.AnimatedRiskGauge
import com.smsguard.egypt.ui.components.RealityCheckCard
import com.smsguard.egypt.ui.components.SignalResultCard
import com.smsguard.egypt.ui.components.VerdictBadge
import com.smsguard.egypt.ui.components.scamTypeLabelAr
import com.smsguard.egypt.ui.components.verdictColors
import com.smsguard.egypt.ui.theme.LocalGuardColors
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MessageDetailScreen(
    message: CompleteAnalysisResult?,
    onBack: () -> Unit,
    onEnsureCloudAnalyzed: (CompleteAnalysisResult) -> Unit,
    onReportScam: (Long) -> Unit,
    onBlockSender: (String) -> Unit,
    onFeedback: (messageId: Long, isScam: Boolean) -> Unit,
    onDeepCloudRecheck: (CompleteAnalysisResult) -> Unit
) {
    val context = LocalContext.current
    val guard = LocalGuardColors.current
    var showSanitized by remember { mutableStateOf(false) }
    var showExplainAndSignals by remember { mutableStateOf(true) }

    LaunchedEffect(message?.id, message?.fusionExplanation?.usedCloudLlm) {
        if (message != null && !message.fusionExplanation.usedCloudLlm) {
            onEnsureCloudAnalyzed(message)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("تفاصيل فحص الرسالة", color = Color.White, fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "رجوع", tint = Color.White)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = guard.topBarContainer)
            )
        }
    ) { padding ->
        if (message == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text("جاري تحميل الرسالة...")
            }
            return@Scaffold
        }

        val (fg, bg) = verdictColors(message.verdict)

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // 1. Hero Verdict Card with Animated Radial Risk Gauge
            Card(
                colors = CardDefaults.cardColors(containerColor = bg),
                border = BorderStroke(1.5.dp, fg.copy(alpha = 0.6f)),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        AnimatedRiskGauge(riskScore = message.riskScore, verdict = message.verdict)
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            VerdictBadge(message.verdict)
                            Text(
                                text = scamTypeLabelAr(message.scamType),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "ثقة التقييم: ${(message.confidence * 100).roundToInt()}%",
                                style = MaterialTheme.typography.labelMedium,
                                color = guard.mutedText
                            )
                        }
                    }

                    Surface(
                        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(
                            text = message.recommendedActionAr,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            }

            // 2. Message Body + Animated Sanitized View Toggle
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text("المرسل: ${message.sender}", fontWeight = FontWeight.Bold)
                            Text(
                                text = message.entities.senderType.labelAr,
                                style = MaterialTheme.typography.labelSmall,
                                color = guard.mutedText
                            )
                        }
                        TextButton(onClick = { showSanitized = !showSanitized }) {
                            Text(if (showSanitized) "النص الأصلي" else "النسخة المفلترة")
                        }
                    }
                    AnimatedContent(targetState = showSanitized, label = "body_mask_toggle") { sanitized ->
                        Text(
                            text = if (sanitized) message.sanitizedBody else message.rawBody,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }

            // 3. Prominent Reality-Check Feature
            message.realityCheckTarget?.let { target ->
                RealityCheckCard(
                    target = target,
                    onOpenOfficialApp = {
                        val ok = RealityCheckNavigator.launchOfficialVerification(context, target)
                        if (!ok) {
                            Toast.makeText(context, "افتح تطبيق ${target.displayNameAr} الرسمي من شاشتك الرئيسية.", Toast.LENGTH_LONG).show()
                        }
                    },
                    onOpenUssdDialer = {
                        val code = target.ussdCode ?: "*9#"
                        context.startActivity(RealityCheckNavigator.buildUssdDialerIntent(code))
                    }
                )
            }

            // 4. Reasons & Verification Checklist
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("الأسباب بالعامية المصرية", fontWeight = FontWeight.Bold)
                    message.reasonsAr.forEach { reason ->
                        Text("• $reason", style = MaterialTheme.typography.bodyMedium)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text("خطوات تتأكد بيها", fontWeight = FontWeight.Bold, color = guard.brandPrimary)
                    message.whatToVerifyAr.forEach { step ->
                        Text("✓ $step", style = MaterialTheme.typography.bodySmall, color = guard.mutedText)
                    }
                }
            }

            // 5. User Action Buttons (Report / Block / Legit vs Scam Training)
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("إجراءاتك وتدريب الذكاء الاصطناعي", fontWeight = FontWeight.Bold)

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = {
                                onReportScam(message.id)
                                Toast.makeText(context, "تم الإبلاغ عن النصب وتحديث الذكاء المشترك", Toast.LENGTH_SHORT).show()
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = guard.scamFg),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Flag, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("إبلاغ عن نصب")
                        }
                        OutlinedButton(
                            onClick = {
                                onBlockSender(message.sender)
                                Toast.makeText(context, "تم حظر ${message.sender}", Toast.LENGTH_SHORT).show()
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("حظر المرسل")
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { onFeedback(message.id, false) },
                            border = BorderStroke(1.dp, guard.safeFg),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.ThumbUp, contentDescription = null, tint = guard.safeFg, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("دي رسالة سليمة", color = guard.safeFg)
                        }
                        OutlinedButton(
                            onClick = { onFeedback(message.id, true) },
                            border = BorderStroke(1.dp, guard.scamFg),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.ThumbDown, contentDescription = null, tint = guard.scamFg, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("دي رسالة نصب", color = guard.scamFg)
                        }
                    }

                    AnimatedContent(targetState = message.userFeedback, label = "feedback_chip") { fb ->
                        if (fb != null) {
                            Surface(
                                color = if (fb == "scam") guard.scamBg else guard.safeBg,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = if (fb == "scam") "✓ تقييمك المحفوظ: رسالة نصب (اتدرّب عليه النموذج)" else "✓ تقييمك المحفوظ: رسالة سليمة (اتدرّب عليه النموذج)",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (fb == "scam") guard.scamFg else guard.safeFg,
                                    modifier = Modifier.padding(10.dp)
                                )
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = { onDeepCloudRecheck(message) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.CloudSync, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("تحليل متعمق عبر InternLM (بعد التصفية)")
                    }
                }
            }

            // 6. Collapsible Explainable Decision Log & 6 Independent Signals
            Card(
                colors = CardDefaults.cardColors(containerColor = guard.subtleSurface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { showExplainAndSignals = !showExplainAndSignals }
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("ليه التطبيق خد القرار ده؟ (الإشارات والتفسير)", fontWeight = FontWeight.Bold)
                        Icon(
                            if (showExplainAndSignals) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            contentDescription = null
                        )
                    }
                    Text(message.fusionExplanation.decisionSummaryAr, style = MaterialTheme.typography.bodySmall)
                    Text(
                        "سبب التصعيد للسحابة: ${message.fusionExplanation.gatingReason}",
                        style = MaterialTheme.typography.labelSmall,
                        color = guard.mutedText
                    )
                    Text(
                        "النموذج المحلي: ${(message.onDevicePrediction.scamProbability * 100).roundToInt()}% • InternLM السحابي: ${message.fusionExplanation.cloudLlmScore?.toString() ?: "لم يُرسل"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = guard.mutedText
                    )
                    val isLiveInternLm = message.fusionExplanation.signalContributions.containsKey("cloud_llm")
                    val stageBadge = when {
                        isLiveInternLm && !message.fusionExplanation.gatingReason.contains("تطابق فوري") ->
                            "✓ مرّ بجميع الاختبارات (TFLite + 6 إشارات + الخادم + InternLM الحي)"
                        isLiveInternLm ->
                            "⚡ تطابق فوري من كاش الأنماط المتعلمة (${message.fusionExplanation.gatingReason})"
                        message.fusionExplanation.usedCloudLlm ->
                            "⚠ استجاب الخادم بالمحرك الاحتياطي بدون InternLM الحي"
                        else ->
                            "⚠ فحص محلي فقط — اضغط (تحليل متعمق عبر InternLM) لإرساله للخادم"
                    }
                    Text(
                        text = stageBadge,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = if (isLiveInternLm) guard.safeFg else guard.suspiciousFg
                    )
                }
            }

            AnimatedVisibility(
                visible = showExplainAndSignals,
                enter = fadeIn() + expandVertically(),
                exit = fadeOut() + shrinkVertically()
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    message.signals.forEach { sig ->
                        SignalResultCard(sig)
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}
