package com.smsguard.egypt.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.data.local.AdaptiveWeightsEntity
import com.smsguard.egypt.data.local.BlockedSenderEntity
import com.smsguard.egypt.data.local.ScamTypeCount
import com.smsguard.egypt.ui.components.AnimatedActivityTrendChart
import com.smsguard.egypt.ui.components.AnimatedScamTypesBarChart
import com.smsguard.egypt.ui.components.AnimatedVerdictDonutChart
import com.smsguard.egypt.ui.components.DailyActivityPoint
import com.smsguard.egypt.ui.theme.LocalGuardColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StatsScreen(
    totalCount: Int,
    scamCount: Int,
    suspiciousCount: Int,
    breakdown: List<ScamTypeCount>,
    allCategories: List<ScamTypeCount>,
    sevenDayActivity: List<DailyActivityPoint>,
    blockedSenders: List<BlockedSenderEntity>,
    trainingSampleCount: Int,
    learnedPatternCount: Int,
    adaptiveState: AdaptiveWeightsEntity?,
    globalState: AdaptiveWeightsEntity?,
    configVersion: String,
    onRetrainNow: () -> Unit,
    onUnblock: (String) -> Unit,
    onBack: () -> Unit
) {
    val guard = LocalGuardColors.current
    val safeCount = (totalCount - scamCount - suspiciousCount).coerceAtLeast(0)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("الإحصائيات والرسوم البيانية", color = Color.White, fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "رجوع", tint = Color.White)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = guard.topBarContainer)
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                StatMetricCard("إجمالي الرسائل", totalCount.toString(), guard.brandPrimary, Modifier.weight(1f))
                StatMetricCard("نصب محظور", scamCount.toString(), guard.scamFg, Modifier.weight(1f))
                StatMetricCard("مشبوه / حذر", suspiciousCount.toString(), guard.suspiciousFg, Modifier.weight(1f))
            }

            // Donut Chart: Verdict Distribution
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("توزيع أمان الرسائل", fontWeight = FontWeight.Bold)
                    AnimatedVerdictDonutChart(
                        safeCount = safeCount,
                        suspiciousCount = suspiciousCount,
                        scamCount = scamCount
                    )
                }
            }

            // 7-Day Activity Line/Area Chart
            if (sevenDayActivity.size >= 2) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, guard.cardBorder),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("نشاط الفحص خلال آخر 7 أيام", fontWeight = FontWeight.Bold)
                        AnimatedActivityTrendChart(points = sevenDayActivity)
                    }
                }
            }

            // Scam Types Animated Horizontal Bar Chart
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("أكثر أنواع النصب انتشاراً على جهازك", fontWeight = FontWeight.Bold)
                    if (breakdown.isEmpty()) {
                        Text("لم يتم رصد محاولات نصب حتى الآن.", style = MaterialTheme.typography.bodySmall, color = guard.mutedText)
                    } else {
                        AnimatedScamTypesBarChart(breakdown = breakdown)
                    }
                }
            }

            // All SMS Categories Card (Telecom offers, bills, banks, OTPs, shopping, delivery, personal...)
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("تصنيف كل رسائلك (عروض، بنوك، توصيل، شخصي...)", fontWeight = FontWeight.Bold)
                    if (allCategories.isEmpty()) {
                        Text("لم يتم تحليل رسائل بعد.", style = MaterialTheme.typography.bodySmall, color = guard.mutedText)
                    } else {
                        AnimatedScamTypesBarChart(breakdown = allCategories)
                    }
                }
            }

            // Collective Federated AI Status Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.brandPrimary.copy(alpha = 0.45f)),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("التعلم الذاتي والجماعي (Federated AI)", fontWeight = FontWeight.Bold, color = guard.brandPrimary)
                    Text(
                        "عيناتك المحلية: $trainingSampleCount • المدرب عليها محلياً: ${adaptiveState?.sampleCount ?: 0} • تصحيحاتك: ${adaptiveState?.userCorrectionCount ?: 0}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        "الأنماط الذكية المحفوظة للتحليل الفوري: $learnedPatternCount نمط (محفوظة محلياً وعلى الخادم في SQLite + CSV)",
                        style = MaterialTheme.typography.bodySmall,
                        color = guard.safeFg
                    )
                    Text(
                        "النموذج المشترك لكل المستخدمين: مساهمات ${globalState?.userCorrectionCount ?: 0} جهاز • إجمالي عينات الخبرة الجماعية: ${globalState?.sampleCount ?: 0}",
                        style = MaterialTheme.typography.bodySmall,
                        color = guard.mutedText
                    )
                    Button(
                        onClick = onRetrainNow,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("مزامنة الذكاء المشترك وإعادة تدريب الرسائل الآن")
                    }
                }
            }

            // Blocked Senders
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("المرسلين المحظورين (${blockedSenders.size})", fontWeight = FontWeight.Bold)
                    if (blockedSenders.isEmpty()) {
                        Text("مفيش أرقام محظورة حالياً.", style = MaterialTheme.typography.bodySmall, color = guard.mutedText)
                    } else {
                        blockedSenders.forEach { b ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(b.displaySender, fontWeight = FontWeight.Medium)
                                TextButton(onClick = { onUnblock(b.normalizedSender) }) {
                                    Text("إلغاء الحظر", color = guard.safeFg)
                                }
                            }
                        }
                    }
                }
            }

            Text(
                text = "إصدار قائمة الجهات الرسمية: $configVersion • قاعدة البيانات محلية ومشفرة بـ SQLCipher.",
                style = MaterialTheme.typography.labelSmall,
                color = guard.mutedText
            )
            Spacer(Modifier.height(12.dp))
        }
    }
}

@Composable
private fun StatMetricCard(
    title: String,
    value: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    val guard = LocalGuardColors.current
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, color.copy(alpha = 0.35f)),
        shape = RoundedCornerShape(14.dp),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, color = color)
            Spacer(Modifier.height(4.dp))
            Text(title, style = MaterialTheme.typography.labelSmall, color = guard.mutedText)
        }
    }
}
