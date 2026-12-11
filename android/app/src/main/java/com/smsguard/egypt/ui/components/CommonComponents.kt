package com.smsguard.egypt.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.AccountBalance
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.domain.model.RealityCheckTarget
import com.smsguard.egypt.domain.model.SignalResult
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.ui.theme.LocalGuardColors
import kotlin.math.roundToInt

@Composable
fun verdictColors(verdict: Verdict): Pair<Color, Color> {
    val guard = LocalGuardColors.current
    return when (verdict) {
        Verdict.SAFE -> guard.safeFg to guard.safeBg
        Verdict.SUSPICIOUS -> guard.suspiciousFg to guard.suspiciousBg
        Verdict.SCAM -> guard.scamFg to guard.scamBg
        Verdict.UNSURE -> guard.unsureFg to guard.unsureBg
    }
}

@Composable
fun PulsingStatusDot(color: Color, modifier: Modifier = Modifier) {
    val inf = rememberInfiniteTransition(label = "pulse")
    val scale by inf.animateFloat(
        initialValue = 0.85f,
        targetValue = 1.35f,
        animationSpec = infiniteRepeatable(
            animation = tween(950, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_scale"
    )
    val alpha by inf.animateFloat(
        initialValue = 0.35f,
        targetValue = 0.9f,
        animationSpec = infiniteRepeatable(
            animation = tween(950, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_alpha"
    )
    Box(contentAlignment = Alignment.Center, modifier = modifier.size(16.dp)) {
        Box(
            modifier = Modifier
                .size(14.dp)
                .scale(scale)
                .clip(CircleShape)
                .background(color.copy(alpha = alpha * 0.45f))
        )
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
    }
}

@Composable
fun VerdictBadge(verdict: Verdict, modifier: Modifier = Modifier) {
    val (fg, bg) = verdictColors(verdict)
    val icon = when (verdict) {
        Verdict.SAFE -> Icons.Default.CheckCircle
        Verdict.SUSPICIOUS -> Icons.Default.Warning
        Verdict.SCAM -> Icons.Default.Error
        Verdict.UNSURE -> Icons.AutoMirrored.Filled.HelpOutline
    }
    Surface(
        color = bg,
        shape = RoundedCornerShape(20.dp),
        border = BorderStroke(1.dp, fg.copy(alpha = 0.38f)),
        modifier = modifier
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
        ) {
            Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(15.dp))
            Spacer(Modifier.width(5.dp))
            Text(
                text = verdict.labelAr,
                color = fg,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
fun RealityCheckCard(
    target: RealityCheckTarget,
    onOpenOfficialApp: () -> Unit,
    onOpenUssdDialer: () -> Unit
) {
    val guard = LocalGuardColors.current
    Card(
        colors = CardDefaults.cardColors(containerColor = guard.realityBg),
        border = BorderStroke(1.5.dp, guard.realityBorder),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.AccountBalance, contentDescription = null, tint = guard.brandPrimary)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "تأكد من الحقيقة بنفسك (${target.displayNameAr})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = guard.brandPrimary
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = target.guidanceAr,
                style = MaterialTheme.typography.bodyMedium,
                color = guard.realityText
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = onOpenOfficialApp,
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.AccountBalance, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                val buttonLabel = when (target.provider?.category?.lowercase()) {
                    null, "wallet", "bank", "payment_network" -> "تحقق في تطبيق المحفظة / البنك"
                    "telecom" -> "تحقق في تطبيق شركة الاتصالات"
                    else -> "افتح تطبيق ${target.displayNameAr} الرسمي"
                }
                Text(buttonLabel, fontWeight = FontWeight.Bold)
            }
            if (!target.ussdCode.isNullOrBlank()) {
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onOpenUssdDialer,
                    border = BorderStroke(1.dp, guard.brandPrimary),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Phone, contentDescription = null, tint = guard.brandPrimary, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        "تجهيز كود ${target.ussdCode} في الاتصال (أنت اللي بتضغط اتصال)",
                        color = guard.brandPrimary
                    )
                }
            }
        }
    }
}

@Composable
fun SignalResultCard(signal: SignalResult) {
    val guard = LocalGuardColors.current
    val barColor = when {
        signal.score >= 70f -> guard.scamFg
        signal.score >= 40f -> guard.suspiciousFg
        else -> guard.safeFg
    }

    var played by remember(signal.signalId, signal.score) { mutableStateOf(false) }
    LaunchedEffect(signal.signalId, signal.score) { played = true }
    val animRatio by animateFloatAsState(
        targetValue = if (played) (signal.score / 100f).coerceIn(0f, 1f) else 0f,
        animationSpec = tween(durationMillis = 650, easing = FastOutSlowInEasing),
        label = "signal_${signal.signalId}"
    )

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, guard.cardBorder),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = signal.titleAr,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(barColor.copy(alpha = 0.14f))
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = "${signal.score.roundToInt()} / 100",
                        color = barColor,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(7.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(guard.trackBackground)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(animRatio.coerceAtLeast(0.02f))
                        .height(7.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(barColor)
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = signal.reasonAr,
                style = MaterialTheme.typography.bodySmall,
                color = guard.mutedText
            )
        }
    }
}

fun scamTypeLabelAr(scamType: String): String =
    when (scamType.trim().lowercase().replace('-', '_').replace(' ', '_')) {
        "fake_transfer_mistake" -> "تحويل وهمي / فلوس بالغلط"
        "wallet_phishing" -> "رابط تصيد لمحفظة أو بنك"
        "bank_impersonation" -> "انتحال صفة بنك"
        "fake_customer_service" -> "خدمة عملاء مزيفة"
        "fake_prize_grant" -> "جائزة أو منحة وهمية"
        "fake_delivery_fee" -> "رسوم شحن / جمارك مزيفة"
        "fake_telecom_offer" -> "عرض باقة / شحن احتيالي"
        "credential_harvesting" -> "طلب أكواد سرية / OTP / CVV"
        "telecom_offer" -> "عرض باقة / شحن اتصالات"
        "telecom_bill" -> "فاتورة / استهلاك خط أو إنترنت"
        "bank_notification" -> "إشعار بنكي رسمي"
        "ecommerce_retail" -> "تسوق وطلبات وعروض متاجر"
        "delivery_notice" -> "إشعار شحن وتوصيل"
        "govt_utility" -> "خدمات حكومية ومرافق"
        "healthcare_notice" -> "إشعار طبي / معمل أو صيدلية"
        "education_notice" -> "إشعار تعليمي / جامعة"
        "account_notice" -> "إشعار حساب / دخول أو كلمة مرور"
        "entertainment_media" -> "ترفيه وألعاب واشتراكات"
        "personal_chat" -> "رسالة شخصية / عادية"
        "legit_otp" -> "كود تحقق رسمي (OTP)"
        "legit_transaction" -> "معاملة مالية طبيعية"
        "legit_service" -> "إشعار خدمة طبيعي"
        "unknown_suspicious" -> "اشتباه غير مصنف"
        else -> "تصنيف آخر"
    }
