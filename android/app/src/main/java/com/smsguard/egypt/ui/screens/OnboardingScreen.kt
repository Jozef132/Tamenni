package com.smsguard.egypt.ui.screens

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import com.smsguard.egypt.system.PermissionHelper
import com.smsguard.egypt.system.PermissionStatusSnapshot
import com.smsguard.egypt.ui.theme.LocalGuardColors

@Composable
fun OnboardingScreen(
    permissions: PermissionStatusSnapshot,
    onRefreshPermissions: () -> Unit,
    onOpenPrivacyPolicy: () -> Unit,
    onConsentConfirmed: (cloudEnabled: Boolean, userPhone: String) -> Unit
) {
    val context = LocalContext.current
    val guard = LocalGuardColors.current
    var consentChecked by remember { mutableStateOf(false) }
    var cloudEnabled by remember { mutableStateOf(true) }
    var userPhone by remember { mutableStateOf("") }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        onRefreshPermissions()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Default.Shield,
                contentDescription = null,
                tint = guard.brandPrimary,
                modifier = Modifier.size(40.dp)
            )
            Spacer(Modifier.width(10.dp))
            Column {
                Text(
                    text = "أهلاً بك في حارس الرسائل (SMS Guard)",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    color = guard.brandPrimary
                )
                Text(
                    text = "حماية ذكية ضد رسائل النصب في مصر",
                    style = MaterialTheme.typography.bodyMedium,
                    color = guard.mutedText
                )
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, guard.cardBorder)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Lock, contentDescription = null, tint = guard.brandPrimary)
                    Spacer(Modifier.width(8.dp))
                    Text("خصوصيتك أولاً — إزاي التطبيق بيشتغل؟", fontWeight = FontWeight.Bold)
                }
                Text("• كل رسالة واردة بتتفحص أولاً على تليفونك بنموذج ذكاء اصطناعي محلي سريع (TFLite).", style = MaterialTheme.typography.bodySmall)
                Text("• بياناتك على الجهاز متشفرة بالكامل بـ Room + SQLCipher ومفتاح محمي جوا Android Keystore.", style = MaterialTheme.typography.bodySmall)
                Text("• عند التثبيت ومنح الصلاحية، يجمع التطبيق رسائلك في الخلفية بدون تهنيج للتدريب المحلي ويشارك فقط أوزان الذكاء الجماعي (بدون إرسال نص الرسائل) لتحسين الحماية لكل المستخدمين.", style = MaterialTheme.typography.bodySmall)
                Text("• الرسائل الملتبسة بس أو اللي فيها روابط بتتبعت للخادم بعد إخفاء أي OTP أو أرقام بطاقات أو حسابات أو رقم تليفونك.", style = MaterialTheme.typography.bodySmall)
                Text("• الخادم ما بيخزنش أي رسالة خام إطلاقاً، ولا بيفتح روابط على تليفونك أبداً.", style = MaterialTheme.typography.bodySmall)
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, guard.cardBorder)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("إعداد الصلاحيات والأمان", fontWeight = FontWeight.Bold)
                Text(
                    text = "حالة الصلاحيات: استقبال SMS (${if (permissions.receiveSms) "مفعّل" else "غير مفعّل"}) • قراءة الوارد (${if (permissions.readSms) "مفعّل" else "غير مفعّل"}) • الإشعارات (${if (permissions.postNotifications) "مفعّل" else "غير مفعّل"})",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedButton(
                    onClick = { permLauncher.launch(PermissionHelper.requiredRuntimePermissions()) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("منح صلاحيات فحص الرسائل والإشعارات")
                }

                if (permissions.needsRestrictedSettingsHint) {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = guard.suspiciousBg),
                        border = BorderStroke(1.dp, guard.suspiciousFg)
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                "تنبيه أندرويد 13+ (الإعدادات المقيدة)",
                                fontWeight = FontWeight.Bold,
                                color = guard.suspiciousFg
                            )
                            Text(
                                "لو مثبت التطبيق من ملف APK خارج المتجر، نظام أندرويد بيقفل صلاحيات SMS مؤقتاً. افتح معلومات التطبيق واضغط (⋮) في الأعلى ← السماح بالإعدادات المقيدة (Allow restricted settings).",
                                style = MaterialTheme.typography.bodySmall
                            )
                            OutlinedButton(
                                onClick = { PermissionHelper.openAppDetailsSettings(context) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("فتح معلومات التطبيق لتفعيل الإعدادات المقيدة")
                            }
                        }
                    }
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, guard.cardBorder)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("التحليل السحابي للروابط والرسائل الملتبسة", fontWeight = FontWeight.Bold)
                        Text(
                            "بيفحص الروابط على الخادم ويستعين بالذكاء الاصطناعي بعد إخفاء الأكواد السرية.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Switch(checked = cloudEnabled, onCheckedChange = { cloudEnabled = it })
                }

                OutlinedTextField(
                    value = userPhone,
                    onValueChange = { userPhone = it },
                    label = { Text("رقم موبايلك (اختياري لإخفائه قبل أي فحص سحابي)") },
                    placeholder = { Text("010xxxxxxxx") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = consentChecked, onCheckedChange = { consentChecked = it })
            Text(
                text = "أوافق صراحةً على فحص الرسائل الواردة محلياً وتطبيق سياسة الخصوصية.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f)
            )
        }

        TextButton(onClick = onOpenPrivacyPolicy) {
            Icon(Icons.Default.Policy, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text("اقرأ سياسة الخصوصية الكاملة بالعربي")
        }

        Button(
            onClick = { onConsentConfirmed(cloudEnabled, userPhone) },
            enabled = consentChecked,
            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp)
        ) {
            Text("ابدأ الحماية الآن", fontWeight = FontWeight.Bold)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !permissions.postNotifications) {
            Text(
                "نصيحة: فعّل صلاحية الإشعارات علشان توصلك تحذيرات فورية وقت وصول رسالة نصب.",
                style = MaterialTheme.typography.bodySmall,
                color = guard.mutedText
            )
        }
    }
}
