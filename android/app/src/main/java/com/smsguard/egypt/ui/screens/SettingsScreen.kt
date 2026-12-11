package com.smsguard.egypt.ui.screens

import android.Manifest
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
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.FamilyRestroom
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.data.local.ThemeMode
import com.smsguard.egypt.data.local.UserPreferencesSnapshot
import com.smsguard.egypt.system.PermissionStatusSnapshot
import com.smsguard.egypt.ui.theme.LocalGuardColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    prefs: UserPreferencesSnapshot,
    permissions: PermissionStatusSnapshot,
    configVersion: String,
    statusBanner: String?,
    onClearBanner: () -> Unit,
    onBack: () -> Unit,
    onRefreshPermissions: () -> Unit,
    onSetThemeMode: (ThemeMode) -> Unit,
    onSetOfflineOnly: (Boolean) -> Unit,
    onSetCollectiveLearning: (Boolean) -> Unit,
    onSetAlwaysAnalyzeWithAi: (Boolean) -> Unit,
    onSaveUserPhone: (String) -> Unit,
    onSaveBackendUrl: (String) -> Unit,
    onSaveFamilyProtection: (enabled: Boolean, name: String, phone: String, autoSms: Boolean) -> Unit,
    onRefreshConfig: () -> Unit,
    onTestBackend: () -> Unit,
    onOpenPrivacyPolicy: () -> Unit,
    onWipeAllData: () -> Unit
) {
    val guard = LocalGuardColors.current
    var userPhone by remember(prefs.userPhoneNumber) { mutableStateOf(prefs.userPhoneNumber) }
    var backendUrl by remember(prefs.backendBaseUrl) { mutableStateOf(prefs.backendBaseUrl) }
    var familyEnabled by remember(prefs.familyProtectionEnabled) { mutableStateOf(prefs.familyProtectionEnabled) }
    var familyName by remember(prefs.familyContactName) { mutableStateOf(prefs.familyContactName) }
    var familyPhone by remember(prefs.familyContactPhone) { mutableStateOf(prefs.familyContactPhone) }
    var familyAutoSms by remember(prefs.familyAutoSmsEnabled) { mutableStateOf(prefs.familyAutoSmsEnabled) }

    val sendSmsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        onRefreshPermissions()
        familyAutoSms = granted
    }
    val snackbarHostState = remember { SnackbarHostState() }
    LaunchedEffect(statusBanner) {
        if (!statusBanner.isNullOrBlank()) {
            snackbarHostState.showSnackbar(statusBanner)
            onClearBanner()
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = { Text("الإعدادات والمظهر وحماية العائلة", color = Color.White, fontWeight = FontWeight.Bold) },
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
            // Theme Selector (System / Light / Dark)
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.DarkMode, contentDescription = null, tint = guard.brandPrimary)
                        Spacer(Modifier.width(8.dp))
                        Text("مظهر التطبيق (الوضع الفاتح / الداكن)", fontWeight = FontWeight.Bold)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ThemeMode.entries.forEach { mode ->
                            FilterChip(
                                selected = prefs.themeMode == mode,
                                onClick = { onSetThemeMode(mode) },
                                label = { Text(mode.labelAr) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }

            // Family Protection Mode
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.brandPrimary.copy(alpha = 0.45f)),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Default.FamilyRestroom, contentDescription = null, tint = guard.brandPrimary)
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text("وضع حماية العائلة", fontWeight = FontWeight.Bold)
                                Text(
                                    "بيبعت تنبيه آمن لجهة اتصال موثوقة لما توصل رسالة نصب خطيرة (بدون كشف أي أكواد سرية).",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = guard.mutedText
                                )
                            }
                        }
                        Switch(checked = familyEnabled, onCheckedChange = { familyEnabled = it })
                    }

                    OutlinedTextField(
                        value = familyName,
                        onValueChange = { familyName = it },
                        label = { Text("اسم القريب / الشخص الموثوق") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = familyPhone,
                        onValueChange = { familyPhone = it },
                        label = { Text("رقم موبايل الشخص الموثوق") },
                        placeholder = { Text("010xxxxxxxx") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "إرسال SMS تلقائي (اختياري؛ يتطلب صلاحية SEND_SMS)",
                            style = MaterialTheme.typography.bodySmall,
                            color = guard.mutedText,
                            modifier = Modifier.weight(1f)
                        )
                        Switch(
                            checked = familyAutoSms,
                            onCheckedChange = { want ->
                                if (want && !permissions.sendSms) {
                                    sendSmsLauncher.launch(Manifest.permission.SEND_SMS)
                                } else {
                                    familyAutoSms = want
                                }
                            }
                        )
                    }
                    Button(
                        onClick = { onSaveFamilyProtection(familyEnabled, familyName, familyPhone, familyAutoSms) },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("حفظ إعدادات حماية العائلة")
                    }
                }
            }

            // Privacy & Cloud Proxy Settings
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, guard.cardBorder),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("الخصوصية والاتصال بالخادم", fontWeight = FontWeight.Bold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("الوضع المحلي فقط (Offline Mode)")
                            Text(
                                "تشغيل الفحص المحلي بس بدون إرسال أي رسالة مفلترة للخادم.",
                                style = MaterialTheme.typography.bodySmall,
                                color = guard.mutedText
                            )
                        }
                        Switch(checked = prefs.offlineOnlyMode, onCheckedChange = onSetOfflineOnly)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("التعلم الجماعي المشترك (Federated AI)")
                            Text(
                                "مشاركة أوزان النموذج المشفرة فقط (بدون نص الرسائل) لتحسين الحماية لكل المستخدمين.",
                                style = MaterialTheme.typography.bodySmall,
                                color = guard.mutedText
                            )
                        }
                        Switch(checked = prefs.collectiveLearningEnabled, onCheckedChange = onSetCollectiveLearning)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("فحص كل الرسائل بـ InternLM دائماً")
                            Text(
                                "إرسال كل رسالة (بعد إخفاء الأكواد) للذكاء الاصطناعي بالإضافة للقواعد المحلية.",
                                style = MaterialTheme.typography.bodySmall,
                                color = guard.mutedText
                            )
                        }
                        Switch(checked = prefs.alwaysAnalyzeWithAi, onCheckedChange = onSetAlwaysAnalyzeWithAi)
                    }

                    OutlinedTextField(
                        value = userPhone,
                        onValueChange = { userPhone = it },
                        label = { Text("رقم موبايلك لإخفائه قبل التحليل السحابي") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(onClick = { onSaveUserPhone(userPhone) }, modifier = Modifier.fillMaxWidth()) {
                        Text("حفظ رقم الموبايل")
                    }

                    OutlinedTextField(
                        value = backendUrl,
                        onValueChange = { backendUrl = it },
                        label = { Text("عنوان خادم الفحص (Backend Proxy URL)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(onClick = { onSaveBackendUrl(backendUrl) }, modifier = Modifier.weight(1f)) {
                            Text("حفظ العنوان")
                        }
                        Button(
                            onClick = onRefreshConfig,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.CloudSync, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("تحديث ($configVersion)")
                        }
                    }
                    OutlinedButton(onClick = onTestBackend, modifier = Modifier.fillMaxWidth()) {
                        Text("اختبار الاتصال بالذكاء الاصطناعي (InternLM)")
                    }
                }
            }

            OutlinedButton(onClick = onOpenPrivacyPolicy, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Policy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("عرض سياسة الخصوصية باللغة العربية")
            }

            OutlinedButton(
                onClick = onWipeAllData,
                border = BorderStroke(1.dp, guard.scamFg),
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.DeleteForever, contentDescription = null, tint = guard.scamFg)
                Spacer(Modifier.width(6.dp))
                Text("مسح كل الرسائل والبيانات المشفرة على الجهاز", color = guard.scamFg)
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}
