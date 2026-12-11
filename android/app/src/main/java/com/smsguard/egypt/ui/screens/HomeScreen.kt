package com.smsguard.egypt.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import com.smsguard.egypt.ui.components.scamTypeLabelAr
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.BrightnessAuto
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.ModelTraining
import androidx.compose.material.icons.filled.Payments
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.data.local.ThemeMode
import com.smsguard.egypt.data.repository.SelfTrainProgress
import com.smsguard.egypt.domain.model.MessageSummaryItem
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.system.PermissionStatusSnapshot
import com.smsguard.egypt.ui.components.PulsingStatusDot
import com.smsguard.egypt.ui.components.VerdictBadge
import com.smsguard.egypt.ui.components.scamTypeLabelAr
import com.smsguard.egypt.ui.components.verdictColors
import com.smsguard.egypt.ui.theme.LocalGuardColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
fun HomeScreen(
    messages: List<MessageSummaryItem>,
    permissions: PermissionStatusSnapshot,
    themeMode: ThemeMode,
    expectedTxActive: Boolean,
    isBusy: Boolean,
    selfTrainProgress: SelfTrainProgress?,
    trainingSampleCount: Int,
    statusBanner: String?,
    onClearBanner: () -> Unit,
    onCycleTheme: () -> Unit,
    onOpenMessage: (Long) -> Unit,
    onOpenStats: () -> Unit,
    onOpenSettings: () -> Unit,
    onCollectAllAndTrain: (useCloudForAmbiguous: Boolean) -> Unit,
    onMarkExpectedTx: () -> Unit,
    onAnalyzeManual: (sender: String, body: String) -> Unit
) {
    val guard = LocalGuardColors.current
    var selectedFilter by remember { mutableStateOf<Verdict?>(null) }
    var selectedCategory by remember { mutableStateOf<String?>(null) }
    var searchQuery by remember { mutableStateOf("") }
    var showManualTester by remember { mutableStateOf(false) }
    var useCloudDuringCollect by remember { mutableStateOf(true) }
    var manualSender by remember { mutableStateOf("") }
    var manualBody by remember { mutableStateOf("") }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(statusBanner) {
        if (!statusBanner.isNullOrBlank()) {
            snackbarHostState.showSnackbar(statusBanner)
            onClearBanner()
        }
    }

    val categoryCounts = remember(messages) {
        messages
            .map { it.scamType.trim().lowercase().replace('-', '_').replace(' ', '_') }
            .filter { it.isNotBlank() }
            .groupingBy { it }
            .eachCount()
            .entries
            .sortedByDescending { it.value }
            .take(8)
    }

    val filtered = remember(messages, selectedFilter, selectedCategory, searchQuery) {
        val q = searchQuery.trim().lowercase()
        messages.filter { msg ->
            val normCat = msg.scamType.trim().lowercase().replace('-', '_').replace(' ', '_')
            val matchVerdict = selectedFilter == null || msg.verdict == selectedFilter
            val matchCategory = selectedCategory == null || normCat == selectedCategory
            val matchQuery = q.isEmpty() ||
                msg.sender.lowercase().contains(q) ||
                msg.rawBody.lowercase().contains(q) ||
                msg.headlineReasonAr.lowercase().contains(q) ||
                scamTypeLabelAr(msg.scamType).lowercase().contains(q)
            matchVerdict && matchCategory && matchQuery
        }
    }

    val scamTotal = remember(messages) { messages.count { it.verdict == Verdict.SCAM } }
    val safeTotal = remember(messages) { messages.count { it.verdict == Verdict.SAFE } }
    val suspTotal = remember(messages) { messages.count { it.verdict == Verdict.SUSPICIOUS || it.verdict == Verdict.UNSURE } }

    val themeIcon = when (themeMode) {
        ThemeMode.LIGHT -> Icons.Default.LightMode
        ThemeMode.DARK -> Icons.Default.DarkMode
        ThemeMode.SYSTEM -> Icons.Default.BrightnessAuto
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Shield, contentDescription = null, tint = Color.White)
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text("حارس الرسائل", color = Color.White, fontWeight = FontWeight.Bold)
                            Text(
                                "حماية مصرية بالذكاء الاصطناعي",
                                style = MaterialTheme.typography.labelSmall,
                                color = Color.White.copy(alpha = 0.8f)
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = guard.topBarContainer),
                actions = {
                    IconButton(onClick = onCycleTheme) {
                        Icon(themeIcon, contentDescription = "تغيير المظهر", tint = Color.White)
                    }
                    IconButton(onClick = onOpenStats) {
                        Icon(Icons.Default.BarChart, contentDescription = "الإحصائيات", tint = Color.White)
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "الإعدادات", tint = Color.White)
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item { Spacer(Modifier.height(2.dp)) }

            if (isBusy) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = guard.subtleSurface),
                        border = BorderStroke(1.dp, guard.brandPrimary.copy(alpha = 0.55f)),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "جاري تشغيل الفحص الشامل (TFLite + الإشارات + الروابط + InternLM)...",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                                color = guard.brandPrimary
                            )
                            LinearProgressIndicator(
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp))
                            )
                        }
                    }
                }
            }

            // Hero Protection Dashboard Card
            item {
                Card(
                    shape = RoundedCornerShape(18.dp),
                    border = BorderStroke(1.dp, guard.brandPrimary.copy(alpha = 0.25f)),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(
                                Brush.horizontalGradient(
                                    colors = listOf(
                                        guard.brandPrimary.copy(alpha = 0.14f),
                                        MaterialTheme.colorScheme.surface
                                    )
                                )
                            )
                            .padding(16.dp)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    PulsingStatusDot(
                                        color = if (permissions.receiveSms) guard.safeFg else guard.suspiciousFg
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        text = if (permissions.receiveSms) "الحماية الفورية نشطة" else "صلاحية SMS غير مكتملة",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Surface(
                                    color = guard.subtleSurface,
                                    shape = RoundedCornerShape(12.dp)
                                ) {
                                    Text(
                                        text = "${messages.size} رسالة",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = guard.brandPrimary,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                    )
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                HeroStatPill("آمن", safeTotal, guard.safeFg, guard.safeBg, Modifier.weight(1f))
                                HeroStatPill("مشبوه", suspTotal, guard.suspiciousFg, guard.suspiciousBg, Modifier.weight(1f))
                                HeroStatPill("نصب", scamTotal, guard.scamFg, guard.scamBg, Modifier.weight(1f))
                            }
                        }
                    }
                }
            }

            // Quick Actions, Collective Training & Expandable Manual Tester
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, guard.cardBorder),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onMarkExpectedTx,
                                border = BorderStroke(1.dp, if (expectedTxActive) guard.safeFg else guard.cardBorder),
                                modifier = Modifier.weight(1f)
                            ) {
                                if (expectedTxActive) {
                                    Icon(Icons.Default.Check, contentDescription = null, tint = guard.safeFg, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                }
                                Text(
                                    if (expectedTxActive) "منتظر تحويل (مفعّل)" else "أنا منتظر تحويل",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Button(
                                onClick = { showManualTester = !showManualTester },
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(if (showManualTester) "إخفاء الفحص" else "فحص رسالة يدوياً", maxLines = 1)
                            }
                        }

                        if (permissions.readSms) {
                            OutlinedButton(
                                onClick = { onCollectAllAndTrain(useCloudDuringCollect) },
                                enabled = selfTrainProgress == null,
                                border = BorderStroke(1.dp, guard.brandPrimary.copy(alpha = 0.5f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.ModelTraining, contentDescription = null, tint = guard.brandPrimary, modifier = Modifier.size(17.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("جمع كل رسائل SMS وتدريب الذكاء المشترك ($trainingSampleCount عينة)")
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Checkbox(
                                    checked = useCloudDuringCollect,
                                    onCheckedChange = { useCloudDuringCollect = it }
                                )
                                Text(
                                    "فحص كل الرسائل بـ InternLM في الخلفية بعد الجمع",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = guard.mutedText
                                )
                            }
                        }

                        AnimatedVisibility(
                            visible = selfTrainProgress != null,
                            enter = fadeIn() + expandVertically(),
                            exit = fadeOut() + shrinkVertically()
                        ) {
                            selfTrainProgress?.let { prog ->
                                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    if (prog.totalInbox > 0) {
                                        LinearProgressIndicator(
                                            progress = { (prog.processed.toFloat() / prog.totalInbox.toFloat()).coerceIn(0f, 1f) },
                                            color = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp))
                                        )
                                    } else {
                                        LinearProgressIndicator(
                                            color = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp))
                                        )
                                    }
                                    Text(
                                        text = prog.stageLabelAr,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = guard.brandPrimary
                                    )
                                }
                            }
                        }

                        AnimatedVisibility(
                            visible = showManualTester,
                            enter = fadeIn() + expandVertically(),
                            exit = fadeOut() + shrinkVertically()
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("جرّب أمثلة سريعة:", style = MaterialTheme.typography.labelSmall, color = guard.mutedText)
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SuggestionChip(
                                        onClick = {
                                            manualSender = "01094827163"
                                            manualBody = "معلش حولتلك 1850 جنيه بالغلط على محفظتك، ابني في المستشفى رجعهملي على 01094827163"
                                        },
                                        label = { Text("حولتلك بالغلط") }
                                    )
                                    SuggestionChip(
                                        onClick = {
                                            manualSender = "VF-Cash"
                                            manualBody = "تنبيه عاجل: محفظتك موقوفة، فعلها فوراً عبر https://vfcash-eg.xyz/login"
                                        },
                                        label = { Text("تصيد VF-Cash") }
                                    )
                                    SuggestionChip(
                                        onClick = {
                                            manualSender = "NBE"
                                            manualBody = "رمز التحقق الخاص بك هو 849201 لإتمام عملية بمبلغ 500 جنيه. لا تشارك الرمز مع أحد."
                                        },
                                        label = { Text("OTP بنكي سليم") }
                                    )
                                }
                                OutlinedTextField(
                                    value = manualSender,
                                    onValueChange = { manualSender = it },
                                    label = { Text("المرسل (مثال: 01094827163 أو VF-Cash)") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                OutlinedTextField(
                                    value = manualBody,
                                    onValueChange = { manualBody = it },
                                    label = { Text("نص الرسالة") },
                                    minLines = 3,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Button(
                                    onClick = {
                                        onAnalyzeManual(manualSender, manualBody)
                                        manualSender = ""
                                        manualBody = ""
                                        showManualTester = false
                                    },
                                    enabled = manualSender.isNotBlank() && manualBody.isNotBlank(),
                                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("افحص الرسالة دلوقتي", fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                }
            }

            // Search & Filter Bar
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text("ابحث بالمرسل أو نص الرسالة...") },
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                        trailingIcon = {
                            if (searchQuery.isNotEmpty()) {
                                IconButton(onClick = { searchQuery = "" }) {
                                    Icon(Icons.Default.Close, contentDescription = "مسح البحث")
                                }
                            }
                        },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    )

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        FilterChip(
                            selected = selectedFilter == null,
                            onClick = { selectedFilter = null },
                            label = { Text("الكل (${messages.size})") }
                        )
                        Verdict.entries.forEach { v ->
                            val count = messages.count { it.verdict == v }
                            FilterChip(
                                selected = selectedFilter == v,
                                onClick = { selectedFilter = if (selectedFilter == v) null else v },
                                label = { Text("${v.labelAr} ($count)") }
                            )
                        }
                    }

                    if (categoryCounts.isNotEmpty()) {
                        LazyRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            item {
                                FilterChip(
                                    selected = selectedCategory == null,
                                    onClick = { selectedCategory = null },
                                    label = { Text("كل التصنيفات") }
                                )
                            }
                            items(categoryCounts, key = { it.key }) { entry ->
                                FilterChip(
                                    selected = selectedCategory == entry.key,
                                    onClick = {
                                        selectedCategory = if (selectedCategory == entry.key) null else entry.key
                                    },
                                    label = { Text("${scamTypeLabelAr(entry.key)} (${entry.value})") }
                                )
                            }
                        }
                    }
                }
            }

            if (filtered.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        border = BorderStroke(1.dp, guard.cardBorder),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(28.dp).fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Default.Shield, contentDescription = null, tint = guard.brandPrimary, modifier = Modifier.size(36.dp))
                            Spacer(Modifier.height(10.dp))
                            Text("لا توجد رسائل مطابقة في هذا القسم", fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "أي رسالة SMS هتوصل تليفونك هتتفحص تلقائياً فوراً، أو تقدر تستخدم زر (فحص رسالة يدوياً).",
                                style = MaterialTheme.typography.bodySmall,
                                color = guard.mutedText
                            )
                        }
                    }
                }
            } else {
                items(filtered, key = { it.id }) { msg ->
                    MessageRowCard(
                        msg = msg,
                        onClick = { onOpenMessage(msg.id) },
                        modifier = Modifier.animateItemPlacement()
                    )
                }
            }

            item { Spacer(Modifier.height(20.dp)) }
        }
    }
}

@Composable
private fun HeroStatPill(
    label: String,
    value: Int,
    fg: Color,
    bg: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        color = bg,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, fg.copy(alpha = 0.25f)),
        modifier = modifier
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp)
        ) {
            Text(value.toString(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.ExtraBold, color = fg)
            Text(label, style = MaterialTheme.typography.labelSmall, color = fg)
        }
    }
}

@Composable
private fun MessageRowCard(
    msg: MessageSummaryItem,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val guard = LocalGuardColors.current
    val (fg, _) = verdictColors(msg.verdict)
    val timeStr = remember(msg.timestampMs) {
        SimpleDateFormat("dd/MM hh:mm a", Locale("ar", "EG")).format(Date(msg.timestampMs))
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, fg.copy(alpha = 0.28f)),
        shape = RoundedCornerShape(16.dp),
        modifier = modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
            Box(
                modifier = Modifier
                    .width(5.dp)
                    .fillMaxHeight()
                    .background(fg)
            )
            Column(
                modifier = Modifier.padding(14.dp).weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = msg.sender,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    VerdictBadge(msg.verdict)
                }

                Text(
                    text = msg.rawBody,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodyMedium
                )

                Text(
                    text = msg.headlineReasonAr,
                    style = MaterialTheme.typography.bodySmall,
                    color = fg,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                if (msg.firstAmount != null || msg.urlCount > 0) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        msg.firstAmount?.let { amt ->
                            Surface(color = guard.subtleSurface, shape = RoundedCornerShape(8.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                                ) {
                                    Icon(Icons.Default.Payments, contentDescription = null, tint = guard.brandPrimary, modifier = Modifier.size(13.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("${amt.toInt()} ج.م", style = MaterialTheme.typography.labelSmall, color = guard.brandPrimary)
                                }
                            }
                        }
                        if (msg.urlCount > 0) {
                            Surface(color = guard.subtleSurface, shape = RoundedCornerShape(8.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                                ) {
                                    Icon(Icons.Default.Link, contentDescription = null, tint = guard.suspiciousFg, modifier = Modifier.size(13.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("رابط (${msg.urlCount})", style = MaterialTheme.typography.labelSmall, color = guard.suspiciousFg)
                                }
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "${scamTypeLabelAr(msg.scamType)} • خطورة ${msg.riskScore}%",
                        style = MaterialTheme.typography.labelSmall,
                        color = guard.mutedText
                    )
                    Text(
                        text = timeStr,
                        style = MaterialTheme.typography.labelSmall,
                        color = guard.mutedText
                    )
                }
            }
        }
    }
}
