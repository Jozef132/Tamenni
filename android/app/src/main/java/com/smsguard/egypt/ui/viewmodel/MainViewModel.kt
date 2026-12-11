package com.smsguard.egypt.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.smsguard.egypt.SmsGuardApp
import com.smsguard.egypt.data.local.AdaptiveWeightsEntity
import com.smsguard.egypt.data.local.BlockedSenderEntity
import com.smsguard.egypt.data.local.ScamTypeCount
import com.smsguard.egypt.data.local.ThemeMode
import com.smsguard.egypt.data.local.UserPreferencesSnapshot
import com.smsguard.egypt.data.repository.SelfTrainProgress
import com.smsguard.egypt.domain.model.CompleteAnalysisResult
import com.smsguard.egypt.domain.model.MessageSummaryItem
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.system.NotificationHelper
import com.smsguard.egypt.system.PermissionHelper
import com.smsguard.egypt.system.PermissionStatusSnapshot
import com.smsguard.egypt.ui.components.DailyActivityPoint
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as SmsGuardApp
    private val repo = app.messageRepository
    private val prefs = app.settingsPrefs
    private val configRepo = app.configRepository

    val messages: StateFlow<List<MessageSummaryItem>> = repo.observeMessageSummaries()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val totalCount: StateFlow<Int> = repo.observeTotalCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val scamCount: StateFlow<Int> = repo.observeScamCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val suspiciousCount: StateFlow<Int> = repo.observeSuspiciousCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val scamTypeBreakdown: StateFlow<List<ScamTypeCount>> = repo.observeScamTypeBreakdown()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val allCategoryBreakdown: StateFlow<List<ScamTypeCount>> = repo.observeAllCategoryBreakdown()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val blockedSenders: StateFlow<List<BlockedSenderEntity>> = repo.observeBlockedSenders()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val trainingSampleCount: StateFlow<Int> = repo.observeTrainingSampleCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val learnedPatternCount: StateFlow<Int> = repo.observeLearnedPatternCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val adaptiveState: StateFlow<AdaptiveWeightsEntity?> = repo.observeAdaptiveState()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val globalState: StateFlow<AdaptiveWeightsEntity?> = repo.observeGlobalState()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val sevenDayActivity: StateFlow<List<DailyActivityPoint>> = messages
        .map { list -> computeSevenDayActivity(list) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _selfTrainProgress = MutableStateFlow<SelfTrainProgress?>(null)
    val selfTrainProgress: StateFlow<SelfTrainProgress?> = _selfTrainProgress.asStateFlow()

    private val _prefsSnapshot = MutableStateFlow(prefs.snapshot())
    val prefsSnapshot: StateFlow<UserPreferencesSnapshot> = _prefsSnapshot.asStateFlow()

    private val _permissions = MutableStateFlow(PermissionHelper.inspectStatus(app))
    val permissions: StateFlow<PermissionStatusSnapshot> = _permissions.asStateFlow()

    private val _expectedTxActive = MutableStateFlow(false)
    val expectedTxActive: StateFlow<Boolean> = _expectedTxActive.asStateFlow()

    private val _isBusy = MutableStateFlow(false)
    val isBusy: StateFlow<Boolean> = _isBusy.asStateFlow()

    @Volatile
    private var autoCollectStarted = false

    @Volatile
    private var aiSweepRunning = false

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    private val _configVersion = MutableStateFlow(configRepo.getConfig().configVersion)
    val configVersion: StateFlow<String> = _configVersion.asStateFlow()

    init {
        viewModelScope.launch {
            _expectedTxActive.value = repo.hasActiveExpectedTransaction()
            if (prefs.getLastReanalyzedEngineVersion() < 5) {
                prefs.setLastReanalyzedEngineVersion(5)
                val updated = repo.reanalyzeAllStoredLocallyBatch()
                if (updated > 0) {
                    _statusBanner.value = "تم تحديث تصنيف $updated رسالة تلقائياً بالنسخة الجديدة."
                }
            }
            repo.syncGlobalWeightsFromServer()
            maybeAutoCollectOnInstall()
            maybeRunBackgroundAiSweep()
        }
    }

    fun observeMessage(id: Long): Flow<CompleteAnalysisResult?> = repo.observeMessageById(id)

    fun refreshPermissions() {
        _permissions.value = PermissionHelper.inspectStatus(app)
        maybeAutoCollectOnInstall()
        maybeRunBackgroundAiSweep()
    }

    fun clearStatusBanner() {
        _statusBanner.value = null
    }

    fun grantConsent(cloudEnabled: Boolean, userPhone: String) {
        prefs.setConsentGranted(true, cloudEnabled)
        if (userPhone.isNotBlank()) {
            prefs.setUserPhoneNumber(userPhone)
        }
        _prefsSnapshot.value = prefs.snapshot()
        maybeAutoCollectOnInstall()
    }

    private fun maybeAutoCollectOnInstall() {
        val snap = prefs.snapshot()
        val perm = _permissions.value
        if (!autoCollectStarted && snap.consentGranted && perm.readSms && !snap.inboxScanPrompted) {
            autoCollectStarted = true
            collectAllSmsAndTrain(useCloudForAll = snap.cloudAnalysisEnabled && !snap.offlineOnlyMode)
        }
    }

    fun collectAllSmsAndTrain(useCloudForAll: Boolean = true) {
        if (_selfTrainProgress.value != null) return
        viewModelScope.launch {
            try {
                val summary = repo.collectAllInboxAndSelfTrain(limit = 5000) { prog ->
                    _selfTrainProgress.value = prog
                }
                _prefsSnapshot.value = prefs.snapshot()
                _statusBanner.value = "تم جمع ${summary.totalCollected} رسالة (${summary.newlyAdded} جديدة) والتدريب المحلي (إصدار جماعي #${summary.globalModelVersion})."
                _selfTrainProgress.value = null

                if (useCloudForAll) {
                    maybeRunBackgroundAiSweep()
                }
            } finally {
                _selfTrainProgress.value = null
            }
        }
    }

    fun maybeRunBackgroundAiSweep() {
        val snap = prefs.snapshot()
        if (aiSweepRunning || !snap.consentGranted || !snap.cloudAnalysisEnabled || snap.offlineOnlyMode || !snap.alwaysAnalyzeWithAi) {
            return
        }
        aiSweepRunning = true
        viewModelScope.launch {
            try {
                val done = repo.analyzeAllPendingWithInternLm { prog ->
                    _selfTrainProgress.value = prog
                }
                if (done > 0) {
                    _statusBanner.value = "تم فحص كل الرسائل ($done رسالة) بالذكاء الاصطناعي (InternLM) والقواعد المحلية!"
                }
            } finally {
                _selfTrainProgress.value = null
                aiSweepRunning = false
            }
        }
    }

    fun ensureMessageCheckedByAi(msg: CompleteAnalysisResult) {
        val snap = prefs.snapshot()
        if (msg.fusionExplanation.usedCloudLlm || !snap.cloudAnalysisEnabled || snap.offlineOnlyMode || !snap.alwaysAnalyzeWithAi) {
            return
        }
        viewModelScope.launch {
            repo.analyzeAndSave(
                sender = msg.sender,
                body = msg.rawBody,
                timestampMs = msg.timestampMs,
                forceDeepCloudCheck = true,
                allowCloud = true,
                existingRowId = msg.id
            )
        }
    }

    fun retrainAndReevaluateAll() {
        viewModelScope.launch {
            _selfTrainProgress.value = SelfTrainProgress(0, 0, "جاري تحديث النموذج ومزامنة الذكاء الجماعي...")
            try {
                repo.syncGlobalWeightsFromServer()
                val st = repo.retrainLocalAdaptiveModel()
                val updated = repo.reanalyzeAllStoredLocallyBatch()
                _statusBanner.value = "تم التدريب على ${st.sampleCount} رسالة (${st.userCorrectionCount} تصحيح منك) وتحديث $updated رسالة."
            } finally {
                _selfTrainProgress.value = null
            }
        }
    }

    fun analyzeManualSms(sender: String, body: String, onDone: (Long) -> Unit) {
        if (sender.isBlank() || body.isBlank()) return
        viewModelScope.launch {
            _isBusy.value = true
            try {
                val res = repo.analyzeAndSave(
                    sender = sender.trim(),
                    body = body.trim(),
                    forceDeepCloudCheck = true,
                    allowCloud = true,
                    bypassPatternCache = true,
                    prioritizeOverBackground = true
                )
                val usedLiveInternLm = res.fusionExplanation.signalContributions.containsKey("cloud_llm")
                val snap = prefs.snapshot()
                _statusBanner.value = when {
                    usedLiveInternLm -> "✓ اكتمل الفحص الشامل (TFLite + الإشارات + الخادم + InternLM)"
                    !snap.consentGranted || !snap.cloudAnalysisEnabled || snap.offlineOnlyMode ->
                        "⚠ تم الفحص محلياً فقط لأن الوضع المحلي أو السحابة مغلق في الإعدادات."
                    res.fusionExplanation.usedCloudLlm ->
                        "⚠ الخادم استجاب بالتقييم الاحتياطي — راجع اتصال الخادم بموديل InternLM."
                    else ->
                        "⚠ تعذر الاتصال بـ InternLM (${snap.backendBaseUrl}) — النتيجة المعروضة محلية فقط."
                }
                NotificationHelper.showVerdictHeadsUpNotification(app, res)
                onDone(res.id)
            } finally {
                _isBusy.value = false
            }
        }
    }

    fun reanalyzeDeepWithCloud(msg: CompleteAnalysisResult) {
        viewModelScope.launch {
            _isBusy.value = true
            try {
                val res = repo.analyzeAndSave(
                    sender = msg.sender,
                    body = msg.rawBody,
                    timestampMs = msg.timestampMs,
                    forceDeepCloudCheck = true,
                    existingRowId = msg.id,
                    bypassPatternCache = true,
                    prioritizeOverBackground = true
                )
                val usedLiveInternLm = res.fusionExplanation.signalContributions.containsKey("cloud_llm")
                _statusBanner.value = if (usedLiveInternLm) {
                    "✓ تم إعادة الفحص بالكامل عبر InternLM: ${res.verdict.labelAr} (${res.riskScore}%)"
                } else {
                    "⚠ لم يستجب InternLM — تم تحديث الفحص المحلي فقط (${res.riskScore}%)"
                }
            } finally {
                _isBusy.value = false
            }
        }
    }

    fun markExpectedTransaction() {
        viewModelScope.launch {
            repo.logExpectedTransaction("المستخدم أكد انتظار تحويل خلال الساعة القادمة", 60)
            _expectedTxActive.value = true
            _statusBanner.value = "تمام، سجلنا إنك منتظر تحويل لمدة ساعة لتحسين دقة السياق."
        }
    }

    fun submitFeedback(messageId: Long, isScam: Boolean) {
        viewModelScope.launch {
            repo.submitUserFeedback(messageId, isScam)
            _statusBanner.value = if (isScam) {
                "شكراً! سجلنا إنها نصب وحدثنا حساسية الفحص وسمعة المرسل."
            } else {
                "تمام! سجلنا إنها سليمة وظبطنا حدود الفحص على جهازك."
            }
        }
    }

    fun reportMessage(messageId: Long) {
        viewModelScope.launch {
            repo.reportScamToCommunity(messageId)
            _statusBanner.value = "تم إرسال البلاغ (كـ Hash مشفر بدون نص الرسالة) لحماية باقي المستخدمين."
        }
    }

    fun blockSender(sender: String) {
        viewModelScope.launch {
            repo.blockSender(sender)
            _statusBanner.value = "تم حظر المرسل ($sender) محلياً في التطبيق."
        }
    }

    fun unblockSender(normalizedSender: String) {
        viewModelScope.launch {
            repo.unblockSender(normalizedSender)
        }
    }

    fun setOfflineOnlyMode(enabled: Boolean) {
        prefs.setOfflineOnlyMode(enabled)
        _prefsSnapshot.value = prefs.snapshot()
    }

    fun setCollectiveLearningEnabled(enabled: Boolean) {
        prefs.setCollectiveLearningEnabled(enabled)
        _prefsSnapshot.value = prefs.snapshot()
    }

    fun setAlwaysAnalyzeWithAi(enabled: Boolean) {
        prefs.setAlwaysAnalyzeWithAi(enabled)
        _prefsSnapshot.value = prefs.snapshot()
        if (enabled) maybeRunBackgroundAiSweep()
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.setThemeMode(mode)
        _prefsSnapshot.value = prefs.snapshot()
    }

    fun cycleThemeMode() {
        val next = when (_prefsSnapshot.value.themeMode) {
            ThemeMode.SYSTEM -> ThemeMode.DARK
            ThemeMode.DARK -> ThemeMode.LIGHT
            ThemeMode.LIGHT -> ThemeMode.SYSTEM
        }
        setThemeMode(next)
    }

    private fun computeSevenDayActivity(list: List<MessageSummaryItem>): List<DailyActivityPoint> {
        val cal = Calendar.getInstance()
        cal.set(Calendar.HOUR_OF_DAY, 0)
        cal.set(Calendar.MINUTE, 0)
        cal.set(Calendar.SECOND, 0)
        cal.set(Calendar.MILLISECOND, 0)
        val dayFmt = SimpleDateFormat("dd/MM", Locale.US)

        val buckets = (6 downTo 0).map { daysAgo ->
            val startCal = (cal.clone() as Calendar).apply { add(Calendar.DAY_OF_YEAR, -daysAgo) }
            val startMs = startCal.timeInMillis
            val endMs = startMs + 86_400_000L
            val inDay = list.filter { it.timestampMs in startMs until endMs }
            val risky = inDay.count { it.verdict == Verdict.SCAM || it.verdict == Verdict.SUSPICIOUS }
            DailyActivityPoint(
                dayLabel = dayFmt.format(startCal.time),
                totalCount = inDay.size,
                riskyCount = risky
            )
        }
        return buckets
    }

    fun updateBackendUrl(url: String) {
        prefs.setBackendBaseUrl(url)
        _prefsSnapshot.value = prefs.snapshot()
        _statusBanner.value = "تم حفظ عنوان الخادم."
    }

    fun updateUserPhone(phone: String) {
        prefs.setUserPhoneNumber(phone)
        _prefsSnapshot.value = prefs.snapshot()
        _statusBanner.value = "تم حفظ رقمك لإخفائه قبل أي تحليل سحابي."
    }

    fun updateFamilyProtection(
        enabled: Boolean,
        contactName: String,
        contactPhone: String,
        autoSmsEnabled: Boolean
    ) {
        prefs.updateFamilyProtection(enabled, contactName, contactPhone, autoSmsEnabled)
        _prefsSnapshot.value = prefs.snapshot()
        _statusBanner.value = if (enabled) "تم تفعيل وضع حماية العائلة." else "تم إيقاف وضع حماية العائلة."
    }

    fun refreshRemoteConfig() {
        viewModelScope.launch {
            _isBusy.value = true
            val res = configRepo.refreshFromBackend(prefs.snapshot().backendBaseUrl)
            _isBusy.value = false
            res.onSuccess {
                _configVersion.value = it.configVersion
                _statusBanner.value = "تم تحديث قائمة البنوك والمحافظ الموثوقة (إصدار ${it.configVersion})."
            }.onFailure {
                _statusBanner.value = "تعذر الاتصال بالخادم لتحديث القائمة، بنستخدم النسخة المحفوظة (${_configVersion.value})."
            }
        }
    }

    fun testBackendConnection() {
        viewModelScope.launch {
            _isBusy.value = true
            val (ok, detail) = app.backendApiClient.testHealth()
            _isBusy.value = false
            _statusBanner.value = if (ok) {
                "الخادم متصل بنجاح! ($detail)"
            } else {
                "تعذر الاتصال بالخادم: $detail"
            }
        }
    }

    fun wipeAllData() {
        viewModelScope.launch {
            repo.wipeAllLocalData()
            _expectedTxActive.value = false
            _statusBanner.value = "تم مسح كل الرسائل والبيانات المحلية المشفرة."
        }
    }

    fun filterMessages(list: List<CompleteAnalysisResult>, filter: Verdict?): List<CompleteAnalysisResult> {
        return if (filter == null) list else list.filter { it.verdict == filter }
    }
}
