package com.smsguard.egypt.data.local

import android.content.Context
import android.os.Build
import com.smsguard.egypt.BuildConfig

enum class ThemeMode(val key: String, val labelAr: String) {
    SYSTEM("system", "تلقائي"),
    LIGHT("light", "فاتح"),
    DARK("dark", "داكن");

    companion object {
        fun fromKey(value: String?): ThemeMode =
            entries.firstOrNull { it.key.equals(value, ignoreCase = true) } ?: SYSTEM
    }
}

data class UserPreferencesSnapshot(
    val consentGranted: Boolean,
    val cloudAnalysisEnabled: Boolean,
    val offlineOnlyMode: Boolean,
    val inboxScanPrompted: Boolean,
    val collectiveLearningEnabled: Boolean,
    val alwaysAnalyzeWithAi: Boolean,
    val themeMode: ThemeMode,
    val backendBaseUrl: String,
    val userPhoneNumber: String,
    val familyProtectionEnabled: Boolean,
    val familyContactName: String,
    val familyContactPhone: String,
    val familyAutoSmsEnabled: Boolean
)

class AppSettingsPreferences(context: Context) {
    private val prefs = context.getSharedPreferences("sms_guard_settings", Context.MODE_PRIVATE)

    private val defaultUrl: String
        get() {
            val isEmulator = Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.startsWith("unknown") ||
                Build.MODEL.contains("Emulator") ||
                Build.MODEL.contains("Android SDK built for")
            return if (isEmulator) BuildConfig.DEFAULT_BACKEND_URL else "http://127.0.0.1:8000"
        }

    fun snapshot(): UserPreferencesSnapshot {
        val rawSavedUrl = prefs.getString(KEY_BACKEND_URL, null)
        val isRealPhone = !(Build.FINGERPRINT.startsWith("generic") ||
            Build.FINGERPRINT.startsWith("unknown") ||
            Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("Android SDK built for"))
        val resolvedUrl = when {
            rawSavedUrl.isNullOrBlank() -> defaultUrl
            isRealPhone && rawSavedUrl == "http://10.0.2.2:8000" -> "http://127.0.0.1:8000"
            else -> rawSavedUrl
        }
        return UserPreferencesSnapshot(
            consentGranted = prefs.getBoolean(KEY_CONSENT_GRANTED, false),
            cloudAnalysisEnabled = prefs.getBoolean(KEY_CLOUD_ENABLED, true),
            offlineOnlyMode = prefs.getBoolean(KEY_OFFLINE_ONLY, false),
            inboxScanPrompted = prefs.getBoolean(KEY_INBOX_PROMPTED, false),
            collectiveLearningEnabled = prefs.getBoolean(KEY_COLLECTIVE_LEARNING, true),
            alwaysAnalyzeWithAi = prefs.getBoolean(KEY_ALWAYS_ANALYZE_AI, true),
            themeMode = ThemeMode.fromKey(prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.key)),
            backendBaseUrl = resolvedUrl,
            userPhoneNumber = prefs.getString(KEY_USER_PHONE, "") ?: "",
            familyProtectionEnabled = prefs.getBoolean(KEY_FAMILY_ENABLED, false),
            familyContactName = prefs.getString(KEY_FAMILY_NAME, "") ?: "",
            familyContactPhone = prefs.getString(KEY_FAMILY_PHONE, "") ?: "",
            familyAutoSmsEnabled = prefs.getBoolean(KEY_FAMILY_AUTO_SMS, false)
        )
    }

    fun setConsentGranted(granted: Boolean, cloudEnabled: Boolean) {
        prefs.edit()
            .putBoolean(KEY_CONSENT_GRANTED, granted)
            .putBoolean(KEY_CLOUD_ENABLED, cloudEnabled)
            .apply()
    }

    fun setOfflineOnlyMode(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_OFFLINE_ONLY, enabled).apply()
    }

    fun setInboxScanPrompted(done: Boolean) {
        prefs.edit().putBoolean(KEY_INBOX_PROMPTED, done).apply()
    }

    fun setCollectiveLearningEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_COLLECTIVE_LEARNING, enabled).apply()
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.edit().putString(KEY_THEME_MODE, mode.key).apply()
    }

    fun setAlwaysAnalyzeWithAi(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ALWAYS_ANALYZE_AI, enabled).apply()
    }

    fun setBackendBaseUrl(url: String) {
        prefs.edit().putString(KEY_BACKEND_URL, url.trim().trimEnd('/')).apply()
    }

    fun setUserPhoneNumber(phone: String) {
        prefs.edit().putString(KEY_USER_PHONE, phone.trim()).apply()
    }

    fun getLastReanalyzedEngineVersion(): Int = prefs.getInt(KEY_ENGINE_MIGRATION_VER, 0)

    fun setLastReanalyzedEngineVersion(version: Int) {
        prefs.edit().putInt(KEY_ENGINE_MIGRATION_VER, version).apply()
    }

    fun updateFamilyProtection(
        enabled: Boolean,
        contactName: String,
        contactPhone: String,
        autoSmsEnabled: Boolean
    ) {
        prefs.edit()
            .putBoolean(KEY_FAMILY_ENABLED, enabled)
            .putString(KEY_FAMILY_NAME, contactName.trim())
            .putString(KEY_FAMILY_PHONE, contactPhone.trim())
            .putBoolean(KEY_FAMILY_AUTO_SMS, autoSmsEnabled)
            .apply()
    }

    companion object {
        private const val KEY_CONSENT_GRANTED = "consent_granted"
        private const val KEY_CLOUD_ENABLED = "cloud_analysis_enabled"
        private const val KEY_OFFLINE_ONLY = "offline_only_mode"
        private const val KEY_INBOX_PROMPTED = "inbox_scan_prompted"
        private const val KEY_COLLECTIVE_LEARNING = "collective_learning_enabled"
        private const val KEY_ALWAYS_ANALYZE_AI = "always_analyze_with_ai"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_BACKEND_URL = "backend_base_url"
        private const val KEY_USER_PHONE = "user_phone_number"
        private const val KEY_ENGINE_MIGRATION_VER = "last_reanalyzed_engine_ver"
        private const val KEY_FAMILY_ENABLED = "family_protection_enabled"
        private const val KEY_FAMILY_NAME = "family_contact_name"
        private const val KEY_FAMILY_PHONE = "family_contact_phone"
        private const val KEY_FAMILY_AUTO_SMS = "family_auto_sms_enabled"
    }
}
