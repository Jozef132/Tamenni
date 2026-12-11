package com.smsguard.egypt.system

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.telephony.SmsManager
import androidx.core.content.ContextCompat
import com.smsguard.egypt.data.local.UserPreferencesSnapshot
import com.smsguard.egypt.data.remote.BackendApiClient
import com.smsguard.egypt.domain.model.CompleteAnalysisResult
import com.smsguard.egypt.domain.model.Verdict

/**
 * Family Protection mode:
 * Sends a privacy-masked alert (never includes OTPs/cards/accounts) to a trusted contact
 * when a high-risk message arrives, preferring backend relay or explicit opt-in SMS.
 */
object FamilyProtectionManager {

    suspend fun maybeAlertTrustedContact(
        context: Context,
        prefs: UserPreferencesSnapshot,
        apiClient: BackendApiClient,
        result: CompleteAnalysisResult
    ) {
        if (!prefs.familyProtectionEnabled) return
        if (prefs.familyContactPhone.isBlank()) return
        if (result.verdict != Verdict.SCAM && result.riskScore < 75) return

        val contactLabel = prefs.familyContactName.ifBlank { prefs.familyContactPhone }
        val summaryAr =
            "تنبيه من حارس الرسائل: وصلت رسالة نصب محتملة من (${result.sender}) بنسبة خطورة ${result.riskScore}%. السبب: ${result.headlineReasonAr}. يُرجى التنبيه بعدم التحويل أو فتح أي روابط."

        if (prefs.cloudAnalysisEnabled && !prefs.offlineOnlyMode) {
            apiClient.sendFamilyRelayAlert(
                contactLabel = contactLabel,
                maskedSummaryAr = summaryAr,
                senderDisplay = result.sender,
                riskScore = result.riskScore,
                scamType = result.scamType
            )
        }

        val hasSendSms = ContextCompat.checkSelfPermission(context, Manifest.permission.SEND_SMS) ==
            PackageManager.PERMISSION_GRANTED
        if (prefs.familyAutoSmsEnabled && hasSendSms) {
            try {
                val smsManager = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    context.getSystemService(SmsManager::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    SmsManager.getDefault()
                }
                val parts = smsManager.divideMessage(summaryAr)
                smsManager.sendMultipartTextMessage(prefs.familyContactPhone, null, parts, null, null)
                return
            } catch (_: Exception) {
                // Fall back to notification composer
            }
        }

        NotificationHelper.showFamilyComposeFallbackNotification(
            context = context,
            contactPhone = prefs.familyContactPhone,
            contactName = contactLabel,
            alertText = summaryAr
        )
    }
}
