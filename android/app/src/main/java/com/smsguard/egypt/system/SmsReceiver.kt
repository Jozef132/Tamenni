package com.smsguard.egypt.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import androidx.core.content.ContextCompat
import com.smsguard.egypt.SmsGuardApp

/**
 * Captures incoming SMS_RECEIVED broadcasts, groups multi-part Arabic PDUs by sender,
 * and delegates processing to SmsAnalysisService (foreground service).
 */
class SmsReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return

        val app = context.applicationContext as? SmsGuardApp ?: return
        if (!app.settingsPrefs.snapshot().consentGranted) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return

        // Concatenate multi-part Arabic SMS PDUs belonging to the same originating address
        val groupedBodies = linkedMapOf<String, StringBuilder>()
        val groupedTimestamps = linkedMapOf<String, Long>()
        for (sms in messages) {
            val sender = sms.displayOriginatingAddress ?: sms.originatingAddress ?: "Unknown"
            val bodyPart = sms.displayMessageBody ?: sms.messageBody ?: ""
            groupedBodies.getOrPut(sender) { StringBuilder() }.append(bodyPart)
            if (sender !in groupedTimestamps) {
                groupedTimestamps[sender] = sms.timestampMillis.takeIf { it > 0 } ?: System.currentTimeMillis()
            }
        }

        for ((sender, bodyBuilder) in groupedBodies) {
            val fullBody = bodyBuilder.toString()
            if (fullBody.isBlank()) continue
            val ts = groupedTimestamps[sender] ?: System.currentTimeMillis()
            val serviceIntent = Intent(context, SmsAnalysisService::class.java).apply {
                putExtra(SmsAnalysisService.EXTRA_SENDER, sender)
                putExtra(SmsAnalysisService.EXTRA_BODY, fullBody)
                putExtra(SmsAnalysisService.EXTRA_TIMESTAMP, ts)
            }
            ContextCompat.startForegroundService(context, serviceIntent)
        }
    }
}
