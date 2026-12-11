package com.smsguard.egypt.system

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.smsguard.egypt.MainActivity
import com.smsguard.egypt.R
import com.smsguard.egypt.domain.model.CompleteAnalysisResult
import com.smsguard.egypt.domain.model.Verdict

object NotificationHelper {
    const val CHANNEL_VERDICT = "sms_guard_verdicts_high"
    const val CHANNEL_SERVICE = "sms_guard_service_low"
    const val CHANNEL_FAMILY = "sms_guard_family_alerts"
    const val EXTRA_OPEN_MESSAGE_ID = "open_message_id"

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val verdictChannel = NotificationChannel(
            CHANNEL_VERDICT,
            context.getString(R.string.verdict_notification_channel),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "إشعارات فورية بتصنيف الرسائل الواردة (آمن / مشبوه / نصب)"
            enableVibration(true)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }

        val serviceChannel = NotificationChannel(
            CHANNEL_SERVICE,
            context.getString(R.string.service_notification_channel),
            NotificationManager.IMPORTANCE_LOW
        )

        val familyChannel = NotificationChannel(
            CHANNEL_FAMILY,
            "تنبيهات حماية العائلة",
            NotificationManager.IMPORTANCE_HIGH
        )

        nm.createNotificationChannel(verdictChannel)
        nm.createNotificationChannel(serviceChannel)
        nm.createNotificationChannel(familyChannel)
    }

    fun buildServiceRunningNotification(context: Context): Notification {
        ensureChannels(context)
        return NotificationCompat.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle(context.getString(R.string.service_running_title))
            .setContentText(context.getString(R.string.service_running_body))
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    fun showVerdictHeadsUpNotification(context: Context, result: CompleteAnalysisResult) {
        if (!canPostNotifications(context)) return
        ensureChannels(context)

        val emoji = when (result.verdict) {
            Verdict.SAFE -> "\uD83D\uDFE2"       // Green circle
            Verdict.SUSPICIOUS -> "\uD83D\uDFE1" // Yellow circle
            Verdict.SCAM -> "\uD83D\uDD34"       // Red circle
            Verdict.UNSURE -> "\u26AA"           // Gray/white circle
        }
        val title = "$emoji ${result.verdict.labelAr} • ${result.sender} (${result.riskScore}%)"
        val oneLineReason = result.headlineReasonAr

        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_MESSAGE_ID, result.id)
        }
        val contentPi = PendingIntent.getActivity(
            context,
            result.id.toInt(),
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = NotificationCompat.Builder(context, CHANNEL_VERDICT)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setColor(result.verdict.colorHex.toInt())
            .setColorized(result.verdict == Verdict.SCAM || result.verdict == Verdict.SUSPICIOUS)
            .setContentTitle(title)
            .setContentText(oneLineReason)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$oneLineReason\n${result.recommendedActionAr}"))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(true)
            .setContentIntent(contentPi)

        // Reality-check quick action via ACTION_DIAL if USSD exists (user confirms dialing)
        val ussd = result.realityCheckTarget?.ussdCode
        if (!ussd.isNullOrBlank()) {
            val dialIntent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:${Uri.encode(ussd)}")).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            val dialPi = PendingIntent.getActivity(
                context,
                (result.id * 31 + 7).toInt(),
                dialIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.addAction(
                android.R.drawable.ic_menu_call,
                "تحقق في تطبيقي ($ussd)",
                dialPi
            )
        }

        NotificationManagerCompat.from(context).notify(
            2000 + (result.id.toInt() % 500),
            builder.build()
        )
    }

    fun showFamilyComposeFallbackNotification(
        context: Context,
        contactPhone: String,
        contactName: String,
        alertText: String
    ) {
        if (!canPostNotifications(context)) return
        ensureChannels(context)
        val smsIntent = Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:${Uri.encode(contactPhone)}")).apply {
            putExtra("sms_body", alertText)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val pi = PendingIntent.getActivity(
            context,
            9091,
            smsIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(context, CHANNEL_FAMILY)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setColor(0xFFC62828.toInt())
            .setContentTitle("تنبيه حماية العائلة جاهز للإرسال إلى $contactName")
            .setContentText("اضغط لإرسال تحذير فوري لـ $contactName عن محاولة نصب")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        NotificationManagerCompat.from(context).notify(9091, notif)
    }

    private fun canPostNotifications(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }
}
