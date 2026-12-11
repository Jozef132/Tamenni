package com.smsguard.egypt.system

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.smsguard.egypt.SmsGuardApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * Foreground service executing on-device TFLite, independent signals, optional Cloud LLM gating,
 * heads-up colored notification, and Family Protection alert reliably on Android 12-14+.
 */
class SmsAnalysisService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val activeTasks = AtomicInteger(0)

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
        val fgNotification = NotificationHelper.buildServiceRunningNotification(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID_SERVICE,
                fgNotification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID_SERVICE, fgNotification)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val sender = intent?.getStringExtra(EXTRA_SENDER)
        val body = intent?.getStringExtra(EXTRA_BODY)
        val timestamp = intent?.getLongExtra(EXTRA_TIMESTAMP, System.currentTimeMillis())
            ?: System.currentTimeMillis()

        if (sender.isNullOrBlank() || body.isNullOrBlank()) {
            if (activeTasks.get() == 0) stopSelf(startId)
            return START_NOT_STICKY
        }

        val app = application as SmsGuardApp
        activeTasks.incrementAndGet()
        scope.launch {
            try {
                val result = app.messageRepository.analyzeAndSave(
                    sender = sender,
                    body = body,
                    timestampMs = timestamp
                )
                NotificationHelper.showVerdictHeadsUpNotification(this@SmsAnalysisService, result)
                FamilyProtectionManager.maybeAlertTrustedContact(
                    context = this@SmsAnalysisService,
                    prefs = app.settingsPrefs.snapshot(),
                    apiClient = app.backendApiClient,
                    result = result
                )
            } finally {
                if (activeTasks.decrementAndGet() <= 0) {
                    stopSelf()
                }
            }
        }
        return START_REDELIVER_INTENT
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val EXTRA_SENDER = "extra_sender"
        const val EXTRA_BODY = "extra_body"
        const val EXTRA_TIMESTAMP = "extra_timestamp"
        private const val NOTIFICATION_ID_SERVICE = 1001
    }
}
