package com.smsguard.egypt

import android.app.Application
import com.smsguard.egypt.data.config.VerifiedConfigRepository
import com.smsguard.egypt.data.local.AppSettingsPreferences
import com.smsguard.egypt.data.local.SmsGuardDatabase
import com.smsguard.egypt.data.remote.BackendApiClient
import com.smsguard.egypt.data.repository.MessageRepository
import com.smsguard.egypt.domain.ml.TfliteScamClassifier
import com.smsguard.egypt.domain.pipeline.SmsAnalysisCoordinator
import com.smsguard.egypt.system.NotificationHelper

class SmsGuardApp : Application() {

    lateinit var settingsPrefs: AppSettingsPreferences
        private set

    lateinit var configRepository: VerifiedConfigRepository
        private set

    lateinit var database: SmsGuardDatabase
        private set

    lateinit var backendApiClient: BackendApiClient
        private set

    lateinit var classifier: TfliteScamClassifier
        private set

    lateinit var messageRepository: MessageRepository
        private set

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
        settingsPrefs = AppSettingsPreferences(this)
        configRepository = VerifiedConfigRepository(this)
        database = SmsGuardDatabase.getInstance(this)
        backendApiClient = BackendApiClient { settingsPrefs.snapshot().backendBaseUrl }
        classifier = TfliteScamClassifier(assets)
        messageRepository = MessageRepository(
            appContext = this,
            db = database,
            prefs = settingsPrefs,
            configRepo = configRepository,
            coordinator = SmsAnalysisCoordinator(classifier),
            apiClient = backendApiClient
        )
    }
}
