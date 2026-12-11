package com.smsguard.egypt

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import com.smsguard.egypt.system.NotificationHelper
import com.smsguard.egypt.ui.navigation.SmsGuardNavGraph
import com.smsguard.egypt.ui.theme.SmsGuardTheme
import com.smsguard.egypt.ui.viewmodel.MainViewModel

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()
    private var deepLinkMessageId by mutableStateOf<Long?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
        setContent {
            val prefs by viewModel.prefsSnapshot.collectAsState()
            SmsGuardTheme(themeMode = prefs.themeMode) {
                Surface(
                    color = MaterialTheme.colorScheme.background,
                    modifier = Modifier.fillMaxSize()
                ) {
                    // Force Arabic-first RTL layout direction across the entire app
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                        SmsGuardNavGraph(
                            viewModel = viewModel,
                            initialMessageId = deepLinkMessageId
                        )
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshPermissions()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        val msgId = intent?.getLongExtra(NotificationHelper.EXTRA_OPEN_MESSAGE_ID, -1L) ?: -1L
        if (msgId > 0L) {
            deepLinkMessageId = msgId
        }
    }
}
