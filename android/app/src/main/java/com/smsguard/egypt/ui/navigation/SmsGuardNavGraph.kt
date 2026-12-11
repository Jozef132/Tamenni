package com.smsguard.egypt.ui.navigation

import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.smsguard.egypt.ui.screens.HomeScreen
import com.smsguard.egypt.ui.screens.MessageDetailScreen
import com.smsguard.egypt.ui.screens.OnboardingScreen
import com.smsguard.egypt.ui.screens.PrivacyPolicyScreen
import com.smsguard.egypt.ui.screens.SettingsScreen
import com.smsguard.egypt.ui.screens.StatsScreen
import com.smsguard.egypt.ui.viewmodel.MainViewModel

object Routes {
    const val ONBOARDING = "onboarding"
    const val HOME = "home"
    const val DETAIL = "detail/{id}"
    const val STATS = "stats"
    const val SETTINGS = "settings"
    const val PRIVACY = "privacy"
}

@Composable
fun SmsGuardNavGraph(
    viewModel: MainViewModel,
    initialMessageId: Long?
) {
    val navController = rememberNavController()
    val prefs by viewModel.prefsSnapshot.collectAsState()
    val permissions by viewModel.permissions.collectAsState()
    val messages by viewModel.messages.collectAsState()
    val expectedTxActive by viewModel.expectedTxActive.collectAsState()
    val isBusy by viewModel.isBusy.collectAsState()
    val statusBanner by viewModel.statusBanner.collectAsState()
    val totalCount by viewModel.totalCount.collectAsState()
    val scamCount by viewModel.scamCount.collectAsState()
    val suspiciousCount by viewModel.suspiciousCount.collectAsState()
    val breakdown by viewModel.scamTypeBreakdown.collectAsState()
    val allCategories by viewModel.allCategoryBreakdown.collectAsState()
    val sevenDayActivity by viewModel.sevenDayActivity.collectAsState()
    val blockedSenders by viewModel.blockedSenders.collectAsState()
    val trainingSampleCount by viewModel.trainingSampleCount.collectAsState()
    val learnedPatternCount by viewModel.learnedPatternCount.collectAsState()
    val adaptiveState by viewModel.adaptiveState.collectAsState()
    val globalState by viewModel.globalState.collectAsState()
    val selfTrainProgress by viewModel.selfTrainProgress.collectAsState()
    val configVersion by viewModel.configVersion.collectAsState()

    val startDest = if (prefs.consentGranted) Routes.HOME else Routes.ONBOARDING

    LaunchedEffect(initialMessageId, prefs.consentGranted) {
        if (prefs.consentGranted && initialMessageId != null && initialMessageId > 0L) {
            navController.navigate("detail/$initialMessageId")
        }
    }

    val animSpec = tween<androidx.compose.ui.unit.IntOffset>(durationMillis = 300, easing = FastOutSlowInEasing)
    val fadeSpec = tween<Float>(durationMillis = 250)

    NavHost(
        navController = navController,
        startDestination = startDest,
        enterTransition = {
            slideIntoContainer(AnimatedContentTransitionScope.SlideDirection.Start, animSpec) + fadeIn(fadeSpec)
        },
        exitTransition = {
            slideOutOfContainer(AnimatedContentTransitionScope.SlideDirection.Start, animSpec) + fadeOut(fadeSpec)
        },
        popEnterTransition = {
            slideIntoContainer(AnimatedContentTransitionScope.SlideDirection.End, animSpec) + fadeIn(fadeSpec)
        },
        popExitTransition = {
            slideOutOfContainer(AnimatedContentTransitionScope.SlideDirection.End, animSpec) + fadeOut(fadeSpec)
        }
    ) {
        composable(Routes.ONBOARDING) {
            OnboardingScreen(
                permissions = permissions,
                onRefreshPermissions = { viewModel.refreshPermissions() },
                onOpenPrivacyPolicy = { navController.navigate(Routes.PRIVACY) },
                onConsentConfirmed = { cloudEnabled, phone ->
                    viewModel.grantConsent(cloudEnabled, phone)
                    navController.navigate(Routes.HOME) {
                        popUpTo(Routes.ONBOARDING) { inclusive = true }
                    }
                }
            )
        }

        composable(Routes.HOME) {
            HomeScreen(
                messages = messages,
                permissions = permissions,
                themeMode = prefs.themeMode,
                expectedTxActive = expectedTxActive,
                isBusy = isBusy,
                selfTrainProgress = selfTrainProgress,
                trainingSampleCount = trainingSampleCount,
                statusBanner = statusBanner,
                onClearBanner = { viewModel.clearStatusBanner() },
                onCycleTheme = { viewModel.cycleThemeMode() },
                onOpenMessage = { id -> navController.navigate("detail/$id") },
                onOpenStats = { navController.navigate(Routes.STATS) },
                onOpenSettings = { navController.navigate(Routes.SETTINGS) },
                onCollectAllAndTrain = { useCloud -> viewModel.collectAllSmsAndTrain(useCloud) },
                onMarkExpectedTx = { viewModel.markExpectedTransaction() },
                onAnalyzeManual = { sender, body ->
                    viewModel.analyzeManualSms(sender, body) { newId ->
                        navController.navigate("detail/$newId")
                    }
                }
            )
        }

        composable(
            route = Routes.DETAIL,
            arguments = listOf(navArgument("id") { type = NavType.LongType })
        ) { backStackEntry ->
            val msgId = backStackEntry.arguments?.getLong("id") ?: 0L
            val message by viewModel.observeMessage(msgId).collectAsState(initial = null)
            MessageDetailScreen(
                message = message,
                onBack = { navController.popBackStack() },
                onEnsureCloudAnalyzed = { viewModel.ensureMessageCheckedByAi(it) },
                onReportScam = { viewModel.reportMessage(it) },
                onBlockSender = { viewModel.blockSender(it) },
                onFeedback = { id, isScam -> viewModel.submitFeedback(id, isScam) },
                onDeepCloudRecheck = { viewModel.reanalyzeDeepWithCloud(it) }
            )
        }

        composable(Routes.STATS) {
            StatsScreen(
                totalCount = totalCount,
                scamCount = scamCount,
                suspiciousCount = suspiciousCount,
                breakdown = breakdown,
                allCategories = allCategories,
                sevenDayActivity = sevenDayActivity,
                blockedSenders = blockedSenders,
                trainingSampleCount = trainingSampleCount,
                learnedPatternCount = learnedPatternCount,
                adaptiveState = adaptiveState,
                globalState = globalState,
                configVersion = configVersion,
                onRetrainNow = { viewModel.retrainAndReevaluateAll() },
                onUnblock = { viewModel.unblockSender(it) },
                onBack = { navController.popBackStack() }
            )
        }

        composable(Routes.SETTINGS) {
            SettingsScreen(
                prefs = prefs,
                permissions = permissions,
                configVersion = configVersion,
                statusBanner = statusBanner,
                onClearBanner = { viewModel.clearStatusBanner() },
                onBack = { navController.popBackStack() },
                onRefreshPermissions = { viewModel.refreshPermissions() },
                onSetThemeMode = { viewModel.setThemeMode(it) },
                onSetOfflineOnly = { viewModel.setOfflineOnlyMode(it) },
                onSetCollectiveLearning = { viewModel.setCollectiveLearningEnabled(it) },
                onSetAlwaysAnalyzeWithAi = { viewModel.setAlwaysAnalyzeWithAi(it) },
                onSaveUserPhone = { viewModel.updateUserPhone(it) },
                onSaveBackendUrl = { viewModel.updateBackendUrl(it) },
                onSaveFamilyProtection = { enabled, name, phone, autoSms ->
                    viewModel.updateFamilyProtection(enabled, name, phone, autoSms)
                },
                onRefreshConfig = { viewModel.refreshRemoteConfig() },
                onTestBackend = { viewModel.testBackendConnection() },
                onOpenPrivacyPolicy = { navController.navigate(Routes.PRIVACY) },
                onWipeAllData = { viewModel.wipeAllData() }
            )
        }

        composable(Routes.PRIVACY) {
            PrivacyPolicyScreen(onBack = { navController.popBackStack() })
        }
    }
}
