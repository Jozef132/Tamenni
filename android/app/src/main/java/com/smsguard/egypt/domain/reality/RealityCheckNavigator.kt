package com.smsguard.egypt.domain.reality

import android.content.Context
import android.content.Intent
import android.net.Uri
import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.model.ExtractedEntities
import com.smsguard.egypt.domain.model.OnDevicePrediction
import com.smsguard.egypt.domain.model.ProviderConfig
import com.smsguard.egypt.domain.model.RealityCheckTarget
import com.smsguard.egypt.domain.model.VerifiedSendersConfig

/**
 * Reality-Check feature:
 * For any SMS claiming a money transfer or balance change, builds a safe navigation target
 * to the official bank/wallet app OR opens the phone dialer with ACTION_DIAL (never auto-dials).
 */
object RealityCheckNavigator {

    const val PROOF_DISCLAIMER_AR =
        "الدليل الوحيد المضمون هو رصيدك الحقيقي وسجل المعاملات جوا التطبيق الرسمي أو كود الخدمة الرسمي — مش كلام الرسالة."

    fun resolveProvider(
        sender: String,
        body: String,
        config: VerifiedSendersConfig
    ): ProviderConfig? {
        val cleanSenderKey = sender.trim().lowercase().replace(" ", "").replace("-", "").replace("_", "")
        val bySender = config.providers.firstOrNull { p ->
            p.officialSenderIds.any {
                it.trim().lowercase().replace(" ", "").replace("-", "").replace("_", "") == cleanSenderKey
            }
        }
        if (bySender != null) return bySender

        val lookalikeProvider = TextNormalizer.computeSenderLookalike(sender, config.providers)?.provider
        if (lookalikeProvider != null) return lookalikeProvider

        // Only for UI Reality-Check navigation (choosing which official wallet/bank shortcut to show),
        // inspect normalized body against financial Reality-Check providers.
        val normBody = TextNormalizer.normalizeText(body)
        return config.providers
            .filter { it.supportsBalanceRealityCheck }
            .firstOrNull { p ->
                val brandClean = p.brandId.replace("_", " ")
                val nameParts = p.displayNameAr.split("/", "(", ")").map { TextNormalizer.normalizeText(it) }
                val idMatch = p.officialSenderIds.any { sid ->
                    sid.length >= 3 && !sid.all { it.isDigit() } && TextNormalizer.normalizeText(sid) in normBody
                }
                idMatch || brandClean in normBody || nameParts.any { it.length >= 4 && it in normBody }
            }
    }

    fun buildRealityCheckTarget(
        sender: String,
        body: String,
        entities: ExtractedEntities,
        onDevice: OnDevicePrediction,
        config: VerifiedSendersConfig
    ): RealityCheckTarget? {
        if (entities.maskedOtpOrCard &&
            entities.amounts.isEmpty() &&
            entities.statedBalances.isEmpty() &&
            onDevice.intentFinancialClaim < 0.70f
        ) {
            return null
        }

        val claimsMoneyOrBalance = entities.amounts.isNotEmpty() ||
            entities.statedBalances.isNotEmpty() ||
            onDevice.intentFinancialClaim >= 0.45f

        if (!claimsMoneyOrBalance) return null

        val provider = resolveProvider(sender, body, config)
        if (provider != null) {
            // Do not attach a wallet/bank balance-check warning for routine telecom bundle promos,
            // retail receipts, healthcare, education, or OTP services unless a balance or strong transfer claim is present.
            if (!provider.supportsBalanceRealityCheck &&
                entities.statedBalances.isEmpty() &&
                onDevice.intentFinancialClaim < 0.72f
            ) {
                return null
            }
            val guidance = provider.ussdNoteAr
                ?: "افتح تطبيق ${provider.displayNameAr} الرسمي بنفسك وتأكد من تفاصيل الخدمة أو الرصيد."
            return RealityCheckTarget(
                provider = provider,
                displayNameAr = provider.displayNameAr,
                ussdCode = provider.ussdVerificationCode,
                packageNames = provider.androidPackages,
                deepLinkUri = provider.deepLinkUri,
                guidanceAr = if (provider.supportsBalanceRealityCheck) {
                    "$guidance\n$PROOF_DISCLAIMER_AR"
                } else {
                    guidance
                }
            )
        }

        // Only attach a generic Egyptian wallet/bank reality check when the SMS genuinely looks like a transfer/balance claim.
        val looksLikeFinancialClaim = entities.statedBalances.isNotEmpty() ||
            (entities.amounts.isNotEmpty() && !entities.maskedOtpOrCard && onDevice.intentFinancialClaim >= 0.55f) ||
            onDevice.intentFinancialClaim >= 0.72f
        if (!looksLikeFinancialClaim) return null

        // Generic Egyptian wallet/bank verification target when provider isn't specific
        val defaultVodafone = config.providers.firstOrNull { it.brandId == "vodafone_cash" }
        return RealityCheckTarget(
            provider = defaultVodafone,
            displayNameAr = "تطبيق محفظتك أو البنك",
            ussdCode = defaultVodafone?.ussdVerificationCode ?: "*9#",
            packageNames = config.providers.filter { it.supportsBalanceRealityCheck }
                .flatMap { it.androidPackages }
                .distinct(),
            deepLinkUri = null,
            guidanceAr = "افتح تطبيق المحفظة أو البنك الرسمي (أو اطلب كود الرصيد مثل *9# لفودافون كاش أو #115# لأورنج كاش). $PROOF_DISCLAIMER_AR"
        )
    }

    /**
     * Builds an Intent that NEVER auto-dials (strictly ACTION_DIAL so the user presses Call).
     */
    fun buildUssdDialerIntent(ussdCode: String): Intent {
        val encoded = Uri.encode(ussdCode)
        return Intent(Intent.ACTION_DIAL, Uri.parse("tel:$encoded")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    /**
     * Attempts to launch the official wallet/bank app; falls back to ACTION_DIAL USSD if app isn't installed.
     */
    fun launchOfficialVerification(context: Context, target: RealityCheckTarget): Boolean {
        val pm = context.packageManager
        for (pkg in target.packageNames) {
            val launch = pm.getLaunchIntentForPackage(pkg)
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(launch)
                return true
            }
        }
        if (!target.deepLinkUri.isNullOrBlank()) {
            val deepIntent = Intent(Intent.ACTION_VIEW, Uri.parse(target.deepLinkUri)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (deepIntent.resolveActivity(pm) != null) {
                context.startActivity(deepIntent)
                return true
            }
        }
        if (!target.ussdCode.isNullOrBlank()) {
            context.startActivity(buildUssdDialerIntent(target.ussdCode))
            return true
        }
        return false
    }
}
