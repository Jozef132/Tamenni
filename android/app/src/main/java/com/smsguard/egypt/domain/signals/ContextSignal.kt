package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult

/**
 * Signal 3e: User context — did the user recently log/initiate a transaction?
 * If not, any incoming "you received money" claim is marked UNVERIFIED (requiring official app check).
 */
class ContextSignal : SignalEvaluator {
    private val nonTransferCategories = setOf(
        "telecom", "ecommerce", "delivery", "healthcare",
        "education", "entertainment", "otp_service", "service"
    )

    override fun evaluate(ctx: SignalContext): SignalResult {
        val isRoutineServiceOffer = ctx.matchedProvider?.category?.lowercase() in nonTransferCategories &&
            ctx.entities.statedBalances.isEmpty() &&
            ctx.onDevice.intentFinancialClaim < 0.65f
        if (isRoutineServiceOffer) {
            return SignalResult(
                signalId = SignalId.CONTEXT.id,
                titleAr = SignalId.CONTEXT.titleAr,
                score = 10f,
                weight = 0.12f,
                reasonAr = "رسالة خدمة أو عرض من ${ctx.matchedProvider?.displayNameAr} ومش ادعاء تحويل رصيد محفظة.",
                triggered = false
            )
        }

        val hasMoneyClaim = ctx.entities.amounts.isNotEmpty() || ctx.onDevice.intentFinancialClaim >= 0.55f
        if (!hasMoneyClaim) {
            return SignalResult(
                signalId = SignalId.CONTEXT.id,
                titleAr = SignalId.CONTEXT.titleAr,
                score = 10f,
                weight = 0.12f,
                reasonAr = "الرسالة ما بتدعيش تحويل أو تغيير في الرصيد.",
                triggered = false
            )
        }

        if (ctx.input.userExpectedTransaction) {
            return SignalResult(
                signalId = SignalId.CONTEXT.id,
                titleAr = SignalId.CONTEXT.titleAr,
                score = 12f,
                weight = 0.12f,
                reasonAr = "إنت مسجل إنك منتظر معاملة أو تحويل دلوقتي، وبرضه اتأكد من رصيدك جوا التطبيق الرسمي.",
                triggered = false
            )
        }

        val score = when {
            ctx.input.inContacts -> 22f
            ctx.matchedProvider != null -> 24f
            else -> 54f
        }
        val reason = when {
            ctx.input.inContacts -> "المرسل في جهات اتصالك، بس لو الرسالة عن تحويل فلوس برضه اتأكد من تطبيقك الرسمي."
            ctx.matchedProvider != null -> "رسالة مالية من ${ctx.matchedProvider.displayNameAr} بدون تسجيل انتظار تحويل منك — دايماً راجع التطبيق الرسمي للتأكد."
            else -> "إنت ما أكدتش إنك عملت أو مستني تحويل دلوقتي، فادعاء وصول فلوس يعتبر غير مؤكد لحد ما تراجع تطبيقك الرسمي."
        }

        return SignalResult(
            signalId = SignalId.CONTEXT.id,
            titleAr = SignalId.CONTEXT.titleAr,
            score = score,
            weight = 0.12f,
            reasonAr = reason,
            triggered = !ctx.input.inContacts && ctx.matchedProvider == null
        )
    }
}
