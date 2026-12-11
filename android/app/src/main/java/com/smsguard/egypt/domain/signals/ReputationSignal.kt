package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult

/**
 * Signal 3f: Crowd-sourced community reputation + local user block/feedback history.
 */
class ReputationSignal : SignalEvaluator {
    override fun evaluate(ctx: SignalContext): SignalResult {
        if (ctx.input.isSenderLocallyBlocked) {
            return SignalResult(
                signalId = SignalId.REPUTATION.id,
                titleAr = SignalId.REPUTATION.titleAr,
                score = 95f,
                weight = 0.14f,
                reasonAr = "المرسل ده إنت حظرته قبل كده على جهازك.",
                triggered = true
            )
        }

        val rep = ctx.reputation
        val localOffset = ctx.input.localFeedbackOffset

        if (rep == null) {
            val base = (15f + localOffset).coerceIn(5f, 95f)
            val reason = when {
                localOffset >= 15f -> "بناءً على تقييماتك السابقة، النوع ده من المرسلين مشبوه."
                localOffset <= -8f -> "بناءً على تأكيداتك السابقة للمرسل ده، سمعته كويسة."
                else -> "مفيش فحص سحابي متاح لقاعدة بلاغات المجتمع دلوقتي."
            }
            return SignalResult(
                signalId = SignalId.REPUTATION.id,
                titleAr = SignalId.REPUTATION.titleAr,
                score = base,
                weight = 0.14f,
                reasonAr = reason,
                triggered = base >= 50f
            )
        }

        val adjusted = (rep.overallRiskScore + localOffset).coerceIn(5f, 98f)
        return SignalResult(
            signalId = SignalId.REPUTATION.id,
            titleAr = SignalId.REPUTATION.titleAr,
            score = adjusted,
            weight = 0.14f,
            reasonAr = rep.reasonAr.ifBlank { "تمت مراجعة سمعة المرسل والروابط في قاعدة بيانات المجتمع." },
            triggered = adjusted >= 45f
        )
    }
}
