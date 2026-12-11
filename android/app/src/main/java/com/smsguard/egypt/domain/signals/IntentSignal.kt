package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult
import kotlin.math.roundToInt

/**
 * Signal 3b: Communicative intent analysis.
 * Uses Cloud LLM semantic intent assessment when available, and falls back to
 * the trained on-device TFLite multi-task intent heads (zero hardcoded keywords).
 */
class IntentSignal : SignalEvaluator {
    override fun evaluate(ctx: SignalContext): SignalResult {
        val llmIntent = ctx.llmVerdict?.intentAssessment
        if (llmIntent != null && llmIntent.reasonEgyptianArabic.isNotBlank()) {
            val score = llmIntent.score.toFloat().coerceIn(0f, 100f)
            return SignalResult(
                signalId = SignalId.INTENT.id,
                titleAr = SignalId.INTENT.titleAr,
                score = score,
                weight = 0.20f,
                reasonAr = llmIntent.reasonEgyptianArabic,
                triggered = score >= 50f,
                details = mapOf("source" to "cloud_llm", "category" to llmIntent.category)
            )
        }

        val action = ctx.onDevice.intentActionPressure
        val cred = ctx.onDevice.intentCredentialRequest
        val score = ((0.55f * action + 0.45f * cred) * 100f).coerceIn(0f, 100f)

        val reason = when {
            cred >= 0.55f -> "أسلوب الرسالة فيه طلب لبيانات سرية أو أكواد تأكيد، وده مش طبيعي من أي جهة محترمة."
            action >= 0.55f -> "الرسالة بتضغط عليك تاخد إجراء سريع (ترجع فلوس، تدوس على رابط، أو تكلم رقم) وده أسلوب شائع في النصب."
            ctx.entities.maskedOtpOrCard && action < 0.35f && cred < 0.35f ->
                "الرسالة مجرد إشعار بكود تحقق أو تنبيه عادي ومفيهاش ضغط أو طلب مشاركة."
            else -> "الرسالة شكلها إخباري ومفيهاش ضغط واضح للتصرف الفوري."
        }

        return SignalResult(
            signalId = SignalId.INTENT.id,
            titleAr = SignalId.INTENT.titleAr,
            score = score.roundToInt().toFloat(),
            weight = 0.20f,
            reasonAr = reason,
            triggered = score >= 50f,
            details = mapOf(
                "source" to "on_device_tflite",
                "action_pressure" to "%.2f".format(action),
                "credential_request" to "%.2f".format(cred)
            )
        )
    }
}
