package com.smsguard.egypt.domain.fusion

import com.smsguard.egypt.domain.model.FusionExplanation
import com.smsguard.egypt.domain.model.LlmVerdictModel
import com.smsguard.egypt.domain.model.OnDevicePrediction
import com.smsguard.egypt.domain.model.SenderType
import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult
import com.smsguard.egypt.domain.model.UserThresholds
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.domain.signals.SignalContext
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

data class FusionOutput(
    val verdict: Verdict,
    val riskScore: Int,
    val confidence: Float,
    val scamType: String,
    val headlineReasonAr: String,
    val reasonsAr: List<String>,
    val whatToVerifyAr: List<String>,
    val recommendedActionAr: String,
    val explanation: FusionExplanation
)

/**
 * Combines independent signal scores, calibrated TFLite probabilities, optional Cloud LLM output,
 * and user threshold tuning into an explainable verdict.
 */
class VerdictFusionEngine {

    fun shouldEscalateToCloud(
        onDevice: OnDevicePrediction,
        ctx: SignalContext,
        signals: List<SignalResult>,
        alwaysAnalyzeWithAi: Boolean = true
    ): Pair<Boolean, String> {
        if (alwaysAnalyzeWithAi) {
            return true to "فحص شامل لكل رسالة بالذكاء الاصطناعي (InternLM) والقواعد المحلية"
        }
        if (ctx.entities.urls.isNotEmpty()) {
            return true to "الرسالة فيها رابط محتاج فحص آمن على الخادم وتحليل بالذكاء الاصطناعي"
        }
        if (onDevice.scamProbability in 0.16f..0.86f) {
            return true to "احتمال النموذج المحلي محتاج تأكيد بالذكاء الاصطناعي (${(onDevice.scamProbability * 100).roundToInt()}%)"
        }
        if (onDevice.uncertainty >= 0.30f) {
            return true to "درجة عدم اليقين المحلية عالية — تصعيد للذكاء الاصطناعي"
        }
        val senderSignal = signals.firstOrNull { it.signalId == SignalId.SENDER.id }
        val intentSignal = signals.firstOrNull { it.signalId == SignalId.INTENT.id }
        if (senderSignal != null && intentSignal != null &&
            senderSignal.score < 20f && intentSignal.score >= 38f
        ) {
            return true to "تعارض بين اسم مرسل معروف ونية الرسالة (احتمال تزوير Sender ID)"
        }
        if (ctx.entities.senderType == SenderType.MOBILE && !ctx.input.inContacts &&
            (ctx.entities.amounts.isNotEmpty() || onDevice.intentFinancialClaim >= 0.45f || onDevice.intentCredentialRequest >= 0.40f)
        ) {
            return true to "رقم موبايل غريب بيدعي معاملة مالية أو بيانات"
        }
        return false to "النتيجة المحلية واضحة بدون الحاجة لرفع الرسالة"
    }

    fun fuse(
        ctx: SignalContext,
        signals: List<SignalResult>,
        thresholds: UserThresholds,
        usedCloudLlm: Boolean,
        gatingReason: String
    ): FusionOutput {
        val byId = signals.associateBy { it.signalId }
        val senderS = byId[SignalId.SENDER.id]?.score ?: 20f
        val intentS = byId[SignalId.INTENT.id]?.score ?: 20f
        val urlS = byId[SignalId.URL.id]?.score ?: 0f
        val consS = byId[SignalId.CONSISTENCY.id]?.score ?: 15f
        val ctxS = byId[SignalId.CONTEXT.id]?.score ?: 15f
        val repS = byId[SignalId.REPUTATION.id]?.score ?: 15f

        val mlScore = ctx.onDevice.scamProbability * 100f

        val onDeviceComposite = (
            0.46f * mlScore +
                0.17f * senderS +
                0.15f * intentS +
                0.12f * urlS +
                0.05f * consS +
                0.03f * ctxS +
                0.02f * repS
            )

        val contributions = linkedMapOf(
            "on_device_ml" to (0.46f * mlScore),
            SignalId.SENDER.id to (0.17f * senderS),
            SignalId.INTENT.id to (0.15f * intentS),
            SignalId.URL.id to (0.12f * urlS),
            SignalId.CONSISTENCY.id to (0.05f * consS),
            SignalId.CONTEXT.id to (0.03f * ctxS),
            SignalId.REPUTATION.id to (0.02f * repS)
        )

        val llm: LlmVerdictModel? = ctx.llmVerdict
        var fused = if (llm != null && !llm.usedFallback) {
            contributions["cloud_llm"] = 0.52f * llm.riskScore
            0.48f * onDeviceComposite + 0.52f * llm.riskScore.toFloat()
        } else if (llm != null) {
            contributions["cloud_signal_fallback"] = 0.25f * llm.riskScore
            0.75f * onDeviceComposite + 0.25f * llm.riskScore.toFloat()
        } else {
            onDeviceComposite
        }

        // Security invariants (override weak Sender ID trust if strong scam signals fire)
        if (urlS >= 80f) {
            fused = max(fused, 78f)
        }
        if (repS >= 75f) {
            fused = max(fused, 74f)
        }
        if (ctx.entities.senderType == SenderType.MOBILE && !ctx.input.inContacts &&
            ctx.onDevice.scamProbability >= 0.45f
        ) {
            fused = max(fused, 62f)
        }
        if (senderS >= 85f &&
            (ctx.entities.amounts.isNotEmpty() ||
                ctx.onDevice.intentFinancialClaim >= 0.45f ||
                ctx.onDevice.intentActionPressure >= 0.40f ||
                ctx.onDevice.intentCredentialRequest >= 0.40f)
        ) {
            fused = max(fused, 74f)
        }
        if (llm != null && !llm.usedFallback) {
            if (llm.verdict == "scam" && llm.riskScore >= 80) {
                fused = max(fused, 68f)
            } else if (llm.verdict == "suspicious" && llm.riskScore >= 65 && ctx.onDevice.intentActionPressure >= 0.45f) {
                fused = max(fused, 48f)
            }
        }

        // Legitimate OTP / anti-sharing security alert protection (verified or clean non-URL OTP),
        // or verified non-wallet service notification already confirmed SAFE by Cloud LLM:
        val harmlessOtpWarning = ctx.entities.maskedOtpOrCard &&
            urlS < 20f &&
            ctx.onDevice.intentActionPressure < 0.45f &&
            ctx.onDevice.intentCredentialRequest < 0.45f &&
            (llm == null || llm.verdict !in listOf("scam", "suspicious")) &&
            (ctx.matchedProvider != null ||
                (ctx.entities.senderType in setOf(
                    SenderType.ALPHANUMERIC,
                    SenderType.SHORT_CODE,
                    SenderType.INTERNATIONAL
                ) &&
                    ctx.entities.amounts.isEmpty() &&
                    ctx.entities.mobilePhones.isEmpty()))

        val harmlessNonWalletService = llm != null &&
            !llm.usedFallback &&
            llm.verdict == "safe" &&
            llm.riskScore <= 22 &&
            ctx.matchedProvider?.category in setOf(
                "telecom", "ecommerce", "utility", "govt", "delivery",
                "healthcare", "education", "entertainment", "otp_service", "service"
            ) &&
            urlS < 20f &&
            ctx.onDevice.intentActionPressure < 0.35f &&
            ctx.onDevice.intentCredentialRequest < 0.35f &&
            ctx.onDevice.intentFinancialClaim < 0.45f

        if (harmlessOtpWarning || harmlessNonWalletService) {
            fused = min(fused, 24f)
        }

        // Never claim 100% safe (risk floor >= 3)
        val finalRisk = fused.roundToInt().coerceIn(3, 99)

        val verdict = resolveVerdict(
            risk = finalRisk.toFloat(),
            thresholds = thresholds,
            llm = llm,
            urlS = urlS,
            mlUncertain = ctx.onDevice.uncertainty >= 0.45f
        )

        val topSignal = signals.filter { it.score >= 30f }.maxByOrNull { it.score * it.weight }
        val reasons = buildReasons(llm, signals, verdict)
        val headline = reasons.firstOrNull() ?: topSignal?.reasonAr ?: "تم فحص الرسالة عبر المحرك المحلي."
        val verifySteps = buildVerificationSteps(ctx, llm, verdict)
        val recommendedAction = llm?.recommendedAction?.takeIf { it.isNotBlank() }
            ?: defaultRecommendedAction(verdict, ctx)
        val scamType = llm?.scamType?.takeIf { it.isNotBlank() } ?: inferCategoryLabel(ctx, verdict, urlS)

        val conf = computeConfidence(verdict, finalRisk, llm, usedCloudLlm)
        val decisionSummaryAr = buildDecisionSummaryAr(
            verdict = verdict,
            onDeviceScore = onDeviceComposite.roundToInt(),
            llm = llm,
            usedCloudLlm = usedCloudLlm,
            topSignal = topSignal
        )

        return FusionOutput(
            verdict = verdict,
            riskScore = finalRisk,
            confidence = conf,
            scamType = scamType,
            headlineReasonAr = headline,
            reasonsAr = reasons,
            whatToVerifyAr = verifySteps,
            recommendedActionAr = recommendedAction,
            explanation = FusionExplanation(
                usedCloudLlm = usedCloudLlm,
                gatingReason = gatingReason,
                onDeviceScore = onDeviceComposite.roundToInt(),
                cloudLlmScore = llm?.riskScore,
                thresholdOffsetApplied = thresholds.scamCutoff - 64f,
                signalContributions = contributions,
                decisionSummaryAr = decisionSummaryAr
            )
        )
    }

    private fun resolveVerdict(
        risk: Float,
        thresholds: UserThresholds,
        llm: LlmVerdictModel?,
        urlS: Float,
        mlUncertain: Boolean
    ): Verdict {
        if (risk >= thresholds.scamCutoff || urlS >= 85f) return Verdict.SCAM
        if (llm != null && !llm.usedFallback && llm.verdict == "scam" && risk >= 50f) return Verdict.SCAM
        if (risk >= thresholds.suspiciousCutoff) return Verdict.SUSPICIOUS
        if (risk >= thresholds.unsureBandLow || mlUncertain || llm?.verdict == "unsure") {
            return Verdict.UNSURE
        }
        return Verdict.SAFE
    }

    private fun buildReasons(
        llm: LlmVerdictModel?,
        signals: List<SignalResult>,
        verdict: Verdict
    ): List<String> {
        val out = linkedSetOf<String>()
        llm?.reasons?.forEach { if (it.isNotBlank()) out.add(it.trim()) }
        signals.filter { it.triggered || (verdict == Verdict.SAFE && it.score <= 25f) }
            .sortedByDescending { it.score }
            .forEach { out.add(it.reasonAr) }
        if (out.isEmpty()) {
            out.add("تم تقييم الرسالة من خلال تحليل المرسل والمحتوى والسياق، ودايماً راجع التطبيق الرسمي في أي معاملات مالية.")
        }
        return out.take(5)
    }

    private fun buildVerificationSteps(
        ctx: SignalContext,
        llm: LlmVerdictModel?,
        verdict: Verdict
    ): List<String> {
        val steps = linkedSetOf<String>()
        llm?.whatToVerify?.forEach { if (it.isNotBlank()) steps.add(it.trim()) }

        val provider = ctx.matchedProvider
        val nonFinancialCat = provider?.category?.lowercase() in setOf(
            "telecom", "ecommerce", "delivery", "healthcare",
            "education", "entertainment", "otp_service", "service", "govt", "utility"
        )
        val isCleanOtp = ctx.entities.maskedOtpOrCard && ctx.entities.amounts.isEmpty() && ctx.entities.urls.isEmpty()

        if (isCleanOtp) {
            steps.add("استخدم الكود جوا التطبيق أو الموقع اللي فتحته بنفسك، وما تبعتوش أو تمليه لأي حد.")
            if (verdict != Verdict.SAFE) {
                steps.add("لو ما طلبتش كود تفعيل، تجاهل الرسالة تماماً.")
            }
        } else if (provider != null) {
            if (provider.supportsBalanceRealityCheck) {
                if (!provider.ussdVerificationCode.isNullOrBlank()) {
                    steps.add("اطلب كود ${provider.ussdVerificationCode} بنفسك أو افتح تطبيق ${provider.displayNameAr} الرسمي لمراجعة رصيدك الحقيقي.")
                } else {
                    steps.add("افتح تطبيق ${provider.displayNameAr} الرسمي أو اتصل بالخط الساخن (${provider.officialHotlines.firstOrNull() ?: "الرسمي"}) للتأكد.")
                }
            } else if (!provider.ussdVerificationCode.isNullOrBlank()) {
                steps.add("اطلب كود ${provider.ussdVerificationCode} بنفسك أو راجع تطبيق ${provider.displayNameAr} الرسمي.")
            } else if (provider.officialHotlines.isNotEmpty()) {
                steps.add("افتح تطبيق ${provider.displayNameAr} الرسمي أو اتصل بالخط الساخن (${provider.officialHotlines.first()}) للتأكد.")
            } else {
                steps.add("راجع تفاصيل الخدمة من التطبيق أو الموقع الرسمي لـ ${provider.displayNameAr} فقط.")
            }
        }

        val showBalanceDisclaimer = (!nonFinancialCat && (ctx.entities.amounts.isNotEmpty() || ctx.onDevice.intentFinancialClaim >= 0.45f)) ||
            ctx.entities.statedBalances.isNotEmpty() ||
            ctx.onDevice.intentFinancialClaim >= 0.65f
        if (showBalanceDisclaimer) {
            steps.add("الدليل الوحيد المضمون لأي تحويل هو الرصيد الفعلي وسجل المعاملات جوا التطبيق الرسمي — مش نص الرسالة.")
        }
        if (ctx.entities.urls.isNotEmpty()) {
            steps.add("ما تضغطش على أي رابط في الرسالة؛ اكتب عنوان الموقع الرسمي بنفسك في المتصفح لو حابب تتأكد.")
        }
        if (verdict == Verdict.UNSURE || steps.isEmpty()) {
            steps.add("لو الرسالة من رقم غريب أو ما طلبتش الخدمة، تجاهلها وما تردش ببيانات شخصية.")
        }
        return steps.take(4)
    }

    private fun defaultRecommendedAction(verdict: Verdict, ctx: SignalContext): String {
        val cat = ctx.matchedProvider?.category?.lowercase()
        val isFinancial = (cat == null || cat in setOf("wallet", "bank", "payment_network")) && !ctx.entities.maskedOtpOrCard
        return when (verdict) {
            Verdict.SCAM -> "إياك تحول فلوس أو تفتح روابط أو تشارك أي كود. احظر المرسل وتأكد من التطبيق الرسمي فقط."
            Verdict.SUSPICIOUS -> if (isFinancial) {
                "اتعامل بحذر شديد وما تنفذش أي طلب من الرسالة قبل ما تتحقق بنفسك من تطبيق المحفظة أو البنك الرسمي."
            } else {
                "اتعامل بحذر وما تضغطش على أي رابط أو تشارك بيانات قبل ما تتأكد من الجهة الرسمية بنفسك."
            }
            Verdict.UNSURE -> when {
                ctx.entities.maskedOtpOrCard -> "استخدم كود التفعيل فقط لو إنت اللي طلبته بنفسك، وما تشاركوش مع أي شخص."
                isFinancial -> "الأدلة غير حاسمة بنسبة عالية (مافيش أمان ١٠٠٪). اتأكد من تطبيقك الرسمي أو تجاهل الرسالة لو مش مستنيها."
                else -> "الأدلة غير حاسمة — تجاهل الرسالة لو ما طلبتش الخدمة، أو راجع التطبيق الرسمي بنفسك."
            }
            Verdict.SAFE -> when {
                ctx.entities.maskedOtpOrCard -> "ده كود تحقق/تفعيل طبيعي — استخدمه بنفسك جوا الخدمة بس وما تشاركوش مع أي حد."
                isFinancial -> "المؤشرات مطمئنة مبدئياً (مع التذكير إن مافيش أمان ١٠٠٪ — دايماً راجع التطبيق الرسمي عند أي معاملة مالية)."
                else -> "المؤشرات طبيعية ومطمئنة مبدئياً (ومافيش أمان ١٠٠٪ — دايماً تأكد من المصدر لو طُلبت منك بيانات)."
            }
        }
    }

    private fun inferCategoryLabel(ctx: SignalContext, verdict: Verdict, urlS: Float): String {
        val cat = ctx.matchedProvider?.category?.lowercase()
        if (verdict == Verdict.SAFE) {
            if (ctx.entities.maskedOtpOrCard) return "legit_otp"
            return when (cat) {
                "telecom" -> if (ctx.entities.statedBalances.isNotEmpty() && ctx.entities.urls.isEmpty()) "telecom_bill" else "telecom_offer"
                "bank" -> if (ctx.entities.amounts.isNotEmpty() || ctx.entities.statedBalances.isNotEmpty()) "legit_transaction" else "bank_notification"
                "wallet", "payment_network" -> if (ctx.entities.amounts.isNotEmpty() || ctx.entities.statedBalances.isNotEmpty()) "legit_transaction" else "legit_service"
                "delivery" -> "delivery_notice"
                "ecommerce" -> "ecommerce_retail"
                "healthcare" -> "healthcare_notice"
                "education" -> "education_notice"
                "entertainment" -> "entertainment_media"
                "otp_service" -> "account_notice"
                "govt", "utility" -> "govt_utility"
                "service" -> "legit_service"
                else -> if (ctx.entities.senderType == SenderType.MOBILE) "personal_chat" else "legit_service"
            }
        }
        if (urlS >= 65f) return "wallet_phishing"
        if (ctx.onDevice.intentCredentialRequest >= 0.55f) return "credential_harvesting"
        return when (cat) {
            "delivery" -> "fake_delivery_fee"
            "bank" -> "bank_impersonation"
            "telecom" -> "fake_telecom_offer"
            else -> if (ctx.entities.amounts.isNotEmpty() || ctx.onDevice.intentFinancialClaim >= 0.50f) {
                "fake_transfer_mistake"
            } else {
                "unknown_suspicious"
            }
        }
    }

    private fun computeConfidence(
        verdict: Verdict,
        risk: Int,
        llm: LlmVerdictModel?,
        usedCloudLlm: Boolean
    ): Float {
        val distFromCenter = kotlin.math.abs(risk - 50) / 50f
        var base = 0.55f + 0.35f * distFromCenter
        if (usedCloudLlm && llm != null && !llm.usedFallback) {
            base = 0.5f * base + 0.5f * llm.confidence
        }
        if (verdict == Verdict.UNSURE) base = min(base, 0.58f)
        return base.coerceIn(0.25f, 0.96f)
    }

    private fun buildDecisionSummaryAr(
        verdict: Verdict,
        onDeviceScore: Int,
        llm: LlmVerdictModel?,
        usedCloudLlm: Boolean,
        topSignal: SignalResult?
    ): String {
        val topPart = topSignal?.let { "أهم مؤشر: ${it.titleAr} (${it.score.roundToInt()}/100)" }
            ?: "مؤشرات هادئة بدون أعلام خطر عالية"
        val llmScore = llm?.riskScore
        return when {
            llm?.fromPatternCache == true && llmScore != null -> {
                val simPct = ((llm.cacheSimilarity ?: 1f) * 100f).roundToInt()
                "القرار (${verdict.labelAr}) طابق نمطاً محفوظاً من فحص سابق ($simPct%) بسرعة فائقة (محلي $onDeviceScore + خبرة سابقة $llmScore). $topPart."
            }
            usedCloudLlm && llmScore != null ->
                "القرار (${verdict.labelAr}) دمج النموذج المحلي ($onDeviceScore) مع التحليل السحابي ($llmScore). $topPart."
            else ->
                "القرار (${verdict.labelAr}) اعتمد على الفحص المحلي السريع ($onDeviceScore/100) بدون إرسال للسحابة. $topPart."
        }
    }
}
