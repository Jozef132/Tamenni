package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.model.SenderType
import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult

/**
 * Signal 3a: Sender analysis using dynamic verified_senders.json config,
 * sender type, brand lookalike detection, user contacts, and history — with explicit Sender ID spoofing warning.
 */
class SenderSignal : SignalEvaluator {
    override fun evaluate(ctx: SignalContext): SignalResult {
        val sender = ctx.input.sender.trim()
        val matched = ctx.matchedProvider
        val lookalike = ctx.senderLookalike ?: if (matched == null) {
            TextNormalizer.computeSenderLookalike(sender, ctx.config.providers)
        } else {
            null
        }
        val inVerified = matched != null
        val inContacts = ctx.input.inContacts
        val hasFinancialClaim = ctx.entities.amounts.isNotEmpty() || ctx.onDevice.intentFinancialClaim >= 0.50f

        val (score, triggered, reason) = when (ctx.entities.senderType) {
            SenderType.MOBILE -> {
                when {
                    inContacts -> Triple(
                        12f,
                        false,
                        "الرقم ده متسجل في جهات اتصالك، وبعتلك ${ctx.input.priorMessageCount} رسايل قبل كده."
                    )
                    hasFinancialClaim -> Triple(
                        82f,
                        true,
                        "الرسالة جاية من رقم موبايل عادي مش اسم شركة رسمي وبتتكلم عن فلوس أو تحويل — دي علامة خطر قوية."
                    )
                    ctx.onDevice.intentCredentialRequest >= 0.45f -> Triple(
                        84f,
                        true,
                        "رقم موبايل عادي ومش متسجل عندك وبيطلب بيانات أو أكواد سرية."
                    )
                    else -> Triple(
                        36f,
                        false,
                        "الرسالة جاية من رقم موبايل مش متسجل في جهات اتصالك، بس ما فيهاش مؤشرات خطورة عالية لحد دلوقتي."
                    )
                }
            }
            SenderType.ALPHANUMERIC -> {
                if (inVerified) {
                    val trustMsg = when (matched?.category) {
                        "telecom" -> "اسم المرسل ($sender) معروف لخدمات اتصالات ${matched.displayNameAr}، وبنراجع المحتوى والروابط للاحتياط."
                        "healthcare" -> "اسم المرسل ($sender) معروف لخدمة طبية (${matched.displayNameAr})، وبنراجع المحتوى للاحتياط."
                        "education" -> "اسم المرسل ($sender) معروف لمؤسسة أو منصة تعليمية (${matched.displayNameAr})، وبنراجع المحتوى للاحتياط."
                        "entertainment" -> "اسم المرسل ($sender) معروف لمنصة ترفيه أو ألعاب (${matched.displayNameAr})، وبنراجع الروابط والمحتوى."
                        "otp_service" -> "اسم المرسل ($sender) معروف كبوابة إرسال أكواد التحقق (OTP) — تأكد إنك طلبت الكود بنفسك."
                        "ecommerce", "delivery", "utility", "govt", "service" ->
                            "اسم المرسل ($sender) معروف لخدمة ${matched.displayNameAr}، ومع ذلك بنفحص المحتوى والروابط."
                        else ->
                            "اسم المرسل (${matched?.displayNameAr}) موجود في قائمة الجهات الموثوقة، بس خد بالك إن اسم المرسل ممكن يتزوّر فلازم نراجع محتوى الرسالة والروابط."
                    }
                    Triple(12f, false, trustMsg)
                } else if (lookalike != null && lookalike.isTypoMutation) {
                    Triple(
                        88f,
                        true,
                        "انتحال وتقليد واضح: اسم المرسل ($sender) بيقلد الاسم الرسمي لـ ${lookalike.provider.displayNameAr} (${lookalike.closestOfficialId}) بتشابه ${(lookalike.similarity * 100).toInt()}%."
                    )
                } else if (lookalike != null) {
                    val riskyExtension = ctx.onDevice.intentCredentialRequest >= 0.45f ||
                        ctx.onDevice.intentActionPressure >= 0.55f ||
                        ctx.onDevice.intentFinancialClaim >= 0.55f ||
                        ctx.entities.urls.isNotEmpty()
                    if (riskyExtension) {
                        Triple(
                            68f,
                            true,
                            "اسم المرسل ($sender) مرتبط بـ ${lookalike.provider.displayNameAr} مع إضافة غير معتادة وطلب أو رابط محتاج حذر."
                        )
                    } else {
                        Triple(
                            34f,
                            false,
                            "اسم المرسل ($sender) بيحمل اسم ${lookalike.provider.displayNameAr} بلاحقة تسويقية أو فرعية ومفيش مؤشرات خطر."
                        )
                    }
                } else if (
                    ctx.entities.maskedOtpOrCard &&
                    ctx.entities.urls.isEmpty() &&
                    ctx.entities.amounts.isEmpty() &&
                    ctx.onDevice.intentActionPressure < 0.55f
                ) {
                    Triple(
                        20f,
                        false,
                        "اسم المرسل ($sender) باعت كود تحقق أو تفعيل (OTP) بدون روابط — استخدمه بس لو إنت اللي طلبت الكود."
                    )
                } else if (
                    ctx.onDevice.intentFinancialClaim >= 0.50f ||
                    ctx.onDevice.intentCredentialRequest >= 0.45f ||
                    ctx.onDevice.intentActionPressure >= 0.55f
                ) {
                    Triple(
                        48f,
                        true,
                        "اسم المرسل ($sender) مش في قائمة الجهات الموثوقة وبيطلب إجراء عاجل أو بيانات أو بيدعي معاملة مالية."
                    )
                } else {
                    Triple(
                        22f,
                        false,
                        "اسم المرسل ($sender) مش مسجل في قائمتنا (ممكن يكون تطبيق أو متجر أو خدمة عادية)."
                    )
                }
            }
            SenderType.SHORT_CODE -> {
                if (inVerified) {
                    Triple(
                        10f,
                        false,
                        "رقم مختصر معروف لـ ${matched?.displayNameAr}، ومع ذلك بنراجع المحتوى دايماً."
                    )
                } else {
                    Triple(
                        32f,
                        false,
                        "الرسالة من رقم مختصر ($sender) ومش مسجل ضمن قائمة المحافظ والبنوك."
                    )
                }
            }
            SenderType.INTERNATIONAL -> {
                if (ctx.entities.maskedOtpOrCard &&
                    ctx.entities.urls.isEmpty() &&
                    ctx.entities.amounts.isEmpty() &&
                    ctx.onDevice.intentActionPressure < 0.55f
                ) {
                    Triple(
                        28f,
                        false,
                        "رسالة كود تحقق (OTP) جاية من رقم دولي ($sender) بدون روابط — استخدم الكود بس لو إنت اللي طلبت التسجيل."
                    )
                } else {
                    Triple(
                        70f,
                        true,
                        "الرسالة جاية من رقم دولي أو غير معتاد ($sender)، خليك حذر لو بتدعي إنها من جهة مصرية."
                    )
                }
            }
        }

        return SignalResult(
            signalId = SignalId.SENDER.id,
            titleAr = SignalId.SENDER.titleAr,
            score = score,
            weight = 0.18f,
            reasonAr = reason,
            triggered = triggered,
            details = mapOf(
                "sender_type" to ctx.entities.senderType.apiValue,
                "in_verified_config" to inVerified.toString(),
                "in_contacts" to inContacts.toString(),
                "matched_brand" to (matched?.brandId ?: "none")
            )
        )
    }
}
