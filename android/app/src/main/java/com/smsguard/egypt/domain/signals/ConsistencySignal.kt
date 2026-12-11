package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.model.SenderType
import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult
import kotlin.math.max

/**
 * Signal 3d: Internal consistency checks:
 *  - Balance & amount arithmetic sanity
 *  - Transaction ID length/charset plausibility vs dynamic provider config & dummy sequences
 *  - Sender vs embedded mobile callback / unofficial URL contradiction
 *  - Cloud LLM tone/wording plausibility when available
 */
class ConsistencySignal : SignalEvaluator {
    private val dummyTxIds = setOf("123456", "12345678", "000000", "00000000", "111111", "11223344", "00001122")

    override fun evaluate(ctx: SignalContext): SignalResult {
        var score = 10f
        val issues = mutableListOf<String>()
        val entities = ctx.entities
        val matched = ctx.matchedProvider

        // 1. Transaction ID plausibility
        val strictTxValidation = matched != null && matched.category.lowercase() in setOf("wallet", "bank", "payment_network")
        for (tid in entities.txIds) {
            if (tid in dummyTxIds || tid.toSet().size <= 2) {
                score = max(score, 80f)
                issues.add("رقم العملية ($tid) شكله وهمي أو متكرر ومش منطقي")
            } else if (strictTxValidation && matched != null) {
                if (tid.length !in matched.txIdMinLen..matched.txIdMaxLen) {
                    score = max(score, 68f)
                    issues.add("طول رقم العملية مش متطابق مع نظام ${matched.displayNameAr}")
                }
                if (matched.txIdCharset == "digits" && !tid.all { it.isDigit() }) {
                    score = max(score, 66f)
                    issues.add("صيغة رقم العملية فيها حروف غير معتادة عند ${matched.displayNameAr}")
                }
            }
        }

        // 2. Arithmetic check: if message mentions a single stated balance and received/sent amounts
        // and stated balance < smallest claimed transfer on a credit-only claim? Keep conservative:
        // Flag obvious contradiction where amount and balance are both >0 and stated balance == 0 with incoming claim,
        // or unrealistic fee >= amount when 2+ amounts appear and one is tiny vs huge discrepancy.
        if (entities.amounts.isNotEmpty() && entities.statedBalances.isNotEmpty()) {
            val bal = entities.statedBalances.last()
            if (bal < 0) {
                score = max(score, 82f)
                issues.add("قيمة الرصيد المذكورة سالبة وغير منطقية")
            } else if (entities.amounts.size >= 2) {
                val sorted = entities.amounts.sorted()
                val feeCandidate = sorted.first()
                val mainAmt = sorted.last()
                if (mainAmt > 0 && feeCandidate > mainAmt * 0.4 && feeCandidate != mainAmt && feeCandidate != bal) {
                    score = max(score, 58f)
                    issues.add("الرسوم أو المبالغ المذكورة في الرسالة مش متناسقة حسابياً")
                }
            }
        }

        // 3. Official brand Sender ID paired with a confirmed risky or lookalike/suspicious URL
        if (matched != null && entities.senderType == SenderType.ALPHANUMERIC) {
            val serverUrlRisk = ctx.urlCheck?.maxRiskScore ?: 0f
            val officialDomains = ctx.config.providers.flatMap { it.officialDomains }.map { it.lowercase() }
            val protectedTokens = TextNormalizer.extractProtectedBrandTokens(ctx.config)
            val suspTlds = ctx.config.suspiciousTlds.map { it.lowercase() }
            val hasRiskyLocalUrl = entities.urls.any { u ->
                val h = TextNormalizer.extractHost(u)
                val isOfficial = matched.officialDomains.any { d -> h == d.lowercase() || h.endsWith(".${d.lowercase()}") }
                !isOfficial && (
                    suspTlds.any { h.endsWith(it) } ||
                        TextNormalizer.computeDomainLookalikeScore(h, officialDomains, protectedTokens) >= 0.60f
                    )
            }
            if (serverUrlRisk >= 60f || hasRiskyLocalUrl) {
                score = max(score, 88f)
                issues.add("المرسل بيستخدم اسم ${matched.displayNameAr} بس الرابط مشبوه ومش تابع للموقع الرسمي — احتمال تزوير اسم المرسل")
            }
        }

        // 3b. Spoofed/typosquatted alphanumeric Sender ID claiming transaction/credentials/action
        val senderLookalike = ctx.senderLookalike ?: if (matched == null) {
            TextNormalizer.computeSenderLookalike(ctx.input.sender, ctx.config.providers)
        } else {
            null
        }
        if (senderLookalike != null &&
            (senderLookalike.isTypoMutation ||
                ctx.onDevice.intentFinancialClaim >= 0.50f ||
                ctx.onDevice.intentCredentialRequest >= 0.45f) &&
            (entities.amounts.isNotEmpty() ||
                ctx.onDevice.intentFinancialClaim >= 0.45f ||
                ctx.onDevice.intentCredentialRequest >= 0.40f ||
                ctx.onDevice.intentActionPressure >= 0.40f)
        ) {
            score = max(score, 84f)
            issues.add("الرسالة بتدعي معاملة أو طلب باسم مرسل مزوّر بيقلد ${senderLookalike.provider.displayNameAr} (${senderLookalike.closestOfficialId})")
        }

        // 4. Incorporate Cloud LLM consistency assessment when present
        val llmCons = ctx.llmVerdict?.consistencyAssessment
        if (llmCons != null && llmCons.reasonEgyptianArabic.isNotBlank()) {
            score = max(score, llmCons.score.toFloat().coerceIn(0f, 100f))
            if (!llmCons.plausible || llmCons.score >= 55) {
                issues.add(llmCons.reasonEgyptianArabic)
            }
        }

        val reason = if (issues.isEmpty()) {
            "الأرقام والصياغة متناسقة ومفيش تناقض واضح في الحسابات."
        } else {
            issues.distinct().joinToString("؛ ")
        }

        return SignalResult(
            signalId = SignalId.CONSISTENCY.id,
            titleAr = SignalId.CONSISTENCY.titleAr,
            score = score,
            weight = 0.14f,
            reasonAr = reason,
            triggered = score >= 50f
        )
    }
}
