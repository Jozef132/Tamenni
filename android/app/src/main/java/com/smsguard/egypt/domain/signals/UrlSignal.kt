package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult
import kotlin.math.max

/**
 * Signal 3c: Server-side URL inspection (NEVER opens any URL on the mobile device).
 * When offline, evaluates pure structural risk from dynamic config (shorteners, TLDs, lookalike edit-distance).
 */
class UrlSignal : SignalEvaluator {
    private val ipv4Regex = Regex("\\d+\\.\\d+\\.\\d+\\.\\d+")

    override fun evaluate(ctx: SignalContext): SignalResult {
        val urls = ctx.entities.urls
        if (urls.isEmpty()) {
            return SignalResult(
                signalId = SignalId.URL.id,
                titleAr = SignalId.URL.titleAr,
                score = 0f,
                weight = 0.18f,
                reasonAr = "الرسالة مافيهاش أي روابط خارجية.",
                triggered = false
            )
        }

        val serverRes = ctx.urlCheck
        if (serverRes != null && serverRes.findings.isNotEmpty()) {
            return SignalResult(
                signalId = SignalId.URL.id,
                titleAr = SignalId.URL.titleAr,
                score = serverRes.maxRiskScore.coerceIn(0f, 100f),
                weight = 0.22f,
                reasonAr = serverRes.summaryReasonAr.ifBlank {
                    "تم فحص الرابط على الخادم بأمان بدون فتحه على جهازك."
                },
                triggered = serverRes.maxRiskScore >= 45f,
                details = mapOf(
                    "source" to "server_url_analyzer",
                    "url_count" to urls.size.toString(),
                    "top_expanded" to serverRes.findings.first().expandedUrl
                )
            )
        }

        // Offline structural analysis (strictly never opens or resolves the URL from the device)
        val providers = ctx.config.providers
        val officialDomains = providers.flatMap { it.officialDomains }.map { it.lowercase() }
        val brandTokens = TextNormalizer.extractProtectedBrandTokens(ctx.config)
        val shorteners = ctx.config.knownUrlShorteners.map { it.lowercase() }.toSet()
        val suspTlds = ctx.config.suspiciousTlds.map { it.lowercase() }

        var maxScore = 0f
        val notes = mutableListOf<String>()
        for (url in urls) {
            val host = TextNormalizer.extractHost(url)
            val isOfficial = officialDomains.any { host == it || host.endsWith(".$it") }
            if (isOfficial) {
                maxScore = max(maxScore, if (url.lowercase().startsWith("http://")) 16f else 8f)
                continue
            }
            maxScore = max(maxScore, 36f)
            if (host in shorteners) {
                maxScore = max(maxScore, 64f)
                notes.add("الرابط مختصر وبيخفي وجهته الحقيقية — محتاج فحص الخادم")
            }
            if (suspTlds.any { host.endsWith(it) }) {
                maxScore = max(maxScore, 86f)
                notes.add("امتداد الموقع من الامتدادات الشائعة في الاحتيال")
            }
            if (ipv4Regex.matches(host)) {
                maxScore = max(maxScore, 90f)
                notes.add("الرابط بيوجه لعنوان IP مباشر")
            }
            if ("xn--" in host || host.any { it.code > 127 }) {
                maxScore = max(maxScore, 85f)
                notes.add("الرابط فيه حروف مموهة بتقلد مواقع أصلية")
            }
            val lookalike = TextNormalizer.computeDomainLookalikeScore(host, officialDomains, brandTokens)
            if (lookalike >= 0.72f) {
                maxScore = max(maxScore, 90f)
                notes.add("اسم الدومين بيقلد اسم بنك أو محفظة مصرية")
            }
            if (url.lowercase().startsWith("http://")) {
                maxScore = max(maxScore, 62f)
                notes.add("الرابط غير مشفر (http)")
            }
        }

        val reason = if (maxScore <= 15f) {
            "الرابط راجع لدومين رسمي مسجل في القائمة الموثوقة."
        } else if (notes.isNotEmpty()) {
            notes.distinct().joinToString("، ") + " (ما تفتحش الرابط)."
        } else {
            "الرسالة فيها رابط غير معروف ومحتاج فحص على الخادم — ما تضغطش عليه قبل التأكد."
        }

        return SignalResult(
            signalId = SignalId.URL.id,
            titleAr = SignalId.URL.titleAr,
            score = maxScore,
            weight = 0.22f,
            reasonAr = reason,
            triggered = maxScore >= 45f,
            details = mapOf("source" to "offline_structural", "url_count" to urls.size.toString())
        )
    }
}
