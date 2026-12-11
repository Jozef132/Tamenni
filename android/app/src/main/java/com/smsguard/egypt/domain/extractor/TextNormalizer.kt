package com.smsguard.egypt.domain.extractor

import com.smsguard.egypt.domain.model.ProviderConfig
import com.smsguard.egypt.domain.model.VerifiedSendersConfig
import java.net.URI
import java.text.Normalizer
import kotlin.math.max
import kotlin.math.min

data class SenderLookalikeMatch(
    val provider: ProviderConfig,
    val closestOfficialId: String,
    val similarity: Float,
    val isTypoMutation: Boolean = true
)

/**
 * Deterministic Arabic/Latin/Arabizi normalizer, FNV-1a hasher, and domain similarity helpers.
 * Mirrors ml/text_features.py exactly (zero hardcoded keyword verdicts).
 */
object TextNormalizer {
    private val zeroWidthRegex = Regex("[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u061C]")
    private val tashkeelRegex = Regex("[\u064B-\u065F\u0670\u06D6-\u06ED]")
    private val tatweelRegex = Regex("\u0640+")
    private val repeatCharRegex = Regex("(.)\\1{2,}", RegexOption.DOT_MATCHES_ALL)
    private val multiSpaceRegex = Regex("\\s+")
    private val digitRunRegex = Regex("\\d+")

    private val sharedSenderSuffixes = listOf(
        "egypt", "data", "bank", "cash", "pay", "mobile", "store",
        "app", "online", "offers", "business", "support", "info"
    )
    private val genericOtpSenderKeys = setOf(
        "verify", "notice", "content", "parent", "signal", "ding",
        "qsms", "authmsg", "onetimemsg", "cloudotp", "infosms", "bwsms"
    )
    private val lookalikeProtectedCategories = setOf(
        "wallet", "bank", "payment_network", "telecom", "delivery", "ecommerce", "govt", "utility"
    )
    private val syntheticBrandIds = setOf(
        "egypt_retail_chains", "egypt_gov_services", "egypt_utilities",
        "global_ecommerce_mobility", "global_tech", "global_otp_platforms",
        "global_finance_fintech", "egypt_healthcare", "egypt_education",
        "entertainment_media", "charity_ngo"
    )

    fun extractProtectedBrandTokens(config: VerifiedSendersConfig): List<String> =
        config.providers.flatMap { p ->
            val out = mutableListOf<String>()
            if (p.brandId !in syntheticBrandIds) out.add(p.brandId)
            if (p.category.lowercase() in lookalikeProtectedCategories) {
                out.addAll(p.officialSenderIds)
            }
            out
        }.filter { it.length >= 3 && !it.all { ch -> ch.isDigit() } }

    fun normalizeDigits(input: String): String {
        if (input.isEmpty()) return input
        val sb = StringBuilder(input.length)
        var i = 0
        while (i < input.length) {
            val cp = input.codePointAt(i)
            val count = Character.charCount(cp)
            when {
                cp in 0x0660..0x0669 -> sb.append(('0'.code + (cp - 0x0660)).toChar())
                cp in 0x06F0..0x06F9 -> sb.append(('0'.code + (cp - 0x06F0)).toChar())
                cp !in '0'.code..'9'.code && Character.getType(cp) == Character.DECIMAL_DIGIT_NUMBER.toInt() -> {
                    val dv = Character.getNumericValue(cp)
                    if (dv in 0..9) sb.append(('0'.code + dv).toChar()) else sb.appendCodePoint(cp)
                }
                else -> sb.appendCodePoint(cp)
            }
            i += count
        }
        return sb.toString()
    }

    fun normalizeArabicChars(input: String): String {
        val sb = StringBuilder(input.length)
        for (ch in input) {
            sb.append(
                when (ch) {
                    'أ', 'إ', 'آ', 'ٱ' -> 'ا'
                    'ى' -> 'ي'
                    'ة' -> 'ه'
                    'ؤ' -> 'و'
                    'ئ' -> 'ي'
                    else -> ch
                }
            )
        }
        return sb.toString()
    }

    fun normalizeText(text: String): String {
        if (text.isBlank()) return ""
        var s = Normalizer.normalize(text, Normalizer.Form.NFKC)
        s = zeroWidthRegex.replace(s, "")
        s = tashkeelRegex.replace(s, "")
        s = tatweelRegex.replace(s, "")
        s = normalizeDigits(s)
        s = normalizeArabicChars(s)
        s = s.lowercase()
        s = repeatCharRegex.replace(s) { mr ->
            val ch = mr.groupValues[1]
            ch + ch
        }
        s = multiSpaceRegex.replace(s, " ").trim()
        return s
    }

    fun collapseSpacedLetters(normText: String): String {
        if (normText.isEmpty()) return normText
        val tokens = normText.split(' ').filter { it.isNotEmpty() }
        val out = mutableListOf<String>()
        val run = mutableListOf<String>()
        for (tok in tokens) {
            if (tok.length == 1 && tok[0].isLetter()) {
                run.add(tok)
            } else {
                if (run.size >= 3) out.add(run.joinToString("")) else out.addAll(run)
                run.clear()
                out.add(tok)
            }
        }
        if (run.size >= 3) out.add(run.joinToString("")) else out.addAll(run)
        return out.joinToString(" ")
    }

    fun replaceLongDigitsWithShape(normText: String): String {
        return digitRunRegex.replace(normText) { mr ->
            val len = mr.value.length
            when {
                len <= 3 -> "<d$len>" // note: lowercased because normalizeText lowercases
                len <= 6 -> "<d4_6>"
                len <= 11 -> "<d7_11>"
                else -> "<d12p>"
            }
        }
    }

    /**
     * Exact uppercase/lowercase parity with Python _replace_long_digits_with_shape:
     * Python runs replace_long_digits_with_shape AFTER lowercasing, producing <D...>.
     */
    fun replaceLongDigitsWithUpperTag(normText: String): String {
        return digitRunRegex.replace(normText) { mr ->
            val len = mr.value.length
            when {
                len <= 3 -> "<D$len>"
                len <= 6 -> "<D4_6>"
                len <= 11 -> "<D7_11>"
                else -> "<D12P>"
            }
        }
    }

    fun fnv1a32(text: String): Long {
        var h = 0x811C9DC5L
        val bytes = text.toByteArray(Charsets.UTF_8)
        for (b in bytes) {
            h = h xor (b.toInt() and 0xFF).toLong()
            h = (h * 0x01000193L) and 0xFFFFFFFFL
        }
        return h
    }

    fun extractHost(url: String): String {
        val candidate = if ("://" in url) url else "https://$url"
        return try {
            val host = URI(candidate).host?.lowercase()?.trimEnd('.') ?: ""
            if (host.startsWith("www.")) host.substring(4) else host
        } catch (_: Exception) {
            ""
        }
    }

    fun levenshtein(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length
        var prev = IntArray(b.length + 1) { it }
        for (i in 1..a.length) {
            val curr = IntArray(b.length + 1)
            curr[0] = i
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                curr[j] = min(min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost)
            }
            prev = curr
        }
        return prev[b.length]
    }

    private val secondLevelCctlds = setOf("com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg", "co.uk", "com.sa")
    private val genericDomRoots = setOf(
        "digital", "accept", "call", "web", "app", "mail", "online", "portal",
        "site", "info", "news", "shop", "moi", "bec", "tra"
    )

    private fun registrableDomainRoot(dom: String): String {
        val clean = dom.lowercase().trim('.').let { if (it.startsWith("www.")) it.substring(4) else it }
        val parts = clean.split('.').filter { it.isNotEmpty() }
        val reg = when {
            parts.size <= 2 -> clean
            parts.size >= 3 && "${parts[parts.size - 2]}.${parts[parts.size - 1]}" in secondLevelCctlds ->
                parts.takeLast(3).joinToString(".")
            else -> parts.takeLast(2).joinToString(".")
        }
        return reg.substringBefore('.')
    }

    fun computeDomainLookalikeScore(
        host: String,
        officialDomains: List<String>,
        brandTokens: List<String> = emptyList()
    ): Float {
        if (host.isEmpty() || (officialDomains.isEmpty() && brandTokens.isEmpty())) return 0f
        for (dom in officialDomains) {
            val d = dom.lowercase().let { if (it.startsWith("www.")) it.substring(4) else it }
            if (host == d || host.endsWith(".$d")) return 0f
        }
        val hostLabel = host.substringBefore('.')
        val hostTokens = host.lowercase()
            .split(Regex("[^a-z0-9]+"))
            .filter { it.isNotEmpty() }
            .toSet()
        var best = 0f
        val candidates = officialDomains.map { registrableDomainRoot(it) } +
            brandTokens.map { it.lowercase().replace("_", "") }
        for (rawRoot in candidates) {
            val domRoot = rawRoot.replace(Regex("[^a-z0-9]"), "")
            if (domRoot.length < 3 || domRoot in genericDomRoots) continue
            if ((domRoot.length >= 4 && domRoot in host) || domRoot in hostTokens) {
                best = max(best, 0.95f)
                continue
            }
            if (domRoot.length < 4 || hostLabel.length < 4) continue
            val dist = levenshtein(hostLabel, domRoot)
            val maxLen = max(hostLabel.length, domRoot.length)
            val sim = 1f - (dist.toFloat() / maxLen.toFloat())
            if (sim in 0.72f..0.9999f && (dist == 1 || maxLen >= 7)) {
                best = max(best, sim)
            }
        }
        return best
    }

    private fun deLeetSender(input: String, oneAsI: Boolean): String {
        val cleaned = input.trim().lowercase().replace(Regex("[^a-z0-9@$]"), "")
        val sb = StringBuilder(cleaned.length)
        for (ch in cleaned) {
            sb.append(
                when (ch) {
                    '0' -> 'o'
                    '1' -> if (oneAsI) 'i' else 'l'
                    '3' -> 'e'
                    '4' -> 'a'
                    '5' -> 's'
                    '@' -> 'a'
                    '$' -> 's'
                    else -> ch
                }
            )
        }
        return sb.toString()
    }

    /**
     * Detects alphanumeric Sender IDs that typosquat / visually mimic an official Egyptian brand
     * (e.g. "VF-Cesh" -> "VF-Cash", "VF-COUSH" -> "VF-Cash", "C1B" -> "CIB", "lnstaPay" -> "InstaPay").
     * Returns null when the sender matches an official Sender ID verbatim or looks unrelated.
     */
    fun computeSenderLookalike(
        sender: String,
        providers: List<ProviderConfig>
    ): SenderLookalikeMatch? {
        val rawSender = sender.trim()
        if (rawSender.isEmpty() || rawSender.all { it.isDigit() || it in "+- " }) return null
        val rawKey = rawSender.lowercase().replace(Regex("[^a-z0-9]"), "")
        if (rawKey.length < 3) return null

        val leetI = deLeetSender(rawSender, oneAsI = true)
        val leetL = deLeetSender(rawSender, oneAsI = false)
        var bestMatch: SenderLookalikeMatch? = null

        for (p in providers) {
            for (sid in p.officialSenderIds) {
                val offKey = sid.trim().lowercase().replace(Regex("[^a-z0-9]"), "")
                if (offKey.length < 3 || sid.trim().all { it.isDigit() }) continue
                if (rawKey == offKey) return null // Already verified verbatim

                // Benign campaign/number suffixes (e.g., Vodafone365, Orange365, NBE19623, Bosta24)
                // are not typosquatting when the official brand spelling is intact and only digits follow.
                if (rawKey.startsWith(offKey)) {
                    val suffix = rawKey.removePrefix(offKey)
                    if (suffix.isNotEmpty() && suffix.all { it.isDigit() }) continue
                }

                val offLeet = deLeetSender(sid, oneAsI = true)
                var isTypoMutation = true
                val sim = when {
                    leetI == offLeet || leetL == offLeet -> 0.96f
                    rawKey.startsWith(offKey) && rawKey.removePrefix(offKey).length >= 2 -> {
                        // Intact brand prefix + multi-char suffix (e.g. VF-Cash-Help / Vodafone-Ads)
                        // Treat as moderate extension signal rather than hard character-level spoof.
                        isTypoMutation = false
                        0.72f
                    }
                    offKey.length >= 6 && rawKey.contains(offKey) -> {
                        isTypoMutation = false
                        0.72f
                    }
                    rawKey.length >= 5 && offKey.length >= 5 && offKey !in genericOtpSenderKeys -> {
                        val sharedSfx = sharedSenderSuffixes.firstOrNull { sfx ->
                            rawKey.endsWith(sfx) && offKey.endsWith(sfx)
                        }
                        if (sharedSfx != null) {
                            val coreRaw = rawKey.removeSuffix(sharedSfx)
                            val coreOff = offKey.removeSuffix(sharedSfx)
                            if (coreRaw.length >= 4 && coreOff.length >= 4) {
                                val cd = levenshtein(coreRaw, coreOff)
                                val cs = 1f - (cd.toFloat() / max(coreRaw.length, coreOff.length).toFloat())
                                if (cd <= 2 && cs >= 0.65f) cs else 0f
                            } else {
                                0f
                            }
                        } else {
                            val d = min(levenshtein(rawKey, offKey), min(levenshtein(leetI, offLeet), levenshtein(leetL, offLeet)))
                            val s = 1f - (d.toFloat() / max(rawKey.length, offKey.length).toFloat())
                            if (d <= 2 && s >= 0.70f) s else 0f
                        }
                    }
                    else -> 0f
                }
                val bestSim = bestMatch?.similarity ?: 0f
                val betterScore = sim > bestSim ||
                    (sim > 0f && isTypoMutation && bestMatch?.isTypoMutation == false && sim >= 0.70f)
                if (betterScore) {
                    bestMatch = SenderLookalikeMatch(
                        provider = p,
                        closestOfficialId = sid,
                        similarity = sim,
                        isTypoMutation = isTypoMutation
                    )
                }
            }
        }
        return bestMatch
    }
}
