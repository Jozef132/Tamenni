package com.smsguard.egypt.domain.ml

import com.smsguard.egypt.domain.extractor.EntityExtractor
import com.smsguard.egypt.domain.extractor.PrivacyMasker
import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.model.SenderType
import com.smsguard.egypt.domain.model.VerifiedSendersConfig
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * Deterministic 2064-dim feature vectorizer with exact parity to ml/text_features.py.
 */
object FeatureVectorizer {
    const val N_HASH_BUCKETS = 2048
    const val N_STRUCT_FEATURES = 16
    const val TOTAL_FEATURES = N_HASH_BUCKETS + N_STRUCT_FEATURES

    private val ipv4Regex = Regex("\\d+\\.\\d+\\.\\d+\\.\\d+")

    fun vectorize(
        sender: String,
        body: String,
        config: VerifiedSendersConfig,
        inContacts: Boolean = false,
        userPhone: String? = null
    ): FloatArray {
        val masked = PrivacyMasker.maskPii(body, userPhone).sanitizedText
        val entities = EntityExtractor.extractEntities(sender, body, userPhone)

        val normBody = TextNormalizer.normalizeText(masked)
        val shapedBody = TextNormalizer.replaceLongDigitsWithUpperTag(normBody)
        val deobfBody = TextNormalizer.collapseSpacedLetters(shapedBody)
        val normSender = TextNormalizer.normalizeText(sender)

        val vec = FloatArray(TOTAL_FEATURES)

        fun addNgrams(s: String, minN: Int, maxN: Int, prefix: String, weight: Float) {
            val padded = " $s "
            val length = padded.length
            for (n in minN..maxN) {
                if (length < n) continue
                for (i in 0..(length - n)) {
                    val gram = prefix + padded.substring(i, i + n)
                    val hv = TextNormalizer.fnv1a32(gram)
                    val bucket = (hv % N_HASH_BUCKETS).toInt()
                    val sign = if (((hv ushr 31) and 1L) == 0L) 1f else -1f
                    vec[bucket] += sign * weight
                }
            }
        }

        addNgrams(shapedBody, 3, 5, "b:", 1.0f)
        if (deobfBody != shapedBody) {
            addNgrams(deobfBody, 3, 4, "d:", 0.8f)
        }
        addNgrams(normSender, 3, 4, "s:", 0.7f)

        var sumSq = 0.0
        for (i in 0 until N_HASH_BUCKETS) {
            sumSq += vec[i] * vec[i]
        }
        val norm = sqrt(sumSq).toFloat()
        if (norm > 1e-8f) {
            for (i in 0 until N_HASH_BUCKETS) {
                vec[i] /= norm
            }
        }

        val verifiedSenders = config.providers
            .flatMap { it.officialSenderIds }
            .map { it.lowercase().replace(" ", "").replace("-", "").replace("_", "") }
            .toSet()
        val officialDomains = config.providers
            .flatMap { it.officialDomains }
            .map { it.lowercase() }
        val brandTokens = TextNormalizer.extractProtectedBrandTokens(config)
        val shorteners = config.knownUrlShorteners.map { it.lowercase() }.toSet()
        val suspiciousTlds = config.suspiciousTlds.map { it.lowercase() }

        var hasShortener = 0f
        var hasSuspTldOrIp = 0f
        var maxLookalike = 0f
        for (url in entities.urls) {
            val host = TextNormalizer.extractHost(url)
            if (host.isEmpty()) continue
            val isOfficial = officialDomains.any { host == it || host.endsWith(".$it") }
            if (host in shorteners) hasShortener = 1f
            if (suspiciousTlds.any { host.endsWith(it) } || ipv4Regex.matches(host)) {
                hasSuspTldOrIp = 1f
            }
            if (url.lowercase().startsWith("http://") && !isOfficial) {
                hasSuspTldOrIp = 1f
            }
            maxLookalike = max(
                maxLookalike,
                TextNormalizer.computeDomainLookalikeScore(host, officialDomains, brandTokens)
            )
        }

        val latinAlpha = body.count { it.lowercaseChar() in 'a'..'z' }
        val upperLatin = body.count { it in 'A'..'Z' }
        val exclQ = body.count { it == '!' || it == '؟' || it == '?' }
        val urgencyPunct = min(1f, exclQ * 0.25f + (upperLatin.toFloat() / max(1, latinAlpha)) * 0.4f)
        val senderKey = sender.trim().lowercase().replace(" ", "").replace("-", "").replace("_", "")
        val senderVerified = if (senderKey in verifiedSenders) 1f else 0f

        val offset = N_HASH_BUCKETS
        vec[offset + 0] = if (entities.senderType == SenderType.ALPHANUMERIC) 1f else 0f
        vec[offset + 1] = if (entities.senderType == SenderType.MOBILE) 1f else 0f
        vec[offset + 2] = if (entities.senderType == SenderType.SHORT_CODE) 1f else 0f
        vec[offset + 3] = senderVerified
        vec[offset + 4] = if (inContacts) 1f else 0f
        vec[offset + 5] = min(entities.urls.size, 3) / 3f
        vec[offset + 6] = hasShortener
        vec[offset + 7] = hasSuspTldOrIp
        vec[offset + 8] = maxLookalike
        vec[offset + 9] = min(entities.phones.size, 3) / 3f
        vec[offset + 10] = if (entities.mobilePhones.isNotEmpty()) 1f else 0f
        vec[offset + 11] = min(entities.amounts.size, 3) / 3f
        vec[offset + 12] = if (entities.statedBalances.isNotEmpty()) 1f else 0f
        vec[offset + 13] = if (entities.txIds.isNotEmpty()) 1f else 0f
        vec[offset + 14] = if (entities.maskedOtpOrCard) 1f else 0f
        vec[offset + 15] = urgencyPunct

        return vec
    }
}
