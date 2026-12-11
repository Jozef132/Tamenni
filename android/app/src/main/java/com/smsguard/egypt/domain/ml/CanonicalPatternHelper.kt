package com.smsguard.egypt.domain.ml

import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.model.SenderType
import java.security.MessageDigest

/**
 * Mirrors backend/app/pattern_cache.py for instant PII-free canonical pattern matching on-device.
 */
object CanonicalPatternHelper {
    private val urlRegex = Regex("(?i)\\b(?:https?://|www\\.)[^\\s<>\"'\\]\\)]+")
    private val mobileRegex = Regex("(?<!\\d)(?:\\+?20|0020)?0?1[0125]\\d{8}(?!\\d)")
    private val dateRegex = Regex("\\b\\d{1,4}[-/]\\d{1,2}[-/]\\d{1,4}\\b")
    private val numRegex = Regex("\\b\\d[\\d,]*(?:\\.\\d+)?\\b")

    fun buildSenderBucket(
        senderType: SenderType,
        matchedBrandId: String?,
        urls: List<String>
    ): String {
        val base = if (!matchedBrandId.isNullOrBlank()) "verified:$matchedBrandId" else "type:${senderType.apiValue}"
        if (urls.isEmpty()) return "$base|nourl"
        val hosts = urls.take(2)
            .map { TextNormalizer.extractHost(it) }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
        val hostTag = if (hosts.isNotEmpty()) hosts.joinToString(",") else "unknown_url"
        return "$base|url:$hostTag"
    }

    fun canonicalize(sanitizedMessage: String): String {
        var s = TextNormalizer.normalizeText(sanitizedMessage)
        s = urlRegex.replace(s) { mr ->
            val host = TextNormalizer.extractHost(mr.value)
            if (host.isNotEmpty()) "<url:$host>" else "<url>"
        }
        s = mobileRegex.replace(s, "<phone>")
        s = dateRegex.replace(s, "<date>")
        s = numRegex.replace(s, "<num>")
        return s.replace(Regex("\\s+"), " ").trim()
    }

    fun patternHash(senderBucket: String, canonicalText: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$senderBucket||$canonicalText".toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(32)
    }

    fun tokenizeForSimilarity(canonicalText: String): Set<String> {
        if (canonicalText.isEmpty()) return emptySet()
        val out = HashSet<String>()
        out.addAll(canonicalText.split(' ').filter { it.isNotEmpty() })
        val compact = canonicalText.replace(' ', '_')
        if (compact.length >= 4) {
            for (i in 0..(compact.length - 4)) {
                out.add(compact.substring(i, i + 4))
            }
        }
        return out
    }

    fun jaccardSimilarity(a: Set<String>, b: Set<String>): Float {
        if (a.isEmpty() || b.isEmpty()) return 0f
        var inter = 0
        val (smaller, larger) = if (a.size <= b.size) a to b else b to a
        for (tok in smaller) {
            if (tok in larger) inter++
        }
        if (inter == 0) return 0f
        val union = a.size + b.size - inter
        return inter.toFloat() / union.toFloat()
    }
}
