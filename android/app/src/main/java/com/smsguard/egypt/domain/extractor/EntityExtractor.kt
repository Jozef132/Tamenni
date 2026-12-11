package com.smsguard.egypt.domain.extractor

import com.smsguard.egypt.domain.model.ExtractedEntities
import com.smsguard.egypt.domain.model.SenderType

/**
 * Regex-based entity extractor ONLY for extracting amounts, URLs, phone numbers,
 * transaction IDs, stated balances, and sender metadata — NEVER for final verdict decisions.
 */
object EntityExtractor {
    private val urlRegex = Regex(
        "(?i)\\b((?:https?://|www\\.)[^\\s<>\"'\\]\\)]+|(?:[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?(?:\\[\\.\\]|\\.))+(?:com|net|org|eg|co|io|xyz|top|click|tk|ml|ga|cf|gq|icu|buzz|online|site|club|live|shop|cfd|sbs|ly|gd|gy|gl|me|info|biz)(?:/[^\\s<>\"'\\]\\)]*)?)"
    )
    private val egMobileRegex = Regex("(?<!\\d)(?:\\+?20|0020)?0?1[0125]\\d{8}(?!\\d)")
    private val intlPhoneRegex = Regex("(?<!\\d)(?:\\+|00)[1-9]\\d{7,14}(?!\\d)")
    private val amountRegex = Regex(
        "(?i)(\\d[\\d,]*(?:\\.\\d{1,2})?)\\s*(?:جنيه(?:ا|اً)?|ج\\.م|جم|egp|l\\.e\\.?|le)\\b|\\b(?:egp|l\\.e\\.?|le)\\s*(\\d[\\d,]*(?:\\.\\d{1,2})?)"
    )
    private val balanceRegex = Regex(
        "(?i)(?:رصيدك(?:\\s+الحالي)?|الرصيد(?:\\s+الحالي|\\s+المتاح)?|bal(?:ance)?|avail(?:able)?\\.?\\s*bal(?:ance)?)\\s*(?:هو|الان|الآن|:|=|is)?\\s*(\\d[\\d,]*(?:\\.\\d{1,2})?)"
    )
    private val txIdRegex = Regex(
        "(?i)(?:رقم\\s*(?:العملية|المرجع|التحويل|الطلب)|كود\\s*العملية|tx(?:n)?(?:\\s*id)?|ref(?:\\s*no\\.?)?|id|trace)\\s*[:#=\\-]?\\s*([A-Z0-9]{6,24})"
    )

    private val mobileFullRegex = Regex("(?:\\+?20|0020)?0?1[0125]\\d{8}")
    private val shortCodeFullRegex = Regex("\\d{3,6}")
    private val intlFullRegex = Regex("(?:\\+|00)?\\d{7,15}")

    fun classifySenderType(sender: String): SenderType {
        val compact = TextNormalizer.normalizeDigits(sender.trim())
            .replace(" ", "")
            .replace("-", "")
        if (compact.isEmpty()) return SenderType.ALPHANUMERIC
        if (mobileFullRegex.matches(compact)) return SenderType.MOBILE
        if (shortCodeFullRegex.matches(compact)) return SenderType.SHORT_CODE
        if (intlFullRegex.matches(compact)) return SenderType.INTERNATIONAL
        return SenderType.ALPHANUMERIC
    }

    fun normalizeEgyptianPhone(phone: String): String {
        var digits = TextNormalizer.normalizeDigits(phone).filter { it.isDigit() }
        if (digits.startsWith("0020")) {
            digits = "0" + digits.substring(4)
        } else if (digits.startsWith("20") && digits.length >= 11) {
            digits = "0" + digits.substring(2)
        } else if (digits.length == 10 && digits.startsWith("1")) {
            digits = "0$digits"
        }
        return digits
    }

    fun extractEntities(sender: String, body: String, userPhone: String? = null): ExtractedEntities {
        val normBody = TextNormalizer.normalizeDigits(body)
        val senderType = classifySenderType(sender)

        val urls = linkedSetOf<String>()
        for (mr in urlRegex.findAll(normBody)) {
            val cleaned = mr.value.replace("[.]", ".").trimEnd('.', ',', ';', ':', '!', '?', ')')
            if (cleaned.isNotEmpty()) urls.add(cleaned)
        }

        val mobilePhones = linkedSetOf<String>()
        val phones = linkedSetOf<String>()
        for (mr in egMobileRegex.findAll(normBody)) {
            val norm = normalizeEgyptianPhone(mr.value)
            mobilePhones.add(norm)
            phones.add(norm)
        }
        for (mr in intlPhoneRegex.findAll(normBody)) {
            val p = mr.value.replace(Regex("\\s+"), "")
            val norm = normalizeEgyptianPhone(p)
            if (p !in phones && norm !in phones) {
                phones.add(p)
            }
        }

        val amounts = mutableListOf<Double>()
        for (mr in amountRegex.findAll(normBody)) {
            val raw = (mr.groupValues[1].ifEmpty { mr.groupValues[2] }).replace(",", "")
            raw.toDoubleOrNull()?.let { amounts.add(it) }
        }

        val balances = mutableListOf<Double>()
        for (mr in balanceRegex.findAll(normBody)) {
            val raw = mr.groupValues[1].replace(",", "")
            raw.toDoubleOrNull()?.let { balances.add(it) }
        }

        val txIds = linkedSetOf<String>()
        for (mr in txIdRegex.findAll(normBody)) {
            val tid = mr.groupValues[1].trim()
            if (tid.isNotEmpty()) txIds.add(tid)
        }

        val masking = PrivacyMasker.maskPii(body, userPhone)

        return ExtractedEntities(
            senderRaw = sender,
            senderType = senderType,
            urls = urls.toList(),
            phones = phones.toList(),
            mobilePhones = mobilePhones.toList(),
            amounts = amounts,
            statedBalances = balances,
            txIds = txIds.toList(),
            maskedOtpOrCard = masking.hadSensitiveData
        )
    }
}
