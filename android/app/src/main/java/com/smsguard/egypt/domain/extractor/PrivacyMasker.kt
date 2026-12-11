package com.smsguard.egypt.domain.extractor

import com.smsguard.egypt.domain.model.MaskingResult

/**
 * Masks OTP codes, card numbers, IBAN/bank account numbers, and user's own phone number
 * strictly on-device before any network request (URL check or LLM proxy).
 */
object PrivacyMasker {
    private val ibanRegex = Regex("(?i)\\bEG\\d{2}[A-Z0-9]{10,27}\\b")
    private val cardPanRegex = Regex("(?<!\\d)(?:\\d[ \\-]?){13,19}(?!\\d)")
    private val accountNumRegex = Regex(
        "(?i)(?:حساب(?:\\s+رقم)?|account(?:\\s+no\\.?)?|acct|acc)\\s*[:#\\-]?\\s*(\\d{8,20})"
    )
    private val otpContextRegex = Regex(
        "(?i)(?:otp|one[\\s\\-]*time\\s+password|passcode|(?:verification|confirmation|security|registration|authentication|validation|login|sign[\\-\\s]?in|activation)\\s+(?:code|pin)|code|pin|cvv|bestätigungs-tan|dogrulama\\s+kodu|c[oó]digo(?:\\s+de\\s+\\w+)?|codice|kod(?:\\s+\\w+)?|код|(?:ال)?كود(?:\\s+التأكيد|\\s+التحقق|\\s+التفعيل|\\s+الأمان|\\s+السري)?|(?:ال)?رمز(?:\\s+التأكيد|\\s+التحقق|\\s+التفعيل|\\s+الأمان|\\s+الحماية|\\s+الدخول|\\s+تعريفك)?|كلمة\\s+المرور|الرقم\\s+السري|باسوورد)[^\\d\\n.,،!؟]{0,35}[:#=\\-]?\\s*(?<!\\d-)(\\d{2,4}-\\d{2,4}(?!-\\d)|\\d{4,8}(?!-\\d))\\b(?!\\s*(?:جنيه|ج\\.م|جم|egp|l\\.e\\.|le))"
    )
    private val otpTrailingRegex = Regex(
        "(?i)(?<!\\d-)\\b(\\d{2,4}-\\d{2,4}(?!-\\d)|\\d{4,8}(?!-\\d))\\b(?!\\s*(?:جنيه|ج\\.م|جم|egp|l\\.e\\.|le))[^\\d\\n.,،!؟]{0,45}(?:(?:ال)?كود|(?:ال)?رمز|otp|(?:verification|confirmation|security|registration|authentication|validation|login|sign[\\-\\s]?in|activation)\\s+(?:code|pin)|passcode|bestätigungs-tan|dogrulama\\s+kodu|c[oó]digo(?:\\s+de\\s+\\w+)?|codice|kod(?:\\s+\\w+)?|код|pin)"
    )

    fun maskPii(text: String, userPhone: String? = null): MaskingResult {
        if (text.isEmpty()) return MaskingResult("", false)
        var masked = TextNormalizer.normalizeDigits(text)
        var hadSensitive = false

        if (!userPhone.isNullOrBlank()) {
            val normUser = EntityExtractor.normalizeEgyptianPhone(userPhone)
            if (normUser.length >= 8) {
                val variants = listOf(normUser, normUser.trimStart('0'), "+2$normUser", "2$normUser")
                    .distinct()
                    .sortedByDescending { it.length }
                for (v in variants) {
                    if (v.isNotEmpty() && v in masked) {
                        masked = masked.replace(v, "[USER_PHONE]")
                        hadSensitive = true
                    }
                }
            }
        }

        if (ibanRegex.containsMatchIn(masked)) {
            masked = ibanRegex.replace(masked, "[ACCOUNT]")
            hadSensitive = true
        }

        masked = cardPanRegex.replace(masked) { mr ->
            val digits = mr.value.filter { it.isDigit() }
            if (digits.length in 13..19 && !digits.startsWith("00")) {
                hadSensitive = true
                "[CARD]"
            } else {
                mr.value
            }
        }

        masked = accountNumRegex.replace(masked) { mr ->
            hadSensitive = true
            val g1 = mr.groups[1] ?: return@replace mr.value
            val s = g1.range.first - mr.range.first
            val e = g1.range.last + 1 - mr.range.first
            mr.value.substring(0, s) + "[ACCOUNT]" + mr.value.substring(e)
        }

        masked = otpContextRegex.replace(masked) { mr ->
            hadSensitive = true
            val g1 = mr.groups[1] ?: return@replace mr.value
            val s = g1.range.first - mr.range.first
            val e = g1.range.last + 1 - mr.range.first
            mr.value.substring(0, s) + "[OTP]" + mr.value.substring(e)
        }

        masked = otpTrailingRegex.replace(masked) { mr ->
            hadSensitive = true
            val g1 = mr.groups[1] ?: return@replace mr.value
            val s = g1.range.first - mr.range.first
            val e = g1.range.last + 1 - mr.range.first
            mr.value.substring(0, s) + "[OTP]" + mr.value.substring(e)
        }

        if ("[OTP]" in masked) hadSensitive = true
        return MaskingResult(masked, hadSensitive)
    }
}
