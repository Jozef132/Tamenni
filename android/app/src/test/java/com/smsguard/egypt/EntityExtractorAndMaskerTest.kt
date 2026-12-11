package com.smsguard.egypt

import com.smsguard.egypt.domain.extractor.EntityExtractor
import com.smsguard.egypt.domain.extractor.PrivacyMasker
import com.smsguard.egypt.domain.model.SenderType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EntityExtractorAndMaskerTest {

    @Test
    fun `extracts Egyptian amounts, balances, urls, phones, and tx ids`() {
        val sms = "محفظة فودافون كاش: تم استلام ١٥٠٠ جنيه من 01094827163. رصيدك الحالي 3450.50 ج.م. رقم العملية 88492011. راجع https://vfcash-eg.xyz/check"
        val entities = EntityExtractor.extractEntities("01094827163", sms)

        assertEquals(SenderType.MOBILE, entities.senderType)
        assertTrue(entities.amounts.contains(1500.0))
        assertTrue(entities.statedBalances.contains(3450.5))
        assertTrue(entities.mobilePhones.contains("01094827163"))
        assertTrue(entities.txIds.contains("88492011"))
        assertTrue(entities.urls.any { it.contains("vfcash-eg.xyz") })
    }

    @Test
    fun `masks OTP, card PAN, IBAN, account number, and user phone before leaving device`() {
        val raw = "كود التحقق هو ٤٩٢٨١٧ لبطاقة 4532 1122 3344 5566 على حساب رقم 100200300400 أو EG380019000500000000263180002 لرقمك +201012345678"
        val masked = PrivacyMasker.maskPii(raw, userPhone = "01012345678")

        assertTrue(masked.hadSensitiveData)
        assertFalse(masked.sanitizedText.contains("492817"))
        assertFalse(masked.sanitizedText.contains("4532"))
        assertFalse(masked.sanitizedText.contains("100200300400"))
        assertFalse(masked.sanitizedText.contains("EG380019"))
        assertFalse(masked.sanitizedText.contains("1012345678"))
        assertTrue("[OTP]" in masked.sanitizedText)
        assertTrue("[CARD]" in masked.sanitizedText)
        assertTrue("[ACCOUNT]" in masked.sanitizedText)
        assertTrue("[USER_PHONE]" in masked.sanitizedText)
    }

    @Test
    fun `handles international phone, dashed and Unicode OTPs without mis-masking Fawry codes`() {
        // International 14-digit phone starting with 00 must NOT be masked as [CARD]
        val oriflame = "We are sending you the verification code: 4910. Enter for 00201032333456."
        val mOriflame = PrivacyMasker.maskPii(oriflame)
        assertFalse(mOriflame.sanitizedText.contains("[CARD]"))
        assertTrue(mOriflame.sanitizedText.contains("00201032333456"))
        assertTrue(mOriflame.sanitizedText.contains("[OTP]"))

        // Dashed OTP (e.g. Yango/Yandex) and Unicode bold/fullwidth digits
        val dashed = PrivacyMasker.maskPii("Your confirmation code: 651-103.")
        assertTrue(dashed.hadSensitiveData)
        assertFalse(dashed.sanitizedText.contains("651-103"))
        assertTrue("[OTP]" in dashed.sanitizedText)

        val unicodeOtp = PrivacyMasker.maskPii("كود التفعيل هو 𝟟７𝟠𝟭")
        assertTrue(unicodeOtp.hadSensitiveData)
        assertTrue("[OTP]" in unicodeOtp.sanitizedText)

        // German Bestätigungs-TAN and bracketed Supercell OTP within 45 chars
        val germanTan = PrivacyMasker.maskPii("328460 - Ihre Bestätigungs-TAN für Ihren Termin.")
        assertTrue(germanTan.hadSensitiveData)
        assertFalse(germanTan.sanitizedText.contains("328460"))
        assertTrue("[OTP]" in germanTan.sanitizedText)

        val bracketOtp = PrivacyMasker.maskPii("[851167] is your Supercell ID verification code")
        assertTrue(bracketOtp.hadSensitiveData)
        assertFalse(bracketOtp.sanitizedText.contains("851167"))
        assertTrue("[OTP]" in bracketOtp.sanitizedText)

        // Fawry Pay 10-digit payment code + date must NOT be truncated or masked as [OTP]
        val fawry = "لدفع 91.5 ج.م ل إدارة التجنيد ادخل كود #9622788535 قبل 20-05-2026"
        val mFawry = PrivacyMasker.maskPii(fawry)
        assertFalse(mFawry.sanitizedText.contains("[OTP]"))
        assertTrue(mFawry.sanitizedText.contains("9622788535"))
    }
}
