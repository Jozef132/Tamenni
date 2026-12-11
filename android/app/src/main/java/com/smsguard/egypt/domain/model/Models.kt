package com.smsguard.egypt.domain.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

enum class Verdict(val apiValue: String, val labelAr: String, val colorHex: Long) {
    SAFE("safe", "آمن مبدئياً", 0xFF1B7A43),
    SUSPICIOUS("suspicious", "رسالة مشبوهة", 0xFFD98200),
    SCAM("scam", "احتيال / نصب مؤكد", 0xFFC62828),
    UNSURE("unsure", "غير متأكد - راجع بنفسك", 0xFF546E7A);

    companion object {
        fun fromApi(value: String?): Verdict =
            entries.firstOrNull { it.apiValue.equals(value, ignoreCase = true) } ?: UNSURE
    }
}

enum class SenderType(val apiValue: String, val labelAr: String) {
    ALPHANUMERIC("alphanumeric", "اسم مرسل (Sender ID)"),
    MOBILE("mobile", "رقم موبايل عادي"),
    SHORT_CODE("short_code", "رقم مختصر"),
    INTERNATIONAL("international", "رقم دولي / غير قياسي")
}

enum class SignalId(val id: String, val titleAr: String) {
    SENDER("sender", "تحليل المرسل"),
    INTENT("intent", "تحليل النية والأسلوب"),
    URL("url", "فحص الروابط على الخادم"),
    CONSISTENCY("consistency", "التناسق الداخلي والرياضي"),
    CONTEXT("context", "سياق معاملاتك الأخيرة"),
    REPUTATION("reputation", "سمعة المجتمع والبلاغات")
}

@Serializable
data class ProviderConfig(
    @SerialName("brand_id") val brandId: String,
    @SerialName("display_name_ar") val displayNameAr: String,
    val category: String,
    @SerialName("official_sender_ids") val officialSenderIds: List<String> = emptyList(),
    @SerialName("sender_id_spoofable") val senderIdSpoofable: Boolean = true,
    @SerialName("official_domains") val officialDomains: List<String> = emptyList(),
    @SerialName("official_hotlines") val officialHotlines: List<String> = emptyList(),
    @SerialName("android_packages") val androidPackages: List<String> = emptyList(),
    @SerialName("deep_link_uri") val deepLinkUri: String? = null,
    @SerialName("ussd_verification_code") val ussdVerificationCode: String? = null,
    @SerialName("ussd_note_ar") val ussdNoteAr: String? = null,
    @SerialName("tx_id_min_len") val txIdMinLen: Int = 6,
    @SerialName("tx_id_max_len") val txIdMaxLen: Int = 24,
    @SerialName("tx_id_charset") val txIdCharset: String = "alnum",
    @SerialName("supports_balance_reality_check") val supportsBalanceRealityCheck: Boolean = false
)

@Serializable
data class VerifiedSendersConfig(
    @SerialName("config_version") val configVersion: String = "2026.12.1",
    @SerialName("updated_at") val updatedAt: String = "",
    @SerialName("known_url_shorteners") val knownUrlShorteners: List<String> = emptyList(),
    @SerialName("suspicious_tlds") val suspiciousTlds: List<String> = emptyList(),
    val providers: List<ProviderConfig> = emptyList()
)

@Serializable
data class ExtractedEntities(
    val senderRaw: String,
    val senderType: SenderType,
    val urls: List<String> = emptyList(),
    val phones: List<String> = emptyList(),
    val mobilePhones: List<String> = emptyList(),
    val amounts: List<Double> = emptyList(),
    val statedBalances: List<Double> = emptyList(),
    val txIds: List<String> = emptyList(),
    val maskedOtpOrCard: Boolean = false
)

data class MaskingResult(
    val sanitizedText: String,
    val hadSensitiveData: Boolean
)

@Serializable
data class OnDevicePrediction(
    val scamProbability: Float,
    val intentActionPressure: Float,
    val intentCredentialRequest: Float,
    val intentFinancialClaim: Float,
    val uncertainty: Float
)

@Serializable
data class SignalResult(
    val signalId: String,
    val titleAr: String,
    val score: Float, // 0..100, or -1f when not applicable
    val weight: Float,
    val reasonAr: String,
    val triggered: Boolean,
    val details: Map<String, String> = emptyMap()
)

@Serializable
data class UrlFindingModel(
    @SerialName("original_url") val originalUrl: String,
    @SerialName("expanded_url") val expandedUrl: String,
    @SerialName("registrable_domain") val registrableDomain: String,
    @SerialName("is_shortener") val isShortener: Boolean = false,
    @SerialName("suspicious_tld") val suspiciousTld: Boolean = false,
    @SerialName("lookalike_brand") val lookalikeBrand: String? = null,
    @SerialName("lookalike_similarity") val lookalikeSimilarity: Float = 0f,
    @SerialName("domain_age_days") val domainAgeDays: Int? = null,
    @SerialName("safe_browsing_flagged") val safeBrowsingFlagged: Boolean = false,
    @SerialName("virustotal_malicious") val virustotalMalicious: Int = 0,
    @SerialName("is_ip_literal") val isIpLiteral: Boolean = false,
    @SerialName("is_non_https") val isNonHttps: Boolean = false,
    @SerialName("has_homoglyph_or_punycode") val hasHomoglyphOrPunycode: Boolean = false,
    @SerialName("risk_score") val riskScore: Float = 0f,
    @SerialName("reason_ar") val reasonAr: String = ""
)

@Serializable
data class UrlCheckResultModel(
    @SerialName("max_risk_score") val maxRiskScore: Float = 0f,
    @SerialName("summary_reason_ar") val summaryReasonAr: String = "",
    val findings: List<UrlFindingModel> = emptyList()
)

@Serializable
data class IntentAssessmentModel(
    val score: Int = 0,
    val category: String = "informational",
    @SerialName("reason_egyptian_arabic") val reasonEgyptianArabic: String = ""
)

@Serializable
data class ConsistencyAssessmentModel(
    val score: Int = 0,
    val plausible: Boolean = true,
    @SerialName("reason_egyptian_arabic") val reasonEgyptianArabic: String = ""
)

@Serializable
data class LlmVerdictModel(
    val verdict: String = "unsure",
    @SerialName("risk_score") val riskScore: Int = 50,
    val confidence: Float = 0.5f,
    @SerialName("scam_type") val scamType: String = "unknown_suspicious",
    val reasons: List<String> = emptyList(),
    @SerialName("what_to_verify") val whatToVerify: List<String> = emptyList(),
    @SerialName("recommended_action") val recommendedAction: String = "",
    @SerialName("intent_assessment") val intentAssessment: IntentAssessmentModel? = null,
    @SerialName("consistency_assessment") val consistencyAssessment: ConsistencyAssessmentModel? = null,
    @SerialName("used_fallback") val usedFallback: Boolean = false,
    @SerialName("from_pattern_cache") val fromPatternCache: Boolean = false,
    @SerialName("cache_similarity") val cacheSimilarity: Float? = null
)

@Serializable
data class ReputationLookupModel(
    @SerialName("overall_risk_score") val overallRiskScore: Float = 15f,
    @SerialName("reason_ar") val reasonAr: String = ""
)

@Serializable
data class FusionExplanation(
    val usedCloudLlm: Boolean,
    val gatingReason: String,
    val onDeviceScore: Int,
    val cloudLlmScore: Int?,
    val thresholdOffsetApplied: Float,
    val signalContributions: Map<String, Float>,
    val decisionSummaryAr: String
)

data class UserThresholds(
    val scamCutoff: Float = 64f,
    val suspiciousCutoff: Float = 40f,
    val unsureBandLow: Float = 26f
)

data class RealityCheckTarget(
    val provider: ProviderConfig?,
    val displayNameAr: String,
    val ussdCode: String?,
    val packageNames: List<String>,
    val deepLinkUri: String?,
    val guidanceAr: String
)

data class SmsAnalysisInput(
    val sender: String,
    val body: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val inContacts: Boolean = false,
    val priorMessageCount: Int = 0,
    val userPhone: String? = null,
    val userExpectedTransaction: Boolean = false,
    val localFeedbackOffset: Float = 0f,
    val isSenderLocallyBlocked: Boolean = false
)

data class CompleteAnalysisResult(
    val id: Long = 0L,
    val sender: String,
    val rawBody: String,
    val sanitizedBody: String,
    val timestampMs: Long,
    val verdict: Verdict,
    val riskScore: Int,
    val confidence: Float,
    val scamType: String,
    val headlineReasonAr: String,
    val reasonsAr: List<String>,
    val whatToVerifyAr: List<String>,
    val recommendedActionAr: String,
    val entities: ExtractedEntities,
    val signals: List<SignalResult>,
    val onDevicePrediction: OnDevicePrediction,
    val fusionExplanation: FusionExplanation,
    val realityCheckTarget: RealityCheckTarget?,
    val userFeedback: String? = null
)

data class MessageSummaryItem(
    val id: Long,
    val sender: String,
    val rawBody: String,
    val timestampMs: Long,
    val verdict: Verdict,
    val riskScore: Int,
    val scamType: String,
    val headlineReasonAr: String,
    val firstAmount: Double? = null,
    val urlCount: Int = 0
)
