package com.smsguard.egypt.data.remote

import com.smsguard.egypt.BuildConfig
import com.smsguard.egypt.domain.model.ExtractedEntities
import com.smsguard.egypt.domain.model.LlmVerdictModel
import com.smsguard.egypt.domain.model.OnDevicePrediction
import com.smsguard.egypt.domain.model.ReputationLookupModel
import com.smsguard.egypt.domain.model.SignalResult
import com.smsguard.egypt.domain.model.SmsAnalysisInput
import com.smsguard.egypt.domain.model.UrlCheckResultModel
import com.smsguard.egypt.domain.pipeline.CloudAnalysisResult
import com.smsguard.egypt.domain.pipeline.CloudAnalyzerGateway
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

@Serializable
private data class ApiSignalInput(
    @SerialName("signal_id") val signalId: String,
    val score: Float,
    @SerialName("reason_ar") val reasonAr: String,
    val triggered: Boolean
)

@Serializable
private data class ApiSenderMeta(
    val raw: String,
    @SerialName("sender_type") val senderType: String,
    @SerialName("in_verified_config") val inVerifiedConfig: Boolean,
    @SerialName("matched_brand_id") val matchedBrandId: String?,
    @SerialName("in_contacts") val inContacts: Boolean,
    @SerialName("prior_message_count") val priorMessageCount: Int
)

@Serializable
private data class ApiEntitiesPayload(
    val urls: List<String>,
    val phones: List<String>,
    @SerialName("mobile_phones") val mobilePhones: List<String>,
    val amounts: List<Double>,
    @SerialName("stated_balances") val statedBalances: List<Double>,
    @SerialName("tx_ids") val txIds: List<String>
)

@Serializable
private data class ApiOnDeviceMl(
    @SerialName("scam_probability") val scamProbability: Float,
    @SerialName("intent_action_pressure") val intentActionPressure: Float,
    @SerialName("intent_credential_request") val intentCredentialRequest: Float,
    @SerialName("intent_financial_claim") val intentFinancialClaim: Float,
    val uncertainty: Float
)

@Serializable
private data class ApiAnalyzeRequest(
    @SerialName("sanitized_message") val sanitizedMessage: String,
    val sender: ApiSenderMeta,
    val entities: ApiEntitiesPayload,
    @SerialName("on_device_ml") val onDeviceMl: ApiOnDeviceMl,
    @SerialName("local_signals") val localSignals: List<ApiSignalInput>,
    @SerialName("user_expected_transaction") val userExpectedTransaction: Boolean,
    @SerialName("bypass_pattern_cache") val bypassPatternCache: Boolean = false
)

@Serializable
private data class ApiAnalyzeResponse(
    @SerialName("llm_verdict") val llmVerdict: LlmVerdictModel,
    @SerialName("url_analysis") val urlAnalysis: UrlCheckResultModel,
    val reputation: ReputationLookupModel
)

@Serializable
private data class ApiUrlCheckReq(val urls: List<String>)

@Serializable
private data class ApiRepLookupReq(val sender: String, val urls: List<String>)

@Serializable
private data class ApiRepReportReq(
    val sender: String?,
    val urls: List<String>,
    @SerialName("report_type") val reportType: String,
    @SerialName("scam_type") val scamType: String?
)

@Serializable
private data class ApiFamilyAlertReq(
    @SerialName("trusted_contact_label") val trustedContactLabel: String,
    @SerialName("masked_summary_ar") val maskedSummaryAr: String,
    @SerialName("sender_display") val senderDisplay: String,
    @SerialName("risk_score") val riskScore: Int,
    @SerialName("scam_type") val scamType: String
)

@Serializable
data class ApiGlobalWeightsResponse(
    @SerialName("model_version") val modelVersion: Int,
    @SerialName("total_samples") val totalSamples: Int,
    @SerialName("total_contributors") val totalContributors: Int,
    val bias: Float,
    val weights: List<Float>,
    @SerialName("updated_at") val updatedAt: String = ""
)

@Serializable
private data class ApiFederatedUpdateReq(
    @SerialName("sample_count") val sampleCount: Int,
    @SerialName("user_corrections") val userCorrections: Int,
    @SerialName("delta_bias") val deltaBias: Float,
    @SerialName("delta_weights") val deltaWeights: List<Float>
)

@Serializable
private data class ApiPatternFeedbackReq(
    @SerialName("sanitized_message") val sanitizedMessage: String,
    @SerialName("sender_type") val senderType: String,
    @SerialName("matched_brand_id") val matchedBrandId: String?,
    val urls: List<String>,
    @SerialName("is_scam") val isScam: Boolean,
    @SerialName("scam_type") val scamType: String?,
    @SerialName("reasons_ar") val reasonsAr: List<String>
)

class BackendApiClient(
    private val baseUrlProvider: () -> String
) : CloudAnalyzerGateway {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val mediaType = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(75, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .build()

    private val healthClient = OkHttpClient.Builder()
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .build()

    @Volatile
    private var stickyWorkingBaseUrl: String? = null

    private fun candidateBaseUrls(): List<String> {
        val primary = baseUrlProvider().trim().trimEnd('/')
        if (primary.isEmpty()) return emptyList()
        val list = linkedSetOf<String>()
        val sticky = stickyWorkingBaseUrl
        if (!sticky.isNullOrBlank()) {
            list.add(sticky)
        }
        list.add(primary)
        if (primary == "http://127.0.0.1:8000" || primary == "http://localhost:8000") {
            val lan = BuildConfig.FALLBACK_LAN_URL.trim().trimEnd('/')
            if (lan.isNotEmpty()) list.add(lan)
        }
        return list.toList()
    }

    suspend fun testHealth(): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        val candidates = candidateBaseUrls()
        if (candidates.isEmpty()) return@withContext false to "لم يتم تحديد عنوان الخادم"
        var lastError = "تعذر الاتصال بالخادم"
        for (base in candidates) {
            try {
                val req = Request.Builder().url("$base/health").get().build()
                healthClient.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        stickyWorkingBaseUrl = base
                        val body = resp.body?.string().orEmpty()
                        return@withContext true to body
                    }
                    lastError = "خطأ HTTP ${resp.code}"
                }
            } catch (e: IOException) {
                lastError = e.message ?: "تعذر الاتصال بالخادم ($base)"
                if (stickyWorkingBaseUrl == base) stickyWorkingBaseUrl = null
            } catch (e: Exception) {
                lastError = e.message ?: "تعذر الاتصال بالخادم"
            }
        }
        false to lastError
    }

    override suspend fun analyzeSanitized(
        sanitizedMessage: String,
        input: SmsAnalysisInput,
        entities: ExtractedEntities,
        matchedBrandId: String?,
        onDevice: OnDevicePrediction,
        localSignals: List<SignalResult>
    ): CloudAnalysisResult? = analyzeSanitized(
        sanitizedMessage = sanitizedMessage,
        input = input,
        entities = entities,
        matchedBrandId = matchedBrandId,
        onDevice = onDevice,
        localSignals = localSignals,
        bypassPatternCache = false
    )

    override suspend fun analyzeSanitized(
        sanitizedMessage: String,
        input: SmsAnalysisInput,
        entities: ExtractedEntities,
        matchedBrandId: String?,
        onDevice: OnDevicePrediction,
        localSignals: List<SignalResult>,
        bypassPatternCache: Boolean
    ): CloudAnalysisResult? = withContext(Dispatchers.IO) {
        try {
            val payload = ApiAnalyzeRequest(
                sanitizedMessage = sanitizedMessage,
                sender = ApiSenderMeta(
                    raw = input.sender,
                    senderType = entities.senderType.apiValue,
                    inVerifiedConfig = matchedBrandId != null,
                    matchedBrandId = matchedBrandId,
                    inContacts = input.inContacts,
                    priorMessageCount = input.priorMessageCount
                ),
                entities = ApiEntitiesPayload(
                    urls = entities.urls,
                    phones = entities.phones,
                    mobilePhones = entities.mobilePhones,
                    amounts = entities.amounts,
                    statedBalances = entities.statedBalances,
                    txIds = entities.txIds
                ),
                onDeviceMl = ApiOnDeviceMl(
                    scamProbability = onDevice.scamProbability,
                    intentActionPressure = onDevice.intentActionPressure,
                    intentCredentialRequest = onDevice.intentCredentialRequest,
                    intentFinancialClaim = onDevice.intentFinancialClaim,
                    uncertainty = onDevice.uncertainty
                ),
                localSignals = localSignals.map {
                    ApiSignalInput(it.signalId, it.score, it.reasonAr, it.triggered)
                },
                userExpectedTransaction = input.userExpectedTransaction,
                bypassPatternCache = bypassPatternCache
            )
            val bodyStr = postJson("/v1/analyze", json.encodeToString(payload)) ?: return@withContext null
            val parsed = json.decodeFromString<ApiAnalyzeResponse>(bodyStr)
            CloudAnalysisResult(
                llmVerdict = parsed.llmVerdict,
                urlCheck = parsed.urlAnalysis,
                reputation = parsed.reputation
            )
        } catch (_: Exception) {
            null
        }
    }

    override suspend fun checkUrlsOnly(urls: List<String>): UrlCheckResultModel? = withContext(Dispatchers.IO) {
        if (urls.isEmpty()) return@withContext null
        try {
            val bodyStr = postJson("/v1/url/check", json.encodeToString(ApiUrlCheckReq(urls)))
                ?: return@withContext null
            json.decodeFromString<UrlCheckResultModel>(bodyStr)
        } catch (_: Exception) {
            null
        }
    }

    override suspend fun lookupReputationOnly(sender: String, urls: List<String>): ReputationLookupModel? =
        withContext(Dispatchers.IO) {
            try {
                val bodyStr = postJson(
                    "/v1/reputation/lookup",
                    json.encodeToString(ApiRepLookupReq(sender, urls))
                ) ?: return@withContext null
                json.decodeFromString<ReputationLookupModel>(bodyStr)
            } catch (_: Exception) {
                null
            }
        }

    suspend fun submitCommunityReport(
        sender: String?,
        urls: List<String>,
        isScam: Boolean,
        scamType: String?
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            val req = ApiRepReportReq(
                sender = sender,
                urls = urls,
                reportType = if (isScam) "scam" else "legit",
                scamType = scamType
            )
            postJson("/v1/reputation/report", json.encodeToString(req)) != null
        } catch (_: Exception) {
            false
        }
    }

    suspend fun sendFamilyRelayAlert(
        contactLabel: String,
        maskedSummaryAr: String,
        senderDisplay: String,
        riskScore: Int,
        scamType: String
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            val req = ApiFamilyAlertReq(
                trustedContactLabel = contactLabel,
                maskedSummaryAr = maskedSummaryAr,
                senderDisplay = senderDisplay,
                riskScore = riskScore,
                scamType = scamType
            )
            postJson("/v1/family-alert", json.encodeToString(req)) != null
        } catch (_: Exception) {
            false
        }
    }

    suspend fun fetchGlobalModelWeights(): ApiGlobalWeightsResponse? = withContext(Dispatchers.IO) {
        for (base in candidateBaseUrls()) {
            try {
                val req = Request.Builder().url("$base/v1/model/global-weights").get().build()
                healthClient.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        stickyWorkingBaseUrl = base
                        val body = resp.body?.string() ?: return@withContext null
                        return@withContext json.decodeFromString<ApiGlobalWeightsResponse>(body)
                    }
                    return@withContext null
                }
            } catch (_: IOException) {
                if (stickyWorkingBaseUrl == base) stickyWorkingBaseUrl = null
            } catch (_: Exception) {
                return@withContext null
            }
        }
        null
    }

    suspend fun pushFederatedUpdate(
        sampleCount: Int,
        userCorrections: Int,
        deltaBias: Float,
        deltaWeights: FloatArray
    ): ApiGlobalWeightsResponse? = withContext(Dispatchers.IO) {
        try {
            val req = ApiFederatedUpdateReq(
                sampleCount = sampleCount.coerceAtLeast(1),
                userCorrections = userCorrections.coerceAtLeast(0),
                deltaBias = deltaBias,
                deltaWeights = deltaWeights.toList()
            )
            val bodyStr = postJson("/v1/model/federated-update", json.encodeToString(req))
                ?: return@withContext null
            json.decodeFromString<ApiGlobalWeightsResponse>(bodyStr)
        } catch (_: Exception) {
            null
        }
    }

    suspend fun submitPatternFeedback(
        sanitizedMessage: String,
        senderType: String,
        matchedBrandId: String?,
        urls: List<String>,
        isScam: Boolean,
        scamType: String?,
        reasonsAr: List<String>
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            val req = ApiPatternFeedbackReq(
                sanitizedMessage = sanitizedMessage,
                senderType = senderType,
                matchedBrandId = matchedBrandId,
                urls = urls,
                isScam = isScam,
                scamType = scamType,
                reasonsAr = reasonsAr
            )
            postJson("/v1/patterns/feedback", json.encodeToString(req)) != null
        } catch (_: Exception) {
            false
        }
    }

    private fun postJson(path: String, jsonBody: String): String? {
        val body = jsonBody.toRequestBody(mediaType)
        for (base in candidateBaseUrls()) {
            val req = Request.Builder()
                .url("$base$path")
                .post(body)
                .build()
            try {
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return null
                    stickyWorkingBaseUrl = base
                    return resp.body?.string()
                }
            } catch (_: IOException) {
                if (stickyWorkingBaseUrl == base) stickyWorkingBaseUrl = null
            }
        }
        return null
    }
}
