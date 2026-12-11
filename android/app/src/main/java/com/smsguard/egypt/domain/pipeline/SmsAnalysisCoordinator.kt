package com.smsguard.egypt.domain.pipeline

import com.smsguard.egypt.domain.extractor.EntityExtractor
import com.smsguard.egypt.domain.extractor.PrivacyMasker
import com.smsguard.egypt.domain.extractor.TextNormalizer
import com.smsguard.egypt.domain.fusion.VerdictFusionEngine
import com.smsguard.egypt.domain.ml.AdaptiveModelState
import com.smsguard.egypt.domain.ml.CanonicalPatternHelper
import com.smsguard.egypt.domain.ml.FeatureVectorizer
import com.smsguard.egypt.domain.ml.OnlineAdaptiveTrainer
import com.smsguard.egypt.domain.ml.ScamClassifierEngine
import com.smsguard.egypt.domain.model.CompleteAnalysisResult
import com.smsguard.egypt.domain.model.LlmVerdictModel
import com.smsguard.egypt.domain.model.ReputationLookupModel
import com.smsguard.egypt.domain.model.SignalId
import com.smsguard.egypt.domain.model.SignalResult
import com.smsguard.egypt.domain.model.SmsAnalysisInput
import com.smsguard.egypt.domain.model.UrlCheckResultModel
import com.smsguard.egypt.domain.model.UserThresholds
import com.smsguard.egypt.domain.model.VerifiedSendersConfig
import com.smsguard.egypt.domain.reality.RealityCheckNavigator
import com.smsguard.egypt.domain.signals.ConsistencySignal
import com.smsguard.egypt.domain.signals.ContextSignal
import com.smsguard.egypt.domain.signals.IntentSignal
import com.smsguard.egypt.domain.signals.ReputationSignal
import com.smsguard.egypt.domain.signals.SenderSignal
import com.smsguard.egypt.domain.signals.SignalContext
import com.smsguard.egypt.domain.signals.UrlSignal

data class CloudAnalysisResult(
    val llmVerdict: LlmVerdictModel? = null,
    val urlCheck: UrlCheckResultModel? = null,
    val reputation: ReputationLookupModel? = null
)

interface CloudAnalyzerGateway {
    suspend fun analyzeSanitized(
        sanitizedMessage: String,
        input: SmsAnalysisInput,
        entities: com.smsguard.egypt.domain.model.ExtractedEntities,
        matchedBrandId: String?,
        onDevice: com.smsguard.egypt.domain.model.OnDevicePrediction,
        localSignals: List<SignalResult>
    ): CloudAnalysisResult?

    suspend fun analyzeSanitized(
        sanitizedMessage: String,
        input: SmsAnalysisInput,
        entities: com.smsguard.egypt.domain.model.ExtractedEntities,
        matchedBrandId: String?,
        onDevice: com.smsguard.egypt.domain.model.OnDevicePrediction,
        localSignals: List<SignalResult>,
        bypassPatternCache: Boolean
    ): CloudAnalysisResult? = analyzeSanitized(
        sanitizedMessage = sanitizedMessage,
        input = input,
        entities = entities,
        matchedBrandId = matchedBrandId,
        onDevice = onDevice,
        localSignals = localSignals
    )

    suspend fun checkUrlsOnly(urls: List<String>): UrlCheckResultModel?
    suspend fun lookupReputationOnly(sender: String, urls: List<String>): ReputationLookupModel?
}

data class AnalysisWithArtifacts(
    val result: CompleteAnalysisResult,
    val features: FloatArray,
    val baseScamProb: Float,
    val patternSenderBucket: String = "",
    val canonicalPattern: String = "",
    val matchedBrandId: String? = null,
    val llmVerdict: LlmVerdictModel? = null,
    val usedLocalPatternCache: Boolean = false
)

/**
 * End-to-end analysis pipeline:
 * 1. Mask OTP/cards/accounts/user phone on-device BEFORE anything leaves device
 * 2. Extract entities (regex ONLY for entities)
 * 3. Run lightweight on-device TFLite classifier
 * 4. Run 6 independent local signals
 * 5. Check instant local learned-pattern cache before escalating to Cloud AI
 * 6. Gate Cloud LLM + server-side URL & community lookup when needed & allowed
 * 7. Fuse signals + ML + LLM into explainable final verdict
 */
class SmsAnalysisCoordinator(
    private val classifier: ScamClassifierEngine,
    private val fusionEngine: VerdictFusionEngine = VerdictFusionEngine()
) {
    private val senderSignal = SenderSignal()
    private val intentSignal = IntentSignal()
    private val urlSignal = UrlSignal()
    private val consistencySignal = ConsistencySignal()
    private val contextSignal = ContextSignal()
    private val reputationSignal = ReputationSignal()

    suspend fun analyze(
        input: SmsAnalysisInput,
        config: VerifiedSendersConfig,
        thresholds: UserThresholds,
        cloudGateway: CloudAnalyzerGateway?,
        cloudConsentGranted: Boolean,
        offlineOnlyMode: Boolean,
        forceDeepCloudCheck: Boolean = false,
        alwaysAnalyzeWithAi: Boolean = true,
        adaptiveState: AdaptiveModelState? = null,
        localPatternLookup: ((senderBucket: String, canonicalText: String, minSim: Float) -> Pair<LlmVerdictModel, Float>?)? = null,
        bypassPatternCache: Boolean = false
    ): CompleteAnalysisResult = analyzeWithArtifacts(
        input = input,
        config = config,
        thresholds = thresholds,
        cloudGateway = cloudGateway,
        cloudConsentGranted = cloudConsentGranted,
        offlineOnlyMode = offlineOnlyMode,
        forceDeepCloudCheck = forceDeepCloudCheck,
        alwaysAnalyzeWithAi = alwaysAnalyzeWithAi,
        adaptiveState = adaptiveState,
        localPatternLookup = localPatternLookup,
        bypassPatternCache = bypassPatternCache
    ).result

    suspend fun analyzeWithArtifacts(
        input: SmsAnalysisInput,
        config: VerifiedSendersConfig,
        thresholds: UserThresholds,
        cloudGateway: CloudAnalyzerGateway?,
        cloudConsentGranted: Boolean,
        offlineOnlyMode: Boolean,
        forceDeepCloudCheck: Boolean = false,
        alwaysAnalyzeWithAi: Boolean = true,
        adaptiveState: AdaptiveModelState? = null,
        localPatternLookup: ((senderBucket: String, canonicalText: String, minSim: Float) -> Pair<LlmVerdictModel, Float>?)? = null,
        bypassPatternCache: Boolean = false
    ): AnalysisWithArtifacts {
        // 1. Privacy masking first
        val masking = PrivacyMasker.maskPii(input.body, input.userPhone)
        val entities = EntityExtractor.extractEntities(input.sender, input.body, input.userPhone)
        val senderKey = input.sender.trim().lowercase().replace(" ", "").replace("-", "").replace("_", "")
        val matchedProvider = config.providers.firstOrNull { p ->
            p.officialSenderIds.any {
                it.trim().lowercase().replace(" ", "").replace("-", "").replace("_", "") == senderKey
            }
        }
        val senderLookalike = if (matchedProvider == null) {
            TextNormalizer.computeSenderLookalike(input.sender, config.providers)
        } else {
            null
        }

        // 2. Vectorize & run on-device TFLite classifier + online adaptive residual layer
        val features = FeatureVectorizer.vectorize(
            sender = input.sender,
            body = input.body,
            config = config,
            inContacts = input.inContacts,
            userPhone = input.userPhone
        )
        val basePrediction = classifier.predict(features)
        val onDevice = OnlineAdaptiveTrainer.applyResidual(basePrediction, features, adaptiveState)

        // 3. Initial local signals
        val localCtx = SignalContext(
            input = input,
            entities = entities,
            config = config,
            matchedProvider = matchedProvider,
            senderLookalike = senderLookalike,
            onDevice = onDevice,
            urlCheck = null,
            reputation = null,
            llmVerdict = null
        )
        val localSignals = evaluateAllSignals(localCtx)

        val senderBucket = CanonicalPatternHelper.buildSenderBucket(
            senderType = entities.senderType,
            matchedBrandId = matchedProvider?.brandId,
            urls = entities.urls
        )
        val canonicalText = CanonicalPatternHelper.canonicalize(masking.sanitizedText)

        // 4. Instant pattern cache check + Cloud AI gating
        val (needsCloud, gateReason) = fusionEngine.shouldEscalateToCloud(
            onDevice = onDevice,
            ctx = localCtx,
            signals = localSignals,
            alwaysAnalyzeWithAi = alwaysAnalyzeWithAi
        )
        val canCallCloud = cloudGateway != null && cloudConsentGranted && !offlineOnlyMode
        val senderSignalScore = localSignals.firstOrNull { it.signalId == SignalId.SENDER.id }?.score ?: 0f
        val urlSignalScore = localSignals.firstOrNull { it.signalId == SignalId.URL.id }?.score ?: 0f
        val repSignalScore = localSignals.firstOrNull { it.signalId == SignalId.REPUTATION.id }?.score ?: 0f

        var cloudResult: CloudAnalysisResult? = null
        var usedCloudLlm = false
        var usedLocalPatternCache = false
        var effectiveGateReason = gateReason

        val cachedMatch = if (!bypassPatternCache && (needsCloud || forceDeepCloudCheck)) {
            localPatternLookup?.invoke(senderBucket, canonicalText, 0.86f)
        } else {
            null
        }
        val unsafeToReuseSafePattern = cachedMatch != null &&
            cachedMatch.first.verdict.equals("safe", ignoreCase = true) &&
            (senderSignalScore >= 40f || urlSignalScore >= 30f || repSignalScore >= 45f)

        if (cachedMatch != null && !unsafeToReuseSafePattern) {
            val (pat, sim) = cachedMatch
            val cachedLlm = pat.copy(fromPatternCache = true, cacheSimilarity = sim)
            cloudResult = CloudAnalysisResult(llmVerdict = cachedLlm)
            usedCloudLlm = true
            usedLocalPatternCache = true
            effectiveGateReason = "تطابق فوري مع رسالة مشابهة مفحوصة مسبقاً (${(sim * 100).toInt()}%)"
        } else if (canCallCloud && (needsCloud || forceDeepCloudCheck)) {
            cloudResult = cloudGateway?.analyzeSanitized(
                sanitizedMessage = masking.sanitizedText,
                input = input,
                entities = entities,
                matchedBrandId = matchedProvider?.brandId,
                onDevice = onDevice,
                localSignals = localSignals,
                bypassPatternCache = bypassPatternCache
            )
            val remoteLlm = cloudResult?.llmVerdict
            usedCloudLlm = remoteLlm != null
            if (remoteLlm?.fromPatternCache == true) {
                val simPct = ((remoteLlm.cacheSimilarity ?: 1f) * 100).toInt()
                effectiveGateReason = "تطابق فوري من قاعدة بيانات الأنماط المشتركة ($simPct%)"
            } else if (forceDeepCloudCheck && !needsCloud) {
                effectiveGateReason = "طلب المستخدم فحص متعمق بالذكاء الاصطناعي"
            }
        } else if (!canCallCloud && needsCloud) {
            effectiveGateReason = if (!cloudConsentGranted) {
                "المستخدم لم يوافق على التحليل السحابي — تم الاكتفاء بالفحص المحلي"
            } else {
                "الوضع المحلي فقط مفعل أو الخادم غير متصل"
            }
        }

        // 5. Re-evaluate signals with server-side URL & community reputation & LLM reasoning
        val finalCtx = localCtx.copy(
            urlCheck = cloudResult?.urlCheck,
            reputation = cloudResult?.reputation,
            llmVerdict = cloudResult?.llmVerdict
        )
        val finalSignals = evaluateAllSignals(finalCtx)

        // 6. Fuse into final explainable verdict
        val fused = fusionEngine.fuse(
            ctx = finalCtx,
            signals = finalSignals,
            thresholds = thresholds,
            usedCloudLlm = usedCloudLlm,
            gatingReason = effectiveGateReason
        )

        val realityTarget = RealityCheckNavigator.buildRealityCheckTarget(
            sender = input.sender,
            body = input.body,
            entities = entities,
            onDevice = onDevice,
            config = config
        )

        val res = CompleteAnalysisResult(
            sender = input.sender,
            rawBody = input.body,
            sanitizedBody = masking.sanitizedText,
            timestampMs = input.timestampMs,
            verdict = fused.verdict,
            riskScore = fused.riskScore,
            confidence = fused.confidence,
            scamType = fused.scamType,
            headlineReasonAr = fused.headlineReasonAr,
            reasonsAr = fused.reasonsAr,
            whatToVerifyAr = fused.whatToVerifyAr,
            recommendedActionAr = fused.recommendedActionAr,
            entities = entities,
            signals = finalSignals,
            onDevicePrediction = onDevice,
            fusionExplanation = fused.explanation,
            realityCheckTarget = realityTarget
        )
        return AnalysisWithArtifacts(
            result = res,
            features = features,
            baseScamProb = basePrediction.scamProbability,
            patternSenderBucket = senderBucket,
            canonicalPattern = canonicalText,
            matchedBrandId = matchedProvider?.brandId,
            llmVerdict = cloudResult?.llmVerdict,
            usedLocalPatternCache = usedLocalPatternCache
        )
    }

    private fun evaluateAllSignals(ctx: SignalContext): List<SignalResult> = listOf(
        senderSignal.evaluate(ctx),
        intentSignal.evaluate(ctx),
        urlSignal.evaluate(ctx),
        consistencySignal.evaluate(ctx),
        contextSignal.evaluate(ctx),
        reputationSignal.evaluate(ctx)
    )
}
