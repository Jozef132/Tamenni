package com.smsguard.egypt.domain.signals

import com.smsguard.egypt.domain.extractor.SenderLookalikeMatch
import com.smsguard.egypt.domain.model.ExtractedEntities
import com.smsguard.egypt.domain.model.LlmVerdictModel
import com.smsguard.egypt.domain.model.OnDevicePrediction
import com.smsguard.egypt.domain.model.ProviderConfig
import com.smsguard.egypt.domain.model.ReputationLookupModel
import com.smsguard.egypt.domain.model.SignalResult
import com.smsguard.egypt.domain.model.SmsAnalysisInput
import com.smsguard.egypt.domain.model.UrlCheckResultModel
import com.smsguard.egypt.domain.model.VerifiedSendersConfig

data class SignalContext(
    val input: SmsAnalysisInput,
    val entities: ExtractedEntities,
    val config: VerifiedSendersConfig,
    val matchedProvider: ProviderConfig?,
    val senderLookalike: SenderLookalikeMatch? = null,
    val onDevice: OnDevicePrediction,
    val urlCheck: UrlCheckResultModel?,
    val reputation: ReputationLookupModel?,
    val llmVerdict: LlmVerdictModel?
)

interface SignalEvaluator {
    fun evaluate(ctx: SignalContext): SignalResult
}
