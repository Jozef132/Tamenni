package com.smsguard.egypt.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "analyzed_messages")
data class AnalyzedMessageEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sender: String,
    val rawBody: String,
    val sanitizedBody: String,
    val timestampMs: Long,
    val verdict: String,
    val riskScore: Int,
    val confidence: Float,
    val scamType: String,
    val headlineReasonAr: String,
    val reasonsJson: String,
    val whatToVerifyJson: String,
    val recommendedActionAr: String,
    val entitiesJson: String,
    val signalsJson: String,
    val onDevicePredictionJson: String,
    val fusionExplanationJson: String,
    val userFeedback: String? = null // "legit" | "scam" | null
)

@Entity(tableName = "sender_reputation_cache")
data class SenderFeedbackEntity(
    @PrimaryKey val normalizedSender: String,
    val legitCount: Int = 0,
    val scamCount: Int = 0,
    val offsetScore: Float = 0f,
    val updatedAtMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "blocked_senders")
data class BlockedSenderEntity(
    @PrimaryKey val normalizedSender: String,
    val displaySender: String,
    val blockedAtMs: Long = System.currentTimeMillis(),
    val reasonAr: String = "تم الحظر بواسطة المستخدم"
)

@Entity(tableName = "pending_transactions")
data class PendingTransactionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val noteAr: String,
    val createdAtMs: Long,
    val expiresAtMs: Long
)

@Entity(tableName = "threshold_state")
data class ThresholdStateEntity(
    @PrimaryKey val id: Int = 1,
    val scamCutoff: Float = 64f,
    val suspiciousCutoff: Float = 40f,
    val unsureBandLow: Float = 26f
)

@Entity(tableName = "training_samples")
data class TrainingSampleEntity(
    @PrimaryKey val messageKey: String,
    val indicesJson: String,
    val valuesJson: String,
    val baseScamProb: Float,
    val targetLabel: Float,
    val sampleWeight: Float,
    val labelSource: String, // "user_confirmed" | "llm_teacher" | "auto_pseudo"
    val updatedAtMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "adaptive_weights")
data class AdaptiveWeightsEntity(
    @PrimaryKey val id: Int = 1,
    val weightsJson: String,
    val bias: Float,
    val sampleCount: Int,
    val userCorrectionCount: Int,
    val lastTrainedAtMs: Long
)

@Entity(tableName = "learned_patterns_cache")
data class LearnedPatternEntity(
    @PrimaryKey val patternHash: String,
    val senderBucket: String,
    val canonicalPattern: String,
    val verdict: String,
    val riskScore: Int,
    val confidence: Float,
    val scamType: String,
    val reasonsJson: String,
    val whatToVerifyJson: String,
    val recommendedActionAr: String,
    val source: String,
    val hitCount: Int = 1,
    val updatedAtMs: Long = System.currentTimeMillis()
)
