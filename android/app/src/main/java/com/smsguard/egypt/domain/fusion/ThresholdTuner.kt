package com.smsguard.egypt.domain.fusion

import com.smsguard.egypt.domain.model.UserThresholds

/**
 * Adapts decision thresholds safely from local user feedback ("this is legit" / "this is a scam").
 * Keeps scamCutoff clamped within [54f, 74f] so money-scam recall never collapses.
 */
object ThresholdTuner {
    fun tune(
        current: UserThresholds,
        predictedScore: Int,
        feedbackIsScam: Boolean
    ): UserThresholds {
        val step = 1.5f
        return if (feedbackIsScam) {
            // User confirmed scam -> become slightly more sensitive (lower cutoffs)
            UserThresholds(
                scamCutoff = (current.scamCutoff - step).coerceIn(54f, 74f),
                suspiciousCutoff = (current.suspiciousCutoff - step * 0.8f).coerceIn(32f, 52f),
                unsureBandLow = (current.unsureBandLow - step * 0.5f).coerceIn(18f, 34f)
            )
        } else {
            // User marked legit -> only relax slightly if score was borderline/high
            val delta = if (predictedScore >= 40) step * 0.8f else 0.3f
            UserThresholds(
                scamCutoff = (current.scamCutoff + delta).coerceIn(54f, 74f),
                suspiciousCutoff = (current.suspiciousCutoff + delta * 0.7f).coerceIn(32f, 52f),
                unsureBandLow = (current.unsureBandLow + delta * 0.4f).coerceIn(18f, 34f)
            )
        }
    }
}
