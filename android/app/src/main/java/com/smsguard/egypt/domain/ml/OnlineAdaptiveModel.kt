package com.smsguard.egypt.domain.ml

import com.smsguard.egypt.domain.model.OnDevicePrediction
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

data class SparseTrainingSample(
    val indices: IntArray,
    val values: FloatArray,
    val baseScamProb: Float,
    val targetLabel: Float,
    val sampleWeight: Float
)

data class AdaptiveModelState(
    val weights: FloatArray = FloatArray(FeatureVectorizer.TOTAL_FEATURES),
    val bias: Float = 0f,
    val sampleCount: Int = 0,
    val userCorrectionCount: Int = 0,
    val lastTrainedAtMs: Long = 0L,
    val modelVersion: Int = 1
)

/**
 * Real on-device online SGD logistic residual calibration layer + FedAvg global blending.
 * Uses compact FloatArray binary serialization and clamped residuals in [-3.8, +3.8].
 */
object OnlineAdaptiveTrainer {

    fun packFloatArray(arr: FloatArray): String {
        val buf = ByteBuffer.allocate(arr.size * 4).order(ByteOrder.LITTLE_ENDIAN)
        for (v in arr) buf.putFloat(v)
        return Base64.getEncoder().encodeToString(buf.array())
    }

    fun unpackFloatArray(encoded: String, expectedLen: Int = FeatureVectorizer.TOTAL_FEATURES): FloatArray {
        if (encoded.isBlank()) return FloatArray(expectedLen)
        if (encoded.trimStart().startsWith("[")) {
            val cleaned = encoded.trim().removePrefix("[").removeSuffix("]")
            if (cleaned.isBlank()) return FloatArray(expectedLen)
            val parts = cleaned.split(",")
            val out = FloatArray(expectedLen)
            for (i in 0 until minOf(parts.size, expectedLen)) {
                out[i] = parts[i].trim().toFloatOrNull() ?: 0f
            }
            return out
        }
        val bytes = Base64.getDecoder().decode(encoded)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val out = FloatArray(expectedLen)
        val count = minOf(bytes.size / 4, expectedLen)
        for (i in 0 until count) {
            out[i] = buf.getFloat()
        }
        return out
    }

    fun packSparseIndices(indices: IntArray): String = indices.joinToString(",")

    fun unpackSparseIndices(s: String): IntArray {
        if (s.isBlank()) return IntArray(0)
        if (s.trimStart().startsWith("[")) {
            val body = s.trim().removePrefix("[").removeSuffix("]")
            if (body.isBlank()) return IntArray(0)
            return body.split(",").mapNotNull { it.trim().toIntOrNull() }.toIntArray()
        }
        return s.split(",").mapNotNull { it.trim().toIntOrNull() }.toIntArray()
    }

    fun packSparseValues(values: FloatArray): String = packFloatArray(values)

    fun unpackSparseValues(s: String, expectedLen: Int): FloatArray {
        if (s.isBlank()) return FloatArray(expectedLen)
        if (s.trimStart().startsWith("[")) {
            val body = s.trim().removePrefix("[").removeSuffix("]")
            if (body.isBlank()) return FloatArray(0)
            return body.split(",").mapNotNull { it.trim().toFloatOrNull() }.toFloatArray()
        }
        return unpackFloatArray(s, expectedLen)
    }

    fun blendGlobalAndLocal(
        globalState: AdaptiveModelState?,
        localState: AdaptiveModelState?
    ): AdaptiveModelState? {
        if (globalState == null && localState == null) return null
        if (globalState == null) return localState
        if (localState == null || localState.sampleCount == 0) return globalState
        if (globalState.sampleCount == 0 && globalState.modelVersion <= 1) return localState

        val blended = FloatArray(FeatureVectorizer.TOTAL_FEATURES)
        val gw = globalState.weights
        val lw = localState.weights
        for (i in blended.indices) {
            blended[i] = 0.60f * gw[i] + 0.40f * lw[i]
        }
        return AdaptiveModelState(
            weights = blended,
            bias = 0.60f * globalState.bias + 0.40f * localState.bias,
            sampleCount = localState.sampleCount + globalState.sampleCount,
            userCorrectionCount = localState.userCorrectionCount,
            lastTrainedAtMs = maxOf(globalState.lastTrainedAtMs, localState.lastTrainedAtMs),
            modelVersion = globalState.modelVersion
        )
    }

    fun clipDelta(weights: FloatArray, maxL2Norm: Float = 3.5f): FloatArray {
        var sq = 0.0
        for (v in weights) sq += v * v
        val norm = sqrt(sq).toFloat()
        if (norm <= maxL2Norm || norm <= 1e-8f) return weights
        val scale = maxL2Norm / norm
        return FloatArray(weights.size) { i -> weights[i] * scale }
    }

    fun toSparseSample(
        features: FloatArray,
        baseScamProb: Float,
        targetLabel: Float,
        sampleWeight: Float
    ): SparseTrainingSample {
        val idxList = ArrayList<Int>(160)
        val valList = ArrayList<Float>(160)
        for (i in features.indices) {
            val v = features[i]
            if (v != 0f) {
                idxList.add(i)
                valList.add(v)
            }
        }
        return SparseTrainingSample(
            indices = idxList.toIntArray(),
            values = valList.toFloatArray(),
            baseScamProb = baseScamProb,
            targetLabel = targetLabel,
            sampleWeight = sampleWeight
        )
    }

    fun applyResidual(
        basePred: OnDevicePrediction,
        features: FloatArray,
        state: AdaptiveModelState?
    ): OnDevicePrediction {
        if (state == null || (state.sampleCount <= 0 && state.modelVersion <= 1)) return basePred
        var dot = state.bias
        val w = state.weights
        val len = minOf(w.size, features.size)
        for (i in 0 until len) {
            val f = features[i]
            if (f != 0f) dot += w[i] * f
        }
        val clampedDelta = dot.coerceIn(-3.8f, 3.8f)
        val baseLogit = logit(basePred.scamProbability)
        val adaptedScamProb = sigmoid(baseLogit + clampedDelta).coerceIn(0.01f, 0.99f)
        return basePred.copy(scamProbability = adaptedScamProb)
    }

    fun train(
        samples: List<SparseTrainingSample>,
        userCorrectionCount: Int,
        epochs: Int = 24,
        learningRate: Float = 0.30f,
        l2Penalty: Float = 0.0012f
    ): AdaptiveModelState {
        val weights = FloatArray(FeatureVectorizer.TOTAL_FEATURES)
        var bias = 0f
        if (samples.isEmpty()) {
            return AdaptiveModelState(weights, bias, 0, userCorrectionCount, System.currentTimeMillis())
        }

        val posWeightSum = samples.filter { it.targetLabel >= 0.5f }.sumOf { it.sampleWeight.toDouble() }.toFloat()
        val negWeightSum = samples.filter { it.targetLabel < 0.5f }.sumOf { it.sampleWeight.toDouble() }.toFloat()
        val posBoost = if (posWeightSum > 0f && negWeightSum > posWeightSum) {
            (negWeightSum / posWeightSum).coerceIn(1f, 3.5f)
        } else {
            1f
        }

        val gradW = FloatArray(FeatureVectorizer.TOTAL_FEATURES)
        for (epoch in 0 until epochs) {
            val lr = learningRate * (1f - 0.5f * (epoch.toFloat() / epochs.toFloat()))
            gradW.fill(0f)
            var gradB = 0f
            var totalEffWeight = 0f

            for (s in samples) {
                var zAdapt = bias
                for (k in s.indices.indices) {
                    val idx = s.indices[k]
                    if (idx in weights.indices) {
                        zAdapt += weights[idx] * s.values[k]
                    }
                }
                zAdapt = zAdapt.coerceIn(-4f, 4f)
                val pHat = sigmoid(logit(s.baseScamProb) + zAdapt)
                val effW = s.sampleWeight * (if (s.targetLabel >= 0.5f) posBoost else 1f)
                val err = (pHat - s.targetLabel) * effW

                gradB += err * 0.25f
                for (k in s.indices.indices) {
                    val idx = s.indices[k]
                    if (idx in gradW.indices) {
                        gradW[idx] += err * s.values[k]
                    }
                }
                totalEffWeight += effW
            }

            if (totalEffWeight <= 0f) break
            val invN = 1f / totalEffWeight
            bias = (bias - lr * (gradB * invN + l2Penalty * 4f * bias)).coerceIn(-1.5f, 1.5f)
            for (i in weights.indices) {
                val g = gradW[i] * invN + l2Penalty * weights[i]
                weights[i] = (weights[i] - lr * g).coerceIn(-3f, 3f)
            }
        }

        return AdaptiveModelState(
            weights = weights,
            bias = bias,
            sampleCount = samples.size,
            userCorrectionCount = userCorrectionCount,
            lastTrainedAtMs = System.currentTimeMillis()
        )
    }

    private fun logit(p: Float): Float {
        val c = p.coerceIn(1e-4f, 1f - 1e-4f)
        return ln(c / (1f - c))
    }

    private fun sigmoid(x: Float): Float {
        val c = x.coerceIn(-20f, 20f)
        return 1f / (1f + exp(-c))
    }
}
