package com.smsguard.egypt.domain.ml

import android.content.res.AssetManager
import com.smsguard.egypt.domain.model.OnDevicePrediction
import org.tensorflow.lite.Interpreter
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel

interface ScamClassifierEngine {
    fun predict(features: FloatArray): OnDevicePrediction
}

/**
 * Loads assets/sms_scam_classifier.tflite and runs thread-safe on-device inference.
 */
class TfliteScamClassifier(assetManager: AssetManager, modelAssetName: String = "sms_scam_classifier.tflite") :
    ScamClassifierEngine, AutoCloseable {

    private val interpreter: Interpreter

    init {
        val buffer = loadModelFile(assetManager, modelAssetName)
        val options = Interpreter.Options().apply {
            setNumThreads(2)
        }
        interpreter = Interpreter(buffer, options)
    }

    private fun loadModelFile(assets: AssetManager, fileName: String): MappedByteBuffer {
        val fd = assets.openFd(fileName)
        FileInputStream(fd.fileDescriptor).use { input ->
            val channel = input.channel
            return channel.map(FileChannel.MapMode.READ_ONLY, fd.startOffset, fd.declaredLength)
        }
    }

    @Synchronized
    override fun predict(features: FloatArray): OnDevicePrediction {
        require(features.size == FeatureVectorizer.TOTAL_FEATURES) {
            "Expected ${FeatureVectorizer.TOTAL_FEATURES} features, got ${features.size}"
        }
        val inputBuffer = ByteBuffer.allocateDirect(features.size * 4).order(ByteOrder.nativeOrder())
        for (f in features) inputBuffer.putFloat(f)
        inputBuffer.rewind()

        val output = Array(1) { FloatArray(5) }
        interpreter.run(inputBuffer, output)
        val probs = output[0]
        return OnDevicePrediction(
            scamProbability = probs[0].coerceIn(0f, 1f),
            intentActionPressure = probs[1].coerceIn(0f, 1f),
            intentCredentialRequest = probs[2].coerceIn(0f, 1f),
            intentFinancialClaim = probs[3].coerceIn(0f, 1f),
            uncertainty = probs[4].coerceIn(0f, 1f)
        )
    }

    override fun close() {
        interpreter.close()
    }
}
