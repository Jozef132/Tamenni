package com.smsguard.egypt

import com.smsguard.egypt.domain.ml.FeatureVectorizer
import com.smsguard.egypt.domain.model.VerifiedSendersConfig
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

@Serializable
private data class ParitySample(
    val sender: String,
    val body: String,
    @SerialName("in_contacts") val inContacts: Boolean,
    @SerialName("vector_head16") val vectorHead16: List<Float>,
    @SerialName("struct_tail16") val structTail16: List<Float>,
    @SerialName("l2_norm") val l2Norm: Float
)

class FeatureVectorizerParityTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun `kotlin feature vectorizer matches python vectorization across dialects and obfuscations`() {
        val cfgStream = javaClass.classLoader!!.getResourceAsStream("verified_senders.json")
        assertNotNull(cfgStream)
        val config = json.decodeFromString<VerifiedSendersConfig>(cfgStream!!.bufferedReader().readText())

        val parityStream = javaClass.classLoader!!.getResourceAsStream("parity_vectors.json")
        assertNotNull(parityStream)
        val samples = json.decodeFromString<List<ParitySample>>(parityStream!!.bufferedReader().readText())

        for ((idx, s) in samples.withIndex()) {
            val vec = FeatureVectorizer.vectorize(
                sender = s.sender,
                body = s.body,
                config = config,
                inContacts = s.inContacts
            )
            for (i in 0 until 16) {
                assertEquals(
                    "Sample $idx hash head[$i] mismatch",
                    s.vectorHead16[i],
                    vec[i],
                    1e-4f
                )
            }
            for (i in 0 until 16) {
                assertEquals(
                    "Sample $idx struct[$i] mismatch",
                    s.structTail16[i],
                    vec[FeatureVectorizer.N_HASH_BUCKETS + i],
                    1e-4f
                )
            }
        }
    }
}
