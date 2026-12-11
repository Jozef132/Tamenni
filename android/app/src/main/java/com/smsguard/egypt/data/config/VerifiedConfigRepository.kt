package com.smsguard.egypt.data.config

import android.content.Context
import com.smsguard.egypt.domain.model.VerifiedSendersConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Loads remotely-updatable verified_senders.json config (cached on disk, falling back to bundled asset).
 */
class VerifiedConfigRepository(private val context: Context) {
    private val json = Json { ignoreUnknownKeys = true }
    private val client = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .build()

    private val cacheFile = File(context.filesDir, "verified_senders_cache.json")

    @Volatile
    private var cachedConfig: VerifiedSendersConfig? = null

    fun getConfig(): VerifiedSendersConfig {
        cachedConfig?.let { return it }
        val loaded = loadFromDiskOrAsset()
        cachedConfig = loaded
        return loaded
    }

    private fun compareVersions(a: String, b: String): Int {
        val pa = a.split('.').map { it.toIntOrNull() ?: 0 }
        val pb = b.split('.').map { it.toIntOrNull() ?: 0 }
        val n = maxOf(pa.size, pb.size)
        for (i in 0 until n) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    private fun loadFromDiskOrAsset(): VerifiedSendersConfig {
        val assetText = context.assets.open("verified_senders.json").bufferedReader(Charsets.UTF_8).use {
            it.readText()
        }
        val assetConfig = json.decodeFromString<VerifiedSendersConfig>(assetText)
        if (cacheFile.exists()) {
            try {
                val diskConfig = json.decodeFromString<VerifiedSendersConfig>(cacheFile.readText(Charsets.UTF_8))
                if (compareVersions(diskConfig.configVersion, assetConfig.configVersion) > 0) {
                    return diskConfig
                }
                // Bundled APK asset is newer or same version; drop stale disk cache.
                cacheFile.delete()
            } catch (_: Exception) {
                cacheFile.delete()
            }
        }
        return assetConfig
    }

    suspend fun refreshFromBackend(baseUrl: String): Result<VerifiedSendersConfig> = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("${baseUrl.trimEnd('/')}/v1/config/verified-senders")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) error("HTTP ${resp.code}")
                val body = resp.body?.string() ?: error("Empty config body")
                val parsed = json.decodeFromString<VerifiedSendersConfig>(body)
                cacheFile.writeText(body, Charsets.UTF_8)
                cachedConfig = parsed
                parsed
            }
        }
    }
}
