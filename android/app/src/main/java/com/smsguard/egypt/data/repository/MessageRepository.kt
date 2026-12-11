package com.smsguard.egypt.data.repository

import android.content.Context
import androidx.room.withTransaction
import com.smsguard.egypt.data.config.VerifiedConfigRepository
import com.smsguard.egypt.data.local.AdaptiveWeightsEntity
import com.smsguard.egypt.data.local.AnalyzedMessageEntity
import com.smsguard.egypt.data.local.AppSettingsPreferences
import com.smsguard.egypt.data.local.BlockedSenderEntity
import com.smsguard.egypt.data.local.LearnedPatternEntity
import com.smsguard.egypt.data.local.MessageSummaryRow
import com.smsguard.egypt.data.local.PendingTransactionEntity
import com.smsguard.egypt.data.local.ScamTypeCount
import com.smsguard.egypt.data.local.SenderFeedbackEntity
import com.smsguard.egypt.data.local.SmsGuardDatabase
import com.smsguard.egypt.data.local.ThresholdStateEntity
import com.smsguard.egypt.data.local.TrainingSampleEntity
import com.smsguard.egypt.data.remote.ApiGlobalWeightsResponse
import com.smsguard.egypt.data.remote.BackendApiClient
import com.smsguard.egypt.domain.extractor.EntityExtractor
import com.smsguard.egypt.domain.fusion.ThresholdTuner
import com.smsguard.egypt.domain.ml.AdaptiveModelState
import com.smsguard.egypt.domain.ml.CanonicalPatternHelper
import com.smsguard.egypt.domain.ml.OnlineAdaptiveTrainer
import com.smsguard.egypt.domain.ml.SparseTrainingSample
import com.smsguard.egypt.domain.model.CompleteAnalysisResult
import com.smsguard.egypt.domain.model.ExtractedEntities
import com.smsguard.egypt.domain.model.FusionExplanation
import com.smsguard.egypt.domain.model.LlmVerdictModel
import com.smsguard.egypt.domain.model.MessageSummaryItem
import com.smsguard.egypt.domain.model.OnDevicePrediction
import com.smsguard.egypt.domain.model.SignalResult
import com.smsguard.egypt.domain.model.SmsAnalysisInput
import com.smsguard.egypt.domain.model.UserThresholds
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.domain.pipeline.SmsAnalysisCoordinator
import com.smsguard.egypt.domain.reality.RealityCheckNavigator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue

data class SelfTrainProgress(
    val totalInbox: Int = 0,
    val processed: Int = 0,
    val stageLabelAr: String = ""
)

data class SelfTrainSummary(
    val totalCollected: Int,
    val newlyAdded: Int,
    val totalTrainingSamples: Int,
    val userCorrections: Int,
    val updatedSavedVerdicts: Int,
    val globalModelVersion: Int
)

class MessageRepository(
    private val appContext: Context,
    private val db: SmsGuardDatabase,
    private val prefs: AppSettingsPreferences,
    private val configRepo: VerifiedConfigRepository,
    private val coordinator: SmsAnalysisCoordinator,
    private val apiClient: BackendApiClient
) {
    private val json = Json { ignoreUnknownKeys = true }

    @Volatile
    private var cachedEffectiveState: AdaptiveModelState? = null

    private data class CachedPatternEntry(
        val entity: LearnedPatternEntity,
        val llm: LlmVerdictModel,
        val tokens: Set<String>
    )

    private val patternsInitLock = Mutex()
    @Volatile
    private var patternsLoaded = false
    @Volatile
    private var manualCheckInProgress = false
    private val inMemoryPatterns = ConcurrentHashMap<String, CachedPatternEntry>()
    private val pendingPatternHits = ConcurrentLinkedQueue<String>()

    fun observeMessageSummaries(): Flow<List<MessageSummaryItem>> =
        db.messageDao().observeTableSignature()
            .distinctUntilChanged()
            .map {
                withContext(Dispatchers.Default) {
                    val out = ArrayList<MessageSummaryItem>()
                    val pageSize = 250
                    var offset = 0
                    while (true) {
                        val page = withContext(Dispatchers.IO) {
                            db.messageDao().getSummaryPage(limit = pageSize, offset = offset)
                        }
                        if (page.isEmpty()) break
                        for (row in page) {
                            out.add(summaryRowToDomain(row))
                        }
                        if (page.size < pageSize) break
                        offset += pageSize
                    }
                    out
                }
            }

    private suspend fun loadAllAnalyzedEntitiesPaged(): List<AnalyzedMessageEntity> {
        val out = ArrayList<AnalyzedMessageEntity>()
        val pageSize = 250
        var offset = 0
        while (true) {
            val page = withContext(Dispatchers.IO) {
                db.messageDao().getPageOnce(limit = pageSize, offset = offset)
            }
            if (page.isEmpty()) break
            out.addAll(page)
            if (page.size < pageSize) break
            offset += pageSize
        }
        return out
    }

    fun observeMessageById(id: Long): Flow<CompleteAnalysisResult?> =
        db.messageDao().observeById(id).map { it?.let(::entityToDomain) }

    fun observeTotalCount(): Flow<Int> = db.messageDao().observeTotalCount()
    fun observeScamCount(): Flow<Int> = db.messageDao().observeScamCount()
    fun observeSuspiciousCount(): Flow<Int> = db.messageDao().observeSuspiciousCount()
    fun observeScamTypeBreakdown(): Flow<List<ScamTypeCount>> = db.messageDao().observeScamTypeBreakdown()
    fun observeAllCategoryBreakdown(): Flow<List<ScamTypeCount>> = db.messageDao().observeAllCategoryBreakdown()
    fun observeBlockedSenders(): Flow<List<BlockedSenderEntity>> = db.blockedSenderDao().observeAll()
    fun observeTrainingSampleCount(): Flow<Int> = db.trainingSampleDao().observeSampleCount()
    fun observeLearnedPatternCount(): Flow<Int> = db.learnedPatternDao().observeCount()
    fun observeAdaptiveState(): Flow<AdaptiveWeightsEntity?> = db.adaptiveWeightsDao().observeState(1)
    fun observeGlobalState(): Flow<AdaptiveWeightsEntity?> = db.adaptiveWeightsDao().observeState(2)

    private suspend fun ensurePatternsLoaded() {
        if (patternsLoaded) return
        patternsInitLock.withLock {
            if (patternsLoaded) return
            val rows = withContext(Dispatchers.IO) { db.learnedPatternDao().getAll() }
            for (row in rows) {
                buildCachedEntry(row)?.let { entry ->
                    inMemoryPatterns[row.patternHash] = entry
                }
            }
            patternsLoaded = true
        }
    }

    internal fun lookupLocalPattern(
        senderBucket: String,
        canonicalText: String,
        minSim: Float = 0.86f
    ): Pair<LlmVerdictModel, Float>? {
        if (canonicalText.isBlank() || inMemoryPatterns.isEmpty()) return null
        val exactHash = CanonicalPatternHelper.patternHash(senderBucket, canonicalText)
        inMemoryPatterns[exactHash]?.let { hit ->
            pendingPatternHits.add(exactHash)
            return hit.llm.copy(cacheSimilarity = 1.0f) to 1.0f
        }
        val queryTokens = CanonicalPatternHelper.tokenizeForSimilarity(canonicalText)
        if (queryTokens.size < 3) return null
        var bestEntry: CachedPatternEntry? = null
        var bestSim = 0f
        for (entry in inMemoryPatterns.values) {
            if (entry.entity.senderBucket != senderBucket) continue
            val sim = CanonicalPatternHelper.jaccardSimilarity(queryTokens, entry.tokens)
            if (sim >= minSim && sim > bestSim) {
                bestSim = sim
                bestEntry = entry
            }
        }
        val winner = bestEntry ?: return null
        pendingPatternHits.add(winner.entity.patternHash)
        return winner.llm.copy(cacheSimilarity = bestSim) to bestSim
    }

    private fun buildCachedEntry(row: LearnedPatternEntity): CachedPatternEntry? {
        if (row.canonicalPattern.isBlank()) return null
        val reasons = runCatching { json.decodeFromString<List<String>>(row.reasonsJson) }.getOrDefault(emptyList())
        val whatToVerify = runCatching { json.decodeFromString<List<String>>(row.whatToVerifyJson) }.getOrDefault(emptyList())
        val llm = LlmVerdictModel(
            verdict = row.verdict,
            riskScore = row.riskScore,
            confidence = row.confidence,
            scamType = row.scamType,
            reasons = reasons,
            whatToVerify = whatToVerify,
            recommendedAction = row.recommendedActionAr,
            usedFallback = false,
            fromPatternCache = true
        )
        return CachedPatternEntry(
            entity = row,
            llm = llm,
            tokens = CanonicalPatternHelper.tokenizeForSimilarity(row.canonicalPattern)
        )
    }

    private fun buildLearnedPatternEntity(
        senderBucket: String,
        canonicalPattern: String,
        llm: LlmVerdictModel,
        source: String
    ): LearnedPatternEntity? {
        if (canonicalPattern.isBlank() || senderBucket.isBlank() || llm.usedFallback) return null
        if (llm.verdict == "unsure" && source != "user_confirmed") return null
        val hash = CanonicalPatternHelper.patternHash(senderBucket, canonicalPattern)
        return LearnedPatternEntity(
            patternHash = hash,
            senderBucket = senderBucket,
            canonicalPattern = canonicalPattern,
            verdict = llm.verdict,
            riskScore = llm.riskScore.coerceIn(3, 99),
            confidence = llm.confidence.coerceIn(0f, 1f),
            scamType = llm.scamType,
            reasonsJson = json.encodeToString(llm.reasons.take(5)),
            whatToVerifyJson = json.encodeToString(llm.whatToVerify.take(4)),
            recommendedActionAr = llm.recommendedAction,
            source = source,
            hitCount = 1,
            updatedAtMs = System.currentTimeMillis()
        )
    }

    private fun shouldReplacePattern(existing: LearnedPatternEntity?, newSource: String): Boolean {
        if (existing == null) return true
        if (existing.source == "user_confirmed" && newSource != "user_confirmed") return false
        return true
    }

    private suspend fun flushPendingPatternHits() {
        if (pendingPatternHits.isEmpty()) return
        val hashes = ArrayList<String>()
        while (true) {
            val h = pendingPatternHits.poll() ?: break
            hashes.add(h)
        }
        if (hashes.isEmpty()) return
        val now = System.currentTimeMillis()
        withContext(Dispatchers.IO) {
            db.withTransaction {
                for (h in hashes.distinct()) {
                    db.learnedPatternDao().incrementHit(h, now)
                }
            }
        }
    }

    suspend fun hasActiveExpectedTransaction(): Boolean = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        db.pendingTransactionDao().purgeExpired(now)
        db.pendingTransactionDao().hasActivePendingTransaction(now)
    }

    suspend fun logExpectedTransaction(noteAr: String = "تحويل متوقع", durationMinutes: Int = 60) {
        withContext(Dispatchers.IO) {
            val now = System.currentTimeMillis()
            db.pendingTransactionDao().insert(
                PendingTransactionEntity(
                    noteAr = noteAr,
                    createdAtMs = now,
                    expiresAtMs = now + durationMinutes * 60_000L
                )
            )
        }
    }

    suspend fun syncGlobalWeightsFromServer(): AdaptiveModelState? = withContext(Dispatchers.IO) {
        val snap = prefs.snapshot()
        if (!snap.consentGranted || !snap.cloudAnalysisEnabled || snap.offlineOnlyMode || !snap.collectiveLearningEnabled) {
            return@withContext loadEffectiveAdaptiveState()
        }
        val remote = apiClient.fetchGlobalModelWeights() ?: return@withContext loadEffectiveAdaptiveState()
        saveGlobalWeightsEntity(remote)
        loadEffectiveAdaptiveState()
    }

    suspend fun analyzeAndSave(
        sender: String,
        body: String,
        timestampMs: Long = System.currentTimeMillis(),
        forceDeepCloudCheck: Boolean = false,
        skipIfDuplicate: Boolean = false,
        allowCloud: Boolean = true,
        existingRowId: Long = 0L,
        skipBackgroundRetrain: Boolean = false,
        bypassPatternCache: Boolean = false,
        prioritizeOverBackground: Boolean = false
    ): CompleteAnalysisResult = withContext(Dispatchers.Default) {
        if (prioritizeOverBackground) manualCheckInProgress = true
        try {
            if (skipIfDuplicate) {
                db.messageDao().getDuplicate(sender, timestampMs)?.let { existing ->
                    return@withContext entityToDomain(existing)
                }
            }

            ensurePatternsLoaded()
            val snap = prefs.snapshot()
            val normSender = normalizeSenderKey(sender)
            val inContacts = ContactsAndInboxReader.isSenderInContacts(appContext, sender)
            val priorCount = db.messageDao().countBySender(sender)
            val feedback = db.senderFeedbackDao().getBySender(normSender)
            val isBlocked = db.blockedSenderDao().isBlocked(normSender)
            val expectedTx = hasActiveExpectedTransaction()
            val thresholdState = db.thresholdStateDao().getState() ?: ThresholdStateEntity()
            val effectiveAdaptive = loadEffectiveAdaptiveState()

            val input = SmsAnalysisInput(
                sender = sender,
                body = body,
                timestampMs = timestampMs,
                inContacts = inContacts,
                priorMessageCount = priorCount,
                userPhone = snap.userPhoneNumber.ifBlank { null },
                userExpectedTransaction = expectedTx,
                localFeedbackOffset = feedback?.offsetScore ?: 0f,
                isSenderLocallyBlocked = isBlocked
            )

            val artifacts = coordinator.analyzeWithArtifacts(
                input = input,
                config = configRepo.getConfig(),
                thresholds = UserThresholds(
                    scamCutoff = thresholdState.scamCutoff,
                    suspiciousCutoff = thresholdState.suspiciousCutoff,
                    unsureBandLow = thresholdState.unsureBandLow
                ),
                cloudGateway = if (allowCloud) apiClient else null,
                cloudConsentGranted = allowCloud && snap.consentGranted && snap.cloudAnalysisEnabled,
                offlineOnlyMode = snap.offlineOnlyMode || !allowCloud,
                forceDeepCloudCheck = forceDeepCloudCheck,
                alwaysAnalyzeWithAi = snap.alwaysAnalyzeWithAi,
                adaptiveState = effectiveAdaptive,
                localPatternLookup = ::lookupLocalPattern,
                bypassPatternCache = bypassPatternCache
            )

            val result = artifacts.result
            val entityToSave = domainToEntity(result).copy(id = existingRowId)
            val rowId = db.messageDao().insert(entityToSave)
            val saved = result.copy(id = if (existingRowId > 0L) existingRowId else rowId)

            if (!artifacts.usedLocalPatternCache) {
                artifacts.llmVerdict?.let { llm ->
                    val patSrc = if (llm.fromPatternCache) "backend_cache" else "internlm"
                    buildLearnedPatternEntity(
                        senderBucket = artifacts.patternSenderBucket,
                        canonicalPattern = artifacts.canonicalPattern,
                        llm = llm,
                        source = patSrc
                    )?.let { patEntity ->
                        val existing = inMemoryPatterns[patEntity.patternHash]?.entity
                            ?: db.learnedPatternDao().getByHash(patEntity.patternHash)
                        if (shouldReplacePattern(existing, patSrc)) {
                            db.learnedPatternDao().upsert(patEntity)
                            buildCachedEntry(patEntity)?.let { inMemoryPatterns[patEntity.patternHash] = it }
                        }
                    }
                }
            }
            flushPendingPatternHits()

            buildAutoSample(saved, artifacts.features, artifacts.baseScamProb)?.let { sample ->
                val existingSample = db.trainingSampleDao().getByKey(sample.messageKey)
                if (existingSample?.labelSource != "user_confirmed") {
                    db.trainingSampleDao().upsert(sample)
                }
            }

            if (!skipBackgroundRetrain &&
                result.fusionExplanation.usedCloudLlm &&
                !artifacts.usedLocalPatternCache &&
                snap.collectiveLearningEnabled &&
                !snap.offlineOnlyMode
            ) {
                retrainAndPushFederatedQuietly()
            }

            saved
        } finally {
            if (prioritizeOverBackground) manualCheckInProgress = false
        }
    }

    /**
     * Zero-lag batch collector & self-training pipeline:
     * 1. Syncs latest collective global weights from backend (what ALL users taught).
     * 2. Pre-loads contacts & existing keys ONCE (O(1) lookups).
     * 3. Analyzes all inbox SMS on Dispatchers.Default in smooth chunks, committing in ONE Room transaction.
     * 4. Trains local SGD residual layer on Dispatchers.Default and pushes clipped FedAvg delta to backend.
     * 5. Re-evaluates stored messages in ONE Room transaction (zero UI freeze).
     */
    suspend fun collectAllInboxAndSelfTrain(
        limit: Int = 5000,
        onProgress: (SelfTrainProgress) -> Unit
    ): SelfTrainSummary = withContext(Dispatchers.Default) {
        onProgress(SelfTrainProgress(0, 0, "جاري مزامنة الذكاء الجماعي من الخادم..."))
        syncGlobalWeightsFromServer()
        ensurePatternsLoaded()

        val items = ContactsAndInboxReader.readRecentInboxSms(appContext, limit)
        val total = items.size
        if (total == 0) {
            prefs.setInboxScanPrompted(true)
            val st = loadEffectiveAdaptiveState()
            return@withContext SelfTrainSummary(0, 0, st?.sampleCount ?: 0, st?.userCorrectionCount ?: 0, 0, st?.modelVersion ?: 1)
        }

        onProgress(SelfTrainProgress(total, 0, "جاري تجميع $total رسالة بسرعة في الخلفية..."))

        val contactPhones = ContactsAndInboxReader.loadNormalizedContactPhoneSet(appContext)
        val existingKeys = db.messageDao().getAllKeysOnce().toHashSet()
        val userConfirmedSampleKeys = db.trainingSampleDao().getUserConfirmedKeys().toHashSet()
        val thresholdState = db.thresholdStateDao().getState() ?: ThresholdStateEntity()
        val thresholds = UserThresholds(thresholdState.scamCutoff, thresholdState.suspiciousCutoff, thresholdState.unsureBandLow)
        val config = configRepo.getConfig()
        val snap = prefs.snapshot()
        val userPhone = snap.userPhoneNumber.ifBlank { null }
        val adaptive = loadEffectiveAdaptiveState()

        val newMessageEntities = ArrayList<AnalyzedMessageEntity>(total)
        val newTrainingSamples = ArrayList<TrainingSampleEntity>(total)
        val senderCounts = HashMap<String, Int>()
        for (item in items) {
            senderCounts[item.sender] = (senderCounts[item.sender] ?: 0) + 1
        }

        for ((idx, item) in items.withIndex()) {
            val dupKey = "${item.sender}|${item.timestampMs}"
            val isNew = dupKey !in existingKeys
            val inContacts = ContactsAndInboxReader.isSenderInContactsSet(item.sender, contactPhones)

            val artifacts = coordinator.analyzeWithArtifacts(
                input = SmsAnalysisInput(
                    sender = item.sender,
                    body = item.body,
                    timestampMs = item.timestampMs,
                    inContacts = inContacts,
                    priorMessageCount = senderCounts[item.sender] ?: 0,
                    userPhone = userPhone,
                    userExpectedTransaction = false
                ),
                config = config,
                thresholds = thresholds,
                cloudGateway = null, // Fast local batch pass — never stalls UI on network
                cloudConsentGranted = false,
                offlineOnlyMode = true,
                adaptiveState = adaptive,
                localPatternLookup = ::lookupLocalPattern
            )

            if (isNew) {
                newMessageEntities.add(domainToEntity(artifacts.result))
                existingKeys.add(dupKey)
            }

            buildAutoSample(artifacts.result, artifacts.features, artifacts.baseScamProb)?.let { sample ->
                if (sample.messageKey !in userConfirmedSampleKeys) {
                    newTrainingSamples.add(sample)
                }
            }

            if ((idx + 1) % 25 == 0) {
                yield() // Keep UI thread 100% smooth
                onProgress(SelfTrainProgress(total, idx + 1, "جاري تحليل وتجهيز (${idx + 1} / $total)..."))
            }
        }

        // Single atomic Room transaction -> triggers Compose observation ONLY ONCE (zero lag!)
        db.withTransaction {
            if (newMessageEntities.isNotEmpty()) {
                db.messageDao().insertAll(newMessageEntities)
            }
            if (newTrainingSamples.isNotEmpty()) {
                db.trainingSampleDao().upsertAll(newTrainingSamples)
            }
        }
        flushPendingPatternHits()

        prefs.setInboxScanPrompted(true)
        onProgress(SelfTrainProgress(total, total, "جاري التدريب الذاتي ومشاركة الخبرة المجمعة..."))

        val localTrained = retrainLocalAdaptiveModel()
        val globalVersion = pushFederatedAndRefreshGlobal(localTrained)
        val updatedCount = reanalyzeAllStoredLocallyBatch()

        SelfTrainSummary(
            totalCollected = total,
            newlyAdded = newMessageEntities.size,
            totalTrainingSamples = localTrained.sampleCount,
            userCorrections = localTrained.userCorrectionCount,
            updatedSavedVerdicts = updatedCount,
            globalModelVersion = globalVersion
        )
    }

    /**
     * Non-blocking background InternLM + local fusion pass across ALL stored messages
     * that haven't been checked by InternLM yet (never freezes UI scrolling).
     */
    suspend fun analyzeAllPendingWithInternLm(
        onProgress: (SelfTrainProgress) -> Unit = {}
    ): Int = withContext(Dispatchers.IO) {
        val snap = prefs.snapshot()
        if (!snap.consentGranted || !snap.cloudAnalysisEnabled || snap.offlineOnlyMode) return@withContext 0

        val (serverAlive, _) = apiClient.testHealth()
        if (!serverAlive) return@withContext 0

        ensurePatternsLoaded()
        val allRows = loadAllAnalyzedEntitiesPaged()
        val pending = allRows.filter { row ->
            val expl = runCatching { json.decodeFromString<FusionExplanation>(row.fusionExplanationJson) }.getOrNull()
            expl == null || !expl.usedCloudLlm
        }
        if (pending.isEmpty()) return@withContext 0

        val contactPhones = ContactsAndInboxReader.loadNormalizedContactPhoneSet(appContext)
        val thresholdState = db.thresholdStateDao().getState() ?: ThresholdStateEntity()
        val thresholds = UserThresholds(thresholdState.scamCutoff, thresholdState.suspiciousCutoff, thresholdState.unsureBandLow)
        val config = configRepo.getConfig()
        val userPhone = snap.userPhoneNumber.ifBlank { null }
        val adaptive = loadEffectiveAdaptiveState()
        val sem = Semaphore(3)
        var completed = 0
        val total = pending.size

        for (chunk in pending.chunked(8)) {
            val updatedEntities = ArrayList<AnalyzedMessageEntity>(chunk.size)
            val newSamples = ArrayList<TrainingSampleEntity>(chunk.size)
            val newPatterns = ArrayList<LearnedPatternEntity>(chunk.size)

            coroutineScope {
                chunk.map { row ->
                    async {
                        while (manualCheckInProgress) delay(250)
                        sem.withPermit {
                            while (manualCheckInProgress) delay(250)
                            val inContacts = ContactsAndInboxReader.isSenderInContactsSet(row.sender, contactPhones)
                            val artifacts = coordinator.analyzeWithArtifacts(
                                input = SmsAnalysisInput(
                                    sender = row.sender,
                                    body = row.rawBody,
                                    timestampMs = row.timestampMs,
                                    inContacts = inContacts,
                                    priorMessageCount = 1,
                                    userPhone = userPhone,
                                    userExpectedTransaction = false
                                ),
                                config = config,
                                thresholds = thresholds,
                                cloudGateway = apiClient,
                                cloudConsentGranted = true,
                                offlineOnlyMode = false,
                                forceDeepCloudCheck = true,
                                alwaysAnalyzeWithAi = true,
                                adaptiveState = adaptive,
                                localPatternLookup = ::lookupLocalPattern
                            )
                            val res = artifacts.result
                            if (res.fusionExplanation.usedCloudLlm) {
                                var patEntityToSave: LearnedPatternEntity? = null
                                if (!artifacts.usedLocalPatternCache) {
                                    artifacts.llmVerdict?.let { llm ->
                                        val patSrc = if (llm.fromPatternCache) "backend_cache" else "internlm"
                                        buildLearnedPatternEntity(
                                            senderBucket = artifacts.patternSenderBucket,
                                            canonicalPattern = artifacts.canonicalPattern,
                                            llm = llm,
                                            source = patSrc
                                        )?.let { pat ->
                                            val existing = inMemoryPatterns[pat.patternHash]?.entity
                                            if (shouldReplacePattern(existing, patSrc)) {
                                                buildCachedEntry(pat)?.let { inMemoryPatterns[pat.patternHash] = it }
                                                patEntityToSave = pat
                                            }
                                        }
                                    }
                                }
                                synchronized(updatedEntities) {
                                    updatedEntities.add(
                                        domainToEntity(res).copy(
                                            id = row.id,
                                            userFeedback = row.userFeedback
                                        )
                                    )
                                    buildAutoSample(res, artifacts.features, artifacts.baseScamProb)?.let { s ->
                                        newSamples.add(s)
                                    }
                                    patEntityToSave?.let { newPatterns.add(it) }
                                }
                            }
                        }
                    }
                }.awaitAll()
            }

            if (updatedEntities.isNotEmpty() || newPatterns.isNotEmpty()) {
                val userKeys = db.trainingSampleDao().getUserConfirmedKeys().toHashSet()
                val filteredSamples = newSamples.filter { it.messageKey !in userKeys }
                db.withTransaction {
                    if (updatedEntities.isNotEmpty()) {
                        db.messageDao().insertAll(updatedEntities)
                    }
                    if (filteredSamples.isNotEmpty()) {
                        db.trainingSampleDao().upsertAll(filteredSamples)
                    }
                    if (newPatterns.isNotEmpty()) {
                        db.learnedPatternDao().upsertAll(newPatterns)
                    }
                }
            }
            flushPendingPatternHits()
            completed += chunk.size
            onProgress(SelfTrainProgress(total, completed, "جاري فحص كل الرسائل بـ InternLM ($completed / $total)..."))
            yield()
        }

        retrainAndPushFederatedQuietly()
        completed
    }

    suspend fun retrainLocalAdaptiveModel(): AdaptiveModelState = withContext(Dispatchers.Default) {
        val entities = db.trainingSampleDao().getAll()
        val samples = entities.mapNotNull { e ->
            runCatching {
                val indices = OnlineAdaptiveTrainer.unpackSparseIndices(e.indicesJson)
                val values = OnlineAdaptiveTrainer.unpackSparseValues(e.valuesJson, indices.size)
                SparseTrainingSample(
                    indices = indices,
                    values = values,
                    baseScamProb = e.baseScamProb,
                    targetLabel = e.targetLabel,
                    sampleWeight = e.sampleWeight
                )
            }.getOrNull()
        }
        val userCorr = db.trainingSampleDao().countUserConfirmed()
        val newState = OnlineAdaptiveTrainer.train(samples, userCorrectionCount = userCorr)
        db.adaptiveWeightsDao().saveState(
            AdaptiveWeightsEntity(
                id = 1,
                weightsJson = OnlineAdaptiveTrainer.packFloatArray(newState.weights),
                bias = newState.bias,
                sampleCount = newState.sampleCount,
                userCorrectionCount = newState.userCorrectionCount,
                lastTrainedAtMs = newState.lastTrainedAtMs
            )
        )
        cachedEffectiveState = null
        loadEffectiveAdaptiveState()
        newState
    }

    suspend fun reanalyzeAllStoredLocallyBatch(): Int = withContext(Dispatchers.Default) {
        val allSaved = loadAllAnalyzedEntitiesPaged()
        if (allSaved.isEmpty()) return@withContext 0

        ensurePatternsLoaded()
        val contactPhones = ContactsAndInboxReader.loadNormalizedContactPhoneSet(appContext)
        val thresholdState = db.thresholdStateDao().getState() ?: ThresholdStateEntity()
        val thresholds = UserThresholds(thresholdState.scamCutoff, thresholdState.suspiciousCutoff, thresholdState.unsureBandLow)
        val config = configRepo.getConfig()
        val snap = prefs.snapshot()
        val userPhone = snap.userPhoneNumber.ifBlank { null }
        val adaptive = loadEffectiveAdaptiveState()

        val updatedEntities = ArrayList<AnalyzedMessageEntity>(allSaved.size)
        var changedCount = 0

        for ((idx, row) in allSaved.withIndex()) {
            val inContacts = ContactsAndInboxReader.isSenderInContactsSet(row.sender, contactPhones)
            val res = coordinator.analyze(
                input = SmsAnalysisInput(
                    sender = row.sender,
                    body = row.rawBody,
                    timestampMs = row.timestampMs,
                    inContacts = inContacts,
                    priorMessageCount = 1,
                    userPhone = userPhone,
                    userExpectedTransaction = false
                ),
                config = config,
                thresholds = thresholds,
                cloudGateway = null,
                cloudConsentGranted = false,
                offlineOnlyMode = true,
                adaptiveState = adaptive,
                localPatternLookup = ::lookupLocalPattern
            )
            val newEntity = domainToEntity(res).copy(
                id = row.id,
                userFeedback = row.userFeedback
            )
            val verdictOrScoreShifted = newEntity.verdict != row.verdict ||
                kotlin.math.abs(newEntity.riskScore - row.riskScore) >= 3
            val categoryRefined = newEntity.scamType != row.scamType
            if (verdictOrScoreShifted) {
                changedCount++
                updatedEntities.add(newEntity)
            } else if (categoryRefined) {
                // Keep prior cloud-explained flag while refreshing category, headline, reasons, verify steps & action.
                changedCount++
                updatedEntities.add(
                    row.copy(
                        scamType = newEntity.scamType,
                        headlineReasonAr = newEntity.headlineReasonAr,
                        reasonsJson = newEntity.reasonsJson,
                        whatToVerifyJson = newEntity.whatToVerifyJson,
                        recommendedActionAr = newEntity.recommendedActionAr,
                        signalsJson = newEntity.signalsJson
                    )
                )
            }
            if ((idx + 1) % 30 == 0) yield()
        }

        if (updatedEntities.isNotEmpty()) {
            db.withTransaction {
                db.messageDao().insertAll(updatedEntities)
            }
        }
        changedCount
    }

    suspend fun submitUserFeedback(messageId: Long, feedbackIsScam: Boolean): Boolean =
        withContext(Dispatchers.Default) {
            val entity = db.messageDao().getById(messageId) ?: return@withContext false
            val label = if (feedbackIsScam) "scam" else "legit"
            db.messageDao().updateFeedback(messageId, label)

            val normSender = normalizeSenderKey(entity.sender)
            val prev = db.senderFeedbackDao().getBySender(normSender)
            val legitC = (prev?.legitCount ?: 0) + if (!feedbackIsScam) 1 else 0
            val scamC = (prev?.scamCount ?: 0) + if (feedbackIsScam) 1 else 0
            val newOffset = ((scamC * 22f) - (legitC * 16f)).coerceIn(-30f, 45f)
            db.senderFeedbackDao().upsert(
                SenderFeedbackEntity(
                    normalizedSender = normSender,
                    legitCount = legitC,
                    scamCount = scamC,
                    offsetScore = newOffset
                )
            )

            // Record strong 2.5x training example, retrain on Dispatchers.Default, and share clipped FedAvg delta!
            val snap = prefs.snapshot()
            val inContacts = ContactsAndInboxReader.isSenderInContacts(appContext, entity.sender)
            val config = configRepo.getConfig()
            val artifacts = coordinator.analyzeWithArtifacts(
                input = SmsAnalysisInput(
                    sender = entity.sender,
                    body = entity.rawBody,
                    timestampMs = entity.timestampMs,
                    inContacts = inContacts,
                    userPhone = snap.userPhoneNumber.ifBlank { null }
                ),
                config = config,
                thresholds = UserThresholds(),
                cloudGateway = null,
                cloudConsentGranted = false,
                offlineOnlyMode = true
            )
            val key = sha256Hex("${entity.sender.trim().lowercase()}|${entity.rawBody.trim()}")
            val sparse = OnlineAdaptiveTrainer.toSparseSample(
                features = artifacts.features,
                baseScamProb = artifacts.baseScamProb,
                targetLabel = if (feedbackIsScam) 1.0f else 0.0f,
                sampleWeight = 2.5f
            )
            db.trainingSampleDao().upsert(
                TrainingSampleEntity(
                    messageKey = key,
                    indicesJson = OnlineAdaptiveTrainer.packSparseIndices(sparse.indices),
                    valuesJson = OnlineAdaptiveTrainer.packSparseValues(sparse.values),
                    baseScamProb = sparse.baseScamProb,
                    targetLabel = sparse.targetLabel,
                    sampleWeight = sparse.sampleWeight,
                    labelSource = "user_confirmed"
                )
            )

            val trained = retrainLocalAdaptiveModel()
            pushFederatedAndRefreshGlobal(trained)

            val feedbackReasons = if (feedbackIsScam) {
                listOf("أكد المستخدم أن هذا النمط احتيال / نصب") +
                    artifacts.result.reasonsAr.filter { it.isNotBlank() }.take(3)
            } else {
                listOf("أكد المستخدم أن هذا النمط رسمي وسليم") +
                    artifacts.result.reasonsAr.filter { it.isNotBlank() }.take(2)
            }
            val confirmedLlm = LlmVerdictModel(
                verdict = if (feedbackIsScam) "scam" else "safe",
                riskScore = if (feedbackIsScam) 92 else 10,
                confidence = if (feedbackIsScam) 0.96f else 0.95f,
                scamType = entity.scamType,
                reasons = feedbackReasons.distinct().take(5),
                whatToVerify = artifacts.result.whatToVerifyAr.take(4),
                recommendedAction = artifacts.result.recommendedActionAr,
                usedFallback = false
            )
            ensurePatternsLoaded()
            buildLearnedPatternEntity(
                senderBucket = artifacts.patternSenderBucket,
                canonicalPattern = artifacts.canonicalPattern,
                llm = confirmedLlm,
                source = "user_confirmed"
            )?.let { pat ->
                db.learnedPatternDao().upsert(pat)
                buildCachedEntry(pat)?.let { inMemoryPatterns[pat.patternHash] = it }
            }

            val curTh = db.thresholdStateDao().getState() ?: ThresholdStateEntity()
            val tuned = ThresholdTuner.tune(
                current = UserThresholds(curTh.scamCutoff, curTh.suspiciousCutoff, curTh.unsureBandLow),
                predictedScore = entity.riskScore,
                feedbackIsScam = feedbackIsScam
            )
            db.thresholdStateDao().saveState(
                ThresholdStateEntity(1, tuned.scamCutoff, tuned.suspiciousCutoff, tuned.unsureBandLow)
            )

            // Re-evaluate this message cleanly so UI reflects updated score right away
            analyzeAndSave(
                sender = entity.sender,
                body = entity.rawBody,
                timestampMs = entity.timestampMs,
                forceDeepCloudCheck = false,
                skipIfDuplicate = false,
                allowCloud = false,
                existingRowId = entity.id
            )
            db.messageDao().updateFeedback(entity.id, label)

            if (snap.consentGranted && snap.cloudAnalysisEnabled && !snap.offlineOnlyMode) {
                val parsedEntities = json.decodeFromString<ExtractedEntities>(entity.entitiesJson)
                apiClient.submitCommunityReport(
                    sender = entity.sender,
                    urls = parsedEntities.urls,
                    isScam = feedbackIsScam,
                    scamType = entity.scamType
                )
                apiClient.submitPatternFeedback(
                    sanitizedMessage = artifacts.result.sanitizedBody,
                    senderType = parsedEntities.senderType.apiValue,
                    matchedBrandId = artifacts.matchedBrandId,
                    urls = parsedEntities.urls,
                    isScam = feedbackIsScam,
                    scamType = entity.scamType,
                    reasonsAr = feedbackReasons.distinct().take(5)
                )
            }
            true
        }

    suspend fun reportScamToCommunity(messageId: Long): Boolean = submitUserFeedback(messageId, true)

    suspend fun blockSender(sender: String) = withContext(Dispatchers.IO) {
        db.blockedSenderDao().block(
            BlockedSenderEntity(
                normalizedSender = normalizeSenderKey(sender),
                displaySender = sender
            )
        )
    }

    suspend fun unblockSender(normalizedSender: String) = withContext(Dispatchers.IO) {
        db.blockedSenderDao().unblock(normalizedSender)
    }

    suspend fun wipeAllLocalData() = withContext(Dispatchers.IO) {
        db.messageDao().deleteAll()
        db.senderFeedbackDao().deleteAll()
        db.blockedSenderDao().deleteAll()
        db.pendingTransactionDao().deleteAll()
        db.trainingSampleDao().deleteAll()
        db.adaptiveWeightsDao().deleteAll()
        db.learnedPatternDao().deleteAll()
        inMemoryPatterns.clear()
        pendingPatternHits.clear()
        patternsLoaded = false
        cachedEffectiveState = null
    }

    private suspend fun retrainAndPushFederatedQuietly() {
        val local = retrainLocalAdaptiveModel()
        pushFederatedAndRefreshGlobal(local)
    }

    private suspend fun pushFederatedAndRefreshGlobal(local: AdaptiveModelState): Int {
        val snap = prefs.snapshot()
        if (!snap.consentGranted || !snap.cloudAnalysisEnabled || snap.offlineOnlyMode || !snap.collectiveLearningEnabled) {
            return loadGlobalState()?.modelVersion ?: 1
        }
        if (local.sampleCount <= 0) return loadGlobalState()?.modelVersion ?: 1

        val clippedWeights = OnlineAdaptiveTrainer.clipDelta(local.weights)
        val updatedGlobal = apiClient.pushFederatedUpdate(
            sampleCount = local.sampleCount,
            userCorrections = local.userCorrectionCount,
            deltaBias = local.bias.coerceIn(-0.8f, 0.8f),
            deltaWeights = clippedWeights
        )
        if (updatedGlobal != null) {
            saveGlobalWeightsEntity(updatedGlobal)
            cachedEffectiveState = null
            loadEffectiveAdaptiveState()
            return updatedGlobal.modelVersion
        }
        return loadGlobalState()?.modelVersion ?: 1
    }

    private suspend fun saveGlobalWeightsEntity(remote: ApiGlobalWeightsResponse) {
        val arr = FloatArray(remote.weights.size) { i -> remote.weights[i] }
        db.adaptiveWeightsDao().saveState(
            AdaptiveWeightsEntity(
                id = 2, // Row 2 = Shared Global Collective Model across all users
                weightsJson = OnlineAdaptiveTrainer.packFloatArray(arr),
                bias = remote.bias,
                sampleCount = remote.totalSamples,
                userCorrectionCount = remote.totalContributors,
                lastTrainedAtMs = System.currentTimeMillis()
            )
        )
        cachedEffectiveState = null
    }

    private suspend fun loadLocalState(): AdaptiveModelState? {
        val row = db.adaptiveWeightsDao().getState(1) ?: return null
        return runCatching {
            AdaptiveModelState(
                weights = OnlineAdaptiveTrainer.unpackFloatArray(row.weightsJson),
                bias = row.bias,
                sampleCount = row.sampleCount,
                userCorrectionCount = row.userCorrectionCount,
                lastTrainedAtMs = row.lastTrainedAtMs,
                modelVersion = 1
            )
        }.getOrNull()
    }

    private suspend fun loadGlobalState(): AdaptiveModelState? {
        val row = db.adaptiveWeightsDao().getState(2) ?: return null
        return runCatching {
            AdaptiveModelState(
                weights = OnlineAdaptiveTrainer.unpackFloatArray(row.weightsJson),
                bias = row.bias,
                sampleCount = row.sampleCount,
                userCorrectionCount = row.userCorrectionCount,
                lastTrainedAtMs = row.lastTrainedAtMs,
                modelVersion = maxOf(1, row.userCorrectionCount + 1)
            )
        }.getOrNull()
    }

    private suspend fun loadEffectiveAdaptiveState(): AdaptiveModelState? {
        cachedEffectiveState?.let { return it }
        val effective = OnlineAdaptiveTrainer.blendGlobalAndLocal(
            globalState = loadGlobalState(),
            localState = loadLocalState()
        )
        cachedEffectiveState = effective
        return effective
    }

    private fun buildAutoSample(
        result: CompleteAnalysisResult,
        features: FloatArray,
        baseScamProb: Float
    ): TrainingSampleEntity? {
        val (target, weight, source) = when {
            result.userFeedback == "scam" -> Triple(1.0f, 2.5f, "user_confirmed")
            result.userFeedback == "legit" -> Triple(0.0f, 2.5f, "user_confirmed")
            result.fusionExplanation.usedCloudLlm && result.verdict == Verdict.SCAM && result.riskScore >= 75 ->
                Triple(1.0f, 0.7f, "llm_teacher")
            result.fusionExplanation.usedCloudLlm && result.verdict == Verdict.SAFE && result.riskScore <= 25 ->
                Triple(0.0f, 0.7f, "llm_teacher")
            result.verdict == Verdict.SCAM && result.riskScore >= 82 ->
                Triple(1.0f, 0.35f, "auto_pseudo")
            result.verdict == Verdict.SAFE && result.riskScore <= 22 ->
                Triple(0.0f, 0.35f, "auto_pseudo")
            else -> return null
        }

        val key = sha256Hex("${result.sender.trim().lowercase()}|${result.rawBody.trim()}")
        val sparse = OnlineAdaptiveTrainer.toSparseSample(
            features = features,
            baseScamProb = baseScamProb,
            targetLabel = target,
            sampleWeight = weight
        )
        return TrainingSampleEntity(
            messageKey = key,
            indicesJson = OnlineAdaptiveTrainer.packSparseIndices(sparse.indices),
            valuesJson = OnlineAdaptiveTrainer.packSparseValues(sparse.values),
            baseScamProb = sparse.baseScamProb,
            targetLabel = sparse.targetLabel,
            sampleWeight = sparse.sampleWeight,
            labelSource = source
        )
    }

    private fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun normalizeSenderKey(sender: String): String {
        val clean = sender.trim().lowercase()
        return if (clean.any { it.isDigit() } && clean.all { it.isDigit() || it in "+- " }) {
            EntityExtractor.normalizeEgyptianPhone(clean)
        } else {
            clean
        }
    }

    private fun summaryRowToDomain(row: MessageSummaryRow): MessageSummaryItem {
        val entities = runCatching { json.decodeFromString<ExtractedEntities>(row.entitiesJson) }.getOrNull()
        return MessageSummaryItem(
            id = row.id,
            sender = row.sender,
            rawBody = row.rawBody,
            timestampMs = row.timestampMs,
            verdict = Verdict.fromApi(row.verdict),
            riskScore = row.riskScore,
            scamType = row.scamType,
            headlineReasonAr = row.headlineReasonAr,
            firstAmount = entities?.amounts?.firstOrNull(),
            urlCount = entities?.urls?.size ?: 0
        )
    }

    private fun domainToEntity(r: CompleteAnalysisResult): AnalyzedMessageEntity = AnalyzedMessageEntity(
        id = r.id,
        sender = r.sender,
        rawBody = r.rawBody,
        sanitizedBody = r.sanitizedBody,
        timestampMs = r.timestampMs,
        verdict = r.verdict.apiValue,
        riskScore = r.riskScore,
        confidence = r.confidence,
        scamType = r.scamType,
        headlineReasonAr = r.headlineReasonAr,
        reasonsJson = json.encodeToString(r.reasonsAr),
        whatToVerifyJson = json.encodeToString(r.whatToVerifyAr),
        recommendedActionAr = r.recommendedActionAr,
        entitiesJson = json.encodeToString(r.entities),
        signalsJson = json.encodeToString(r.signals),
        onDevicePredictionJson = json.encodeToString(r.onDevicePrediction),
        fusionExplanationJson = json.encodeToString(r.fusionExplanation),
        userFeedback = r.userFeedback
    )

    private fun entityToDomain(e: AnalyzedMessageEntity): CompleteAnalysisResult {
        val entities = json.decodeFromString<ExtractedEntities>(e.entitiesJson)
        val onDevice = json.decodeFromString<OnDevicePrediction>(e.onDevicePredictionJson)
        val realityTarget = RealityCheckNavigator.buildRealityCheckTarget(
            sender = e.sender,
            body = e.rawBody,
            entities = entities,
            onDevice = onDevice,
            config = configRepo.getConfig()
        )
        return CompleteAnalysisResult(
            id = e.id,
            sender = e.sender,
            rawBody = e.rawBody,
            sanitizedBody = e.sanitizedBody,
            timestampMs = e.timestampMs,
            verdict = Verdict.fromApi(e.verdict),
            riskScore = e.riskScore,
            confidence = e.confidence,
            scamType = e.scamType,
            headlineReasonAr = e.headlineReasonAr,
            reasonsAr = json.decodeFromString(e.reasonsJson),
            whatToVerifyAr = json.decodeFromString(e.whatToVerifyJson),
            recommendedActionAr = e.recommendedActionAr,
            entities = entities,
            signals = json.decodeFromString<List<SignalResult>>(e.signalsJson),
            onDevicePrediction = onDevice,
            fusionExplanation = json.decodeFromString<FusionExplanation>(e.fusionExplanationJson),
            realityCheckTarget = realityTarget,
            userFeedback = e.userFeedback
        )
    }
}
