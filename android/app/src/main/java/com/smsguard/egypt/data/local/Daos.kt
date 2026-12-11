package com.smsguard.egypt.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

data class ScamTypeCount(
    val scamType: String,
    val count: Int
)

data class MessageSummaryRow(
    val id: Long,
    val sender: String,
    val rawBody: String,
    val timestampMs: Long,
    val verdict: String,
    val riskScore: Int,
    val scamType: String,
    val headlineReasonAr: String,
    val entitiesJson: String
)

@Dao
interface AnalyzedMessageDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: AnalyzedMessageEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(entities: List<AnalyzedMessageEntity>)

    @Query("SELECT * FROM analyzed_messages ORDER BY timestampMs DESC")
    suspend fun getAllOnce(): List<AnalyzedMessageEntity>

    @Query("SELECT * FROM analyzed_messages ORDER BY timestampMs DESC LIMIT :limit OFFSET :offset")
    suspend fun getPageOnce(limit: Int, offset: Int): List<AnalyzedMessageEntity>

    @Query(
        "SELECT id, sender, rawBody, timestampMs, verdict, riskScore, scamType, headlineReasonAr, entitiesJson " +
            "FROM analyzed_messages ORDER BY timestampMs DESC LIMIT :limit OFFSET :offset"
    )
    suspend fun getSummaryPage(limit: Int, offset: Int): List<MessageSummaryRow>

    @Query(
        "SELECT COUNT(*) || ':' || COALESCE(SUM(riskScore), 0) || ':' || COALESCE(MAX(id), 0) || ':' || " +
            "COUNT(CASE WHEN verdict = 'scam' THEN 1 END) || ':' || " +
            "COUNT(CASE WHEN verdict = 'suspicious' THEN 1 END) || ':' || " +
            "COUNT(CASE WHEN verdict = 'unsure' THEN 1 END) FROM analyzed_messages"
    )
    fun observeTableSignature(): Flow<String>

    @Query("SELECT sender || '|' || timestampMs FROM analyzed_messages")
    suspend fun getAllKeysOnce(): List<String>

    @Query("SELECT * FROM analyzed_messages ORDER BY timestampMs DESC")
    fun observeAll(): Flow<List<AnalyzedMessageEntity>>

    @Query("SELECT * FROM analyzed_messages WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): AnalyzedMessageEntity?

    @Query("SELECT * FROM analyzed_messages WHERE id = :id LIMIT 1")
    fun observeById(id: Long): Flow<AnalyzedMessageEntity?>

    @Query("SELECT * FROM analyzed_messages WHERE sender = :sender AND timestampMs = :ts LIMIT 1")
    suspend fun getDuplicate(sender: String, ts: Long): AnalyzedMessageEntity?

    @Query("SELECT COUNT(*) FROM analyzed_messages WHERE sender = :sender AND timestampMs = :ts")
    suspend fun countDuplicate(sender: String, ts: Long): Int

    @Query("SELECT COUNT(*) FROM analyzed_messages WHERE sender = :sender")
    suspend fun countBySender(sender: String): Int

    @Query("UPDATE analyzed_messages SET userFeedback = :feedback WHERE id = :id")
    suspend fun updateFeedback(id: Long, feedback: String)

    @Query("SELECT COUNT(*) FROM analyzed_messages")
    fun observeTotalCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM analyzed_messages WHERE verdict = 'scam'")
    fun observeScamCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM analyzed_messages WHERE verdict = 'suspicious' OR verdict = 'unsure'")
    fun observeSuspiciousCount(): Flow<Int>

    @Query("SELECT scamType, COUNT(*) as count FROM analyzed_messages WHERE verdict IN ('scam', 'suspicious') GROUP BY scamType ORDER BY count DESC")
    fun observeScamTypeBreakdown(): Flow<List<ScamTypeCount>>

    @Query("SELECT scamType, COUNT(*) as count FROM analyzed_messages GROUP BY scamType ORDER BY count DESC LIMIT 12")
    fun observeAllCategoryBreakdown(): Flow<List<ScamTypeCount>>

    @Query("DELETE FROM analyzed_messages")
    suspend fun deleteAll()
}

@Dao
interface SenderFeedbackDao {
    @Query("SELECT * FROM sender_reputation_cache WHERE normalizedSender = :sender LIMIT 1")
    suspend fun getBySender(sender: String): SenderFeedbackEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: SenderFeedbackEntity)

    @Query("DELETE FROM sender_reputation_cache")
    suspend fun deleteAll()
}

@Dao
interface BlockedSenderDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun block(entity: BlockedSenderEntity)

    @Query("DELETE FROM blocked_senders WHERE normalizedSender = :sender")
    suspend fun unblock(sender: String)

    @Query("SELECT EXISTS(SELECT 1 FROM blocked_senders WHERE normalizedSender = :sender)")
    suspend fun isBlocked(sender: String): Boolean

    @Query("SELECT * FROM blocked_senders ORDER BY blockedAtMs DESC")
    fun observeAll(): Flow<List<BlockedSenderEntity>>

    @Query("DELETE FROM blocked_senders")
    suspend fun deleteAll()
}

@Dao
interface PendingTransactionDao {
    @Insert
    suspend fun insert(entity: PendingTransactionEntity): Long

    @Query("SELECT EXISTS(SELECT 1 FROM pending_transactions WHERE expiresAtMs > :nowMs)")
    suspend fun hasActivePendingTransaction(nowMs: Long): Boolean

    @Query("DELETE FROM pending_transactions WHERE expiresAtMs <= :nowMs")
    suspend fun purgeExpired(nowMs: Long)

    @Query("DELETE FROM pending_transactions")
    suspend fun deleteAll()
}

@Dao
interface ThresholdStateDao {
    @Query("SELECT * FROM threshold_state WHERE id = 1 LIMIT 1")
    suspend fun getState(): ThresholdStateEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun saveState(state: ThresholdStateEntity)
}

@Dao
interface TrainingSampleDao {
    @Query("SELECT * FROM training_samples WHERE messageKey = :key LIMIT 1")
    suspend fun getByKey(key: String): TrainingSampleEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: TrainingSampleEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entities: List<TrainingSampleEntity>)

    @Query("SELECT messageKey FROM training_samples WHERE labelSource = 'user_confirmed'")
    suspend fun getUserConfirmedKeys(): List<String>

    @Query("SELECT * FROM training_samples")
    suspend fun getAll(): List<TrainingSampleEntity>

    @Query("SELECT COUNT(*) FROM training_samples")
    fun observeSampleCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM training_samples WHERE labelSource = 'user_confirmed'")
    suspend fun countUserConfirmed(): Int

    @Query("DELETE FROM training_samples")
    suspend fun deleteAll()
}

@Dao
interface AdaptiveWeightsDao {
    @Query("SELECT * FROM adaptive_weights WHERE id = :id LIMIT 1")
    suspend fun getState(id: Int = 1): AdaptiveWeightsEntity?

    @Query("SELECT * FROM adaptive_weights WHERE id = :id LIMIT 1")
    fun observeState(id: Int = 1): Flow<AdaptiveWeightsEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun saveState(entity: AdaptiveWeightsEntity)

    @Query("DELETE FROM adaptive_weights")
    suspend fun deleteAll()
}

@Dao
interface LearnedPatternDao {
    @Query("SELECT * FROM learned_patterns_cache")
    suspend fun getAll(): List<LearnedPatternEntity>

    @Query("SELECT * FROM learned_patterns_cache WHERE patternHash = :hash LIMIT 1")
    suspend fun getByHash(hash: String): LearnedPatternEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: LearnedPatternEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entities: List<LearnedPatternEntity>)

    @Query("UPDATE learned_patterns_cache SET hitCount = hitCount + 1, updatedAtMs = :nowMs WHERE patternHash = :hash")
    suspend fun incrementHit(hash: String, nowMs: Long)

    @Query("SELECT COUNT(*) FROM learned_patterns_cache")
    fun observeCount(): Flow<Int>

    @Query("DELETE FROM learned_patterns_cache")
    suspend fun deleteAll()
}
