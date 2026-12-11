package com.smsguard.egypt.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory

@Database(
    entities = [
        AnalyzedMessageEntity::class,
        SenderFeedbackEntity::class,
        BlockedSenderEntity::class,
        PendingTransactionEntity::class,
        ThresholdStateEntity::class,
        TrainingSampleEntity::class,
        AdaptiveWeightsEntity::class,
        LearnedPatternEntity::class
    ],
    version = 5,
    exportSchema = false
)
abstract class SmsGuardDatabase : RoomDatabase() {
    abstract fun messageDao(): AnalyzedMessageDao
    abstract fun senderFeedbackDao(): SenderFeedbackDao
    abstract fun blockedSenderDao(): BlockedSenderDao
    abstract fun pendingTransactionDao(): PendingTransactionDao
    abstract fun thresholdStateDao(): ThresholdStateDao
    abstract fun trainingSampleDao(): TrainingSampleDao
    abstract fun adaptiveWeightsDao(): AdaptiveWeightsDao
    abstract fun learnedPatternDao(): LearnedPatternDao

    companion object {
        @Volatile
        private var INSTANCE: SmsGuardDatabase? = null

        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS training_samples (
                        messageKey TEXT NOT NULL PRIMARY KEY,
                        indicesJson TEXT NOT NULL,
                        valuesJson TEXT NOT NULL,
                        baseScamProb REAL NOT NULL,
                        targetLabel REAL NOT NULL,
                        sampleWeight REAL NOT NULL,
                        labelSource TEXT NOT NULL,
                        updatedAtMs INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS adaptive_weights (
                        id INTEGER NOT NULL PRIMARY KEY,
                        weightsJson TEXT NOT NULL,
                        bias REAL NOT NULL,
                        sampleCount INTEGER NOT NULL,
                        userCorrectionCount INTEGER NOT NULL,
                        lastTrainedAtMs INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
            }
        }

        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS learned_patterns_cache (
                        patternHash TEXT NOT NULL PRIMARY KEY,
                        senderBucket TEXT NOT NULL,
                        canonicalPattern TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        riskScore INTEGER NOT NULL,
                        confidence REAL NOT NULL,
                        scamType TEXT NOT NULL,
                        reasonsJson TEXT NOT NULL,
                        whatToVerifyJson TEXT NOT NULL,
                        recommendedActionAr TEXT NOT NULL,
                        source TEXT NOT NULL,
                        hitCount INTEGER NOT NULL,
                        updatedAtMs INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
            }
        }

        private val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // Purge auto-cached patterns created before telecom/category fix (preserve user feedback).
                db.execSQL("DELETE FROM learned_patterns_cache WHERE source != 'user_confirmed'")
            }
        }

        private val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // Purge pre-overhaul pattern cache & non-user auto samples while preserving user corrections.
                db.execSQL("DELETE FROM learned_patterns_cache WHERE source != 'user_confirmed'")
                db.execSQL("DELETE FROM training_samples WHERE labelSource != 'user_confirmed'")
                db.execSQL("DELETE FROM adaptive_weights WHERE id = 1")
            }
        }

        fun getInstance(context: Context): SmsGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: buildEncryptedDatabase(context.applicationContext).also {
                    INSTANCE = it
                }
            }
        }

        private fun buildEncryptedDatabase(appContext: Context): SmsGuardDatabase {
            System.loadLibrary("sqlcipher")
            val passphrase = KeystorePassphraseManager.getOrCreateDatabasePassphrase(appContext)
            val factory = SupportOpenHelperFactory(passphrase)
            return Room.databaseBuilder(
                appContext,
                SmsGuardDatabase::class.java,
                "sms_guard_encrypted.db"
            )
                .openHelperFactory(factory)
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5)
                .fallbackToDestructiveMigration()
                .build()
        }
    }
}
