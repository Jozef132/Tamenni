package com.smsguard.egypt

import com.smsguard.egypt.domain.extractor.EntityExtractor
import com.smsguard.egypt.domain.fusion.ThresholdTuner
import com.smsguard.egypt.domain.fusion.VerdictFusionEngine
import com.smsguard.egypt.domain.ml.CanonicalPatternHelper
import com.smsguard.egypt.domain.ml.FeatureVectorizer
import com.smsguard.egypt.domain.ml.OnlineAdaptiveTrainer
import com.smsguard.egypt.domain.ml.ScamClassifierEngine
import com.smsguard.egypt.domain.model.LlmVerdictModel
import com.smsguard.egypt.domain.model.OnDevicePrediction
import com.smsguard.egypt.domain.model.SenderType
import com.smsguard.egypt.domain.model.SmsAnalysisInput
import com.smsguard.egypt.domain.model.UserThresholds
import com.smsguard.egypt.domain.model.Verdict
import com.smsguard.egypt.domain.model.VerifiedSendersConfig
import com.smsguard.egypt.domain.pipeline.SmsAnalysisCoordinator
import com.smsguard.egypt.domain.reality.RealityCheckNavigator
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SignalEngineAndFusionTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun loadConfig(): VerifiedSendersConfig {
        val text = javaClass.classLoader!!.getResourceAsStream("verified_senders.json")!!
            .bufferedReader().readText()
        return json.decodeFromString(text)
    }

    @Test
    fun `spoofed verified sender ID with phishing URL still gets classified as SCAM`() = runTest {
        val config = loadConfig()
        val fakeClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(
                scamProbability = 0.88f,
                intentActionPressure = 0.85f,
                intentCredentialRequest = 0.40f,
                intentFinancialClaim = 0.65f,
                uncertainty = 0.12f
            )
        }
        val coordinator = SmsAnalysisCoordinator(fakeClassifier, VerdictFusionEngine())
        val res = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "VF-Cash",
                body = "عزيزي عميل فودافون كاش تم تعليق محفظتك بـ 1500 جنيه، حدث بياناتك على https://vfcash-eg.xyz/login"
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )

        assertEquals(Verdict.SCAM, res.verdict)
        assertTrue(res.riskScore >= 75)
        assertEquals(6, res.signals.size)
        assertNotNull(res.realityCheckTarget)
        assertEquals("*9#", res.realityCheckTarget?.ussdCode)
    }

    @Test
    fun `legitimate verified bank OTP with anti-sharing warning is SAFE and not flagged`() = runTest {
        val config = loadConfig()
        val fakeClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(
                scamProbability = 0.08f,
                intentActionPressure = 0.10f,
                intentCredentialRequest = 0.05f,
                intentFinancialClaim = 0.25f,
                uncertainty = 0.08f
            )
        }
        val coordinator = SmsAnalysisCoordinator(fakeClassifier, VerdictFusionEngine())
        val res = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "NBE",
                body = "رمز التحقق الخاص بك هو 849201 لإتمام معاملة بمبلغ 500 جنيه. لا تشارك هذا الرمز مع أي شخص."
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )

        assertEquals(Verdict.SAFE, res.verdict)
        // Epistemic rule: never claim 100% safe (riskScore >= 3)
        assertTrue(res.riskScore in 3..25)
        assertTrue(res.sanitizedBody.contains("[OTP]"))
    }

    @Test
    fun `reality check resolves USSD and threshold tuner adapts safely`() {
        val config = loadConfig()
        val body = "معلش حولتلك 1200 جنيه بالغلط على أورنج كاش رجعهملي"
        val entities = EntityExtractor.extractEntities("01288776655", body)
        val target = RealityCheckNavigator.buildRealityCheckTarget(
            sender = "01288776655",
            body = body,
            entities = entities,
            onDevice = OnDevicePrediction(0.9f, 0.9f, 0.1f, 0.95f, 0.05f),
            config = config
        )
        assertNotNull(target)
        assertEquals("#115#", target?.ussdCode)

        val t0 = UserThresholds()
        val tScam = ThresholdTuner.tune(t0, 60, feedbackIsScam = true)
        assertTrue(tScam.scamCutoff < t0.scamCutoff)
        val tLegit = ThresholdTuner.tune(t0, 65, feedbackIsScam = false)
        assertTrue(tLegit.scamCutoff > t0.scamCutoff)
    }

    @Test
    fun `normalized sender matching and retail promo precision check`() = runTest {
        val config = loadConfig()
        val benignClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(
                scamProbability = 0.10f,
                intentActionPressure = 0.08f,
                intentCredentialRequest = 0.05f,
                intentFinancialClaim = 0.12f,
                uncertainty = 0.08f
            )
        }
        val coordinator = SmsAnalysisCoordinator(benignClassifier, VerdictFusionEngine())
        val vfSpace = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "VF Cash",
                body = "فودافون كاش: تم دفع فاتورة الكهرباء بمبلغ 290 جنيه بنجاح. الرصيد المتاح 810 جنيه."
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, vfSpace.verdict)
        assertEquals("*9#", vfSpace.realityCheckTarget?.ussdCode)

        val retailPromo = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "Seoudi",
                body = "عروض نهاية الأسبوع في فروع سعودي ماركت حتى يوم الجمعة."
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, retailPromo.verdict)
    }

    @Test
    fun `online adaptive self-training fixes official promo false positive while keeping scams blocked`() {
        val config = loadConfig()
        val promoSender = "VF-Cash"
        val promoBody = "5000 وحدة مستنياك! افتح محفظة فودافون كاش من أي فرع فودافون قبل 12-12-2026 واستمتع بهديتك عند تفعيل المحفظة http://vf.eg/vfstores"
        val scamSender = "01094827163"
        val scamBody = "معلش حولتلك 1850 جنيه بالغلط رجعهملي على 01094827163"

        val vecPromo = FeatureVectorizer.vectorize(promoSender, promoBody, config)
        val vecScam = FeatureVectorizer.vectorize(scamSender, scamBody, config)

        val basePromoPred = OnDevicePrediction(0.68f, 0.45f, 0.05f, 0.30f, 0.25f)
        val baseScamPred = OnDevicePrediction(0.92f, 0.90f, 0.10f, 0.90f, 0.08f)

        val samples = listOf(
            OnlineAdaptiveTrainer.toSparseSample(vecPromo, basePromoPred.scamProbability, 0.0f, 2.5f),
            OnlineAdaptiveTrainer.toSparseSample(vecScam, baseScamPred.scamProbability, 1.0f, 1.0f)
        )
        val state = OnlineAdaptiveTrainer.train(samples, userCorrectionCount = 1)
        val adaptedPromo = OnlineAdaptiveTrainer.applyResidual(basePromoPred, vecPromo, state)
        val adaptedScam = OnlineAdaptiveTrainer.applyResidual(baseScamPred, vecScam, state)

        assertTrue("Adapted promo prob should drop well below 0.35, was ${adaptedPromo.scamProbability}", adaptedPromo.scamProbability < 0.35f)
        assertTrue("Scam recall must stay high (>0.80), was ${adaptedScam.scamProbability}", adaptedScam.scamProbability > 0.80f)

        // Verify global/local federated blending preserves learned promo correction for other users
        val clipped = OnlineAdaptiveTrainer.clipDelta(state.weights, maxL2Norm = 3.5f)
        val globalState = state.copy(weights = clipped, modelVersion = 2)
        val blendedForNewUser = OnlineAdaptiveTrainer.blendGlobalAndLocal(globalState, null)
        val newUserPromo = OnlineAdaptiveTrainer.applyResidual(basePromoPred, vecPromo, blendedForNewUser)
        assertTrue("New user sharing global model should also classify promo low-risk, was ${newUserPromo.scamProbability}", newUserPromo.scamProbability < 0.35f)

        val packed = OnlineAdaptiveTrainer.packFloatArray(clipped)
        val unpacked = OnlineAdaptiveTrainer.unpackFloatArray(packed)
        assertEquals(clipped.size, unpacked.size)
        assertEquals(clipped[10], unpacked[10], 1e-6f)
    }

    @Test
    fun `alwaysAnalyzeWithAi sends even low-risk local messages to cloud AI and fuses both`() = runTest {
        val config = loadConfig()
        val clearSafeClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(0.06f, 0.05f, 0.02f, 0.05f, 0.05f)
        }
        var cloudCalled = false
        val fakeCloud = object : com.smsguard.egypt.domain.pipeline.CloudAnalyzerGateway {
            override suspend fun analyzeSanitized(
                sanitizedMessage: String,
                input: SmsAnalysisInput,
                entities: com.smsguard.egypt.domain.model.ExtractedEntities,
                matchedBrandId: String?,
                onDevice: OnDevicePrediction,
                localSignals: List<com.smsguard.egypt.domain.model.SignalResult>
            ): com.smsguard.egypt.domain.pipeline.CloudAnalysisResult {
                cloudCalled = true
                return com.smsguard.egypt.domain.pipeline.CloudAnalysisResult(
                    llmVerdict = com.smsguard.egypt.domain.model.LlmVerdictModel(
                        verdict = "safe",
                        riskScore = 8,
                        confidence = 0.92f,
                        scamType = "legit_service",
                        reasons = listOf("رسالة إشعار طبيعية"),
                        whatToVerify = listOf("مفيش حاجة تقلق"),
                        recommendedAction = "طبيعي",
                        usedFallback = false
                    )
                )
            }
            override suspend fun checkUrlsOnly(urls: List<String>) = null
            override suspend fun lookupReputationOnly(sender: String, urls: List<String>) = null
        }

        val coordinator = SmsAnalysisCoordinator(clearSafeClassifier, VerdictFusionEngine())
        val res = coordinator.analyze(
            input = SmsAnalysisInput(sender = "VF-Cash", body = "تم شحن 50 جنيه بنجاح"),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = fakeCloud,
            cloudConsentGranted = true,
            offlineOnlyMode = false,
            alwaysAnalyzeWithAi = true
        )
        assertTrue(cloudCalled)
        assertTrue(res.fusionExplanation.usedCloudLlm)
        assertEquals(8, res.fusionExplanation.cloudLlmScore)
        assertEquals(Verdict.SAFE, res.verdict)
    }

    @Test
    fun `canonical pattern cache hits instantly without cloud call and guards against unsafe safe override`() = runTest {
        val config = loadConfig()
        val msg1 = "معلش حولتلك 1500 جنيه بالغلط على 01012345678 يوم 10-12-2026 رجعهملي"
        val msg2 = "معلش حولتلك 2900 جنيه بالغلط على 01298765432 يوم 15-12-2026 رجعهملي"
        val c1 = CanonicalPatternHelper.canonicalize(msg1)
        val c2 = CanonicalPatternHelper.canonicalize(msg2)
        assertEquals(c1, c2)
        assertTrue(c1.contains("<num>"))
        assertTrue(c1.contains("<phone>"))
        assertTrue(c1.contains("<date>"))

        val bucket1 = CanonicalPatternHelper.buildSenderBucket(SenderType.MOBILE, null, emptyList())
        val bucket2 = CanonicalPatternHelper.buildSenderBucket(SenderType.MOBILE, null, emptyList())
        assertEquals(
            CanonicalPatternHelper.patternHash(bucket1, c1),
            CanonicalPatternHelper.patternHash(bucket2, c2)
        )

        val sim = CanonicalPatternHelper.jaccardSimilarity(
            CanonicalPatternHelper.tokenizeForSimilarity(c1),
            CanonicalPatternHelper.tokenizeForSimilarity(
                CanonicalPatternHelper.canonicalize("لو سمحت حولتلك 2900 جنيه بالغلط على 01298765432 يوم 15-12-2026 رجعهملي")
            )
        )
        assertTrue("Expected high similarity for minor variation, was $sim", sim >= 0.70f)

        val scamClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(0.89f, 0.85f, 0.1f, 0.9f, 0.1f)
        }
        var cloudCalls = 0
        val countingCloud = object : com.smsguard.egypt.domain.pipeline.CloudAnalyzerGateway {
            override suspend fun analyzeSanitized(
                sanitizedMessage: String,
                input: SmsAnalysisInput,
                entities: com.smsguard.egypt.domain.model.ExtractedEntities,
                matchedBrandId: String?,
                onDevice: OnDevicePrediction,
                localSignals: List<com.smsguard.egypt.domain.model.SignalResult>
            ): com.smsguard.egypt.domain.pipeline.CloudAnalysisResult {
                cloudCalls++
                return com.smsguard.egypt.domain.pipeline.CloudAnalysisResult(
                    llmVerdict = LlmVerdictModel(
                        verdict = "scam",
                        riskScore = 91,
                        confidence = 0.94f,
                        scamType = "wallet_phishing",
                        reasons = listOf("رابط تصيد مشبوه"),
                        usedFallback = false
                    )
                )
            }
            override suspend fun checkUrlsOnly(urls: List<String>) = null
            override suspend fun lookupReputationOnly(sender: String, urls: List<String>) = null
        }

        val cachedScamPat = LlmVerdictModel(
            verdict = "scam",
            riskScore = 92,
            confidence = 0.95f,
            scamType = "fake_transfer_mistake",
            reasons = listOf("نصب شائع: ادعاء تحويل بالخطأ من رقم موبايل"),
            whatToVerify = listOf("تأكد من رصيدك من #9* فقط"),
            recommendedAction = "إياك ترجع فلوس بناءً على رسالة.",
            usedFallback = false
        )

        val coordinator = SmsAnalysisCoordinator(scamClassifier, VerdictFusionEngine())
        val cachedArtifacts = coordinator.analyzeWithArtifacts(
            input = SmsAnalysisInput(sender = "01099887766", body = msg2),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = countingCloud,
            cloudConsentGranted = true,
            offlineOnlyMode = false,
            alwaysAnalyzeWithAi = true,
            localPatternLookup = { b, c, _ ->
                if (b == bucket1 && c == c1) cachedScamPat to 1.0f else null
            }
        )
        assertEquals(0, cloudCalls)
        assertTrue(cachedArtifacts.usedLocalPatternCache)
        assertTrue(cachedArtifacts.llmVerdict?.fromPatternCache == true)
        assertEquals(Verdict.SCAM, cachedArtifacts.result.verdict)

        // Security invariant: even if a cached pattern says "safe", strong local UrlSignal (>=30) must force cloud check!
        val safePoisonPat = LlmVerdictModel(
            verdict = "safe",
            riskScore = 5,
            confidence = 0.9f,
            scamType = "legit_service",
            usedFallback = false
        )
        val guardedArtifacts = coordinator.analyzeWithArtifacts(
            input = SmsAnalysisInput(
                sender = "01099887766",
                body = "حدث بيانات محفظتك الآن من https://vfcash-eg.xyz/login"
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = countingCloud,
            cloudConsentGranted = true,
            offlineOnlyMode = false,
            alwaysAnalyzeWithAi = true,
            localPatternLookup = { _, _, _ -> safePoisonPat to 0.95f }
        )
        assertEquals(1, cloudCalls)
        assertFalse(guardedArtifacts.usedLocalPatternCache)
        assertEquals(Verdict.SCAM, guardedArtifacts.result.verdict)
    }

    @Test
    fun `unverified action pressure triggers SenderSignal and cloud scam overrides spoofed sender`() = runTest {
        val config = loadConfig()
        val actionClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(
                scamProbability = 0.72f,
                intentActionPressure = 0.88f,
                intentCredentialRequest = 0.80f,
                intentFinancialClaim = 0.25f,
                uncertainty = 0.15f
            )
        }
        val spoofCloud = object : com.smsguard.egypt.domain.pipeline.CloudAnalyzerGateway {
            override suspend fun analyzeSanitized(
                sanitizedMessage: String,
                input: SmsAnalysisInput,
                entities: com.smsguard.egypt.domain.model.ExtractedEntities,
                matchedBrandId: String?,
                onDevice: OnDevicePrediction,
                localSignals: List<com.smsguard.egypt.domain.model.SignalResult>
            ) = com.smsguard.egypt.domain.pipeline.CloudAnalysisResult(
                llmVerdict = LlmVerdictModel(
                    verdict = "scam",
                    riskScore = 88,
                    confidence = 0.92f,
                    scamType = "fake_delivery_fee",
                    reasons = listOf("تعارض فئة الجهة الموثقة مع طلب الغرامة"),
                    usedFallback = false
                )
            )
            override suspend fun checkUrlsOnly(urls: List<String>) = null
            override suspend fun lookupReputationOnly(sender: String, urls: List<String>) = null
        }

        val coordinator = SmsAnalysisCoordinator(actionClassifier, VerdictFusionEngine())
        val unverifiedRes = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "NBE / BanqueMisr",
                body = "تم تعليق حسابك مؤقتاً لأسباب أمنية يرجى التحقق من هويتك"
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = spoofCloud,
            cloudConsentGranted = true,
            offlineOnlyMode = false,
            alwaysAnalyzeWithAi = true
        )
        val senderSig = unverifiedRes.signals.first { it.signalId == "sender" }
        assertTrue("Expected SenderSignal >= 45 on high actionPressure, was ${senderSig.score}", senderSig.score >= 45f)
        assertEquals(Verdict.SCAM, unverifiedRes.verdict)
        assertTrue(unverifiedRes.riskScore >= 68)
    }

    @Test
    fun `bypassPatternCache forces full cloud InternLM check even when local pattern matches`() = runTest {
        val config = loadConfig()
        val safeClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(0.12f, 0.1f, 0.05f, 0.1f, 0.1f)
        }
        var cloudCalledWithBypass: Boolean? = null
        val liveCloud = object : com.smsguard.egypt.domain.pipeline.CloudAnalyzerGateway {
            override suspend fun analyzeSanitized(
                sanitizedMessage: String,
                input: SmsAnalysisInput,
                entities: com.smsguard.egypt.domain.model.ExtractedEntities,
                matchedBrandId: String?,
                onDevice: OnDevicePrediction,
                localSignals: List<com.smsguard.egypt.domain.model.SignalResult>
            ) = analyzeSanitized(sanitizedMessage, input, entities, matchedBrandId, onDevice, localSignals, false)

            override suspend fun analyzeSanitized(
                sanitizedMessage: String,
                input: SmsAnalysisInput,
                entities: com.smsguard.egypt.domain.model.ExtractedEntities,
                matchedBrandId: String?,
                onDevice: OnDevicePrediction,
                localSignals: List<com.smsguard.egypt.domain.model.SignalResult>,
                bypassPatternCache: Boolean
            ): com.smsguard.egypt.domain.pipeline.CloudAnalysisResult {
                cloudCalledWithBypass = bypassPatternCache
                return com.smsguard.egypt.domain.pipeline.CloudAnalysisResult(
                    llmVerdict = LlmVerdictModel(
                        verdict = "scam",
                        riskScore = 90,
                        confidence = 0.94f,
                        scamType = "wallet_phishing",
                        reasons = listOf("تحديث يدوي عبر InternLM"),
                        usedFallback = false
                    )
                )
            }

            override suspend fun checkUrlsOnly(urls: List<String>) = null
            override suspend fun lookupReputationOnly(sender: String, urls: List<String>) = null
        }

        val cachedSafe = LlmVerdictModel(verdict = "safe", riskScore = 10, confidence = 0.9f, scamType = "legit_service")
        val coordinator = SmsAnalysisCoordinator(safeClassifier, VerdictFusionEngine())
        val manualArtifacts = coordinator.analyzeWithArtifacts(
            input = SmsAnalysisInput(sender = "VF-Cash", body = "تم تعليق المحفظة يرجى تحديث بياناتك"),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = liveCloud,
            cloudConsentGranted = true,
            offlineOnlyMode = false,
            forceDeepCloudCheck = true,
            alwaysAnalyzeWithAi = false,
            localPatternLookup = { _, _, _ -> cachedSafe to 1.0f },
            bypassPatternCache = true
        )
        assertEquals(true, cloudCalledWithBypass)
        assertFalse(manualArtifacts.usedLocalPatternCache)
        assertEquals(Verdict.SCAM, manualArtifacts.result.verdict)
    }

    @Test
    fun `typosquatted VF-Cesh fake transfer receipt is caught as SCAM without hurting unrelated shops`() = runTest {
        val config = loadConfig()
        val lowClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(
                scamProbability = 0.14f,
                intentActionPressure = 0.12f,
                intentCredentialRequest = 0.05f,
                intentFinancialClaim = 0.65f,
                uncertainty = 0.18f
            )
        }
        val coordinator = SmsAnalysisCoordinator(lowClassifier, VerdictFusionEngine())
        val spoofedReceipt = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "VF-Cesh",
                body = "تم تحويل مبلغ 420.50 جنيه إلى محفظتك من 01098765432 بنجاح. رقم المرجع: 5829104736."
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )
        val senderSig = spoofedReceipt.signals.first { it.signalId == "sender" }
        val consSig = spoofedReceipt.signals.first { it.signalId == "consistency" }
        assertTrue("Expected SenderSignal >= 85 for VF-Cesh lookalike, was ${senderSig.score}", senderSig.score >= 85f)
        assertTrue("Expected ConsistencySignal >= 80 for spoofed receipt, was ${consSig.score}", consSig.score >= 80f)
        assertEquals(Verdict.SCAM, spoofedReceipt.verdict)
        assertTrue(spoofedReceipt.riskScore >= 74)
        assertEquals("*9#", spoofedReceipt.realityCheckTarget?.ussdCode)

        // Ensure legitimate unrelated brands still score SAFE
        val spotify = coordinator.analyze(
            input = SmsAnalysisInput(
                sender = "Spotify",
                body = "Use 481920 as the security code for your Spotify account."
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, spotify.verdict)

        // Ensure Vodafone365 telecom bundle promo with 10/20/30 EGP is SAFE + telecom_offer (never flagged as wallet scam!)
        val telecomClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(
                scamProbability = 0.06f,
                intentActionPressure = 0.05f,
                intentCredentialRequest = 0.02f,
                intentFinancialClaim = 0.10f,
                uncertainty = 0.08f
            )
        }
        val telecomCoordinator = SmsAnalysisCoordinator(telecomClassifier, VerdictFusionEngine())
        val vodafoneOffer = telecomCoordinator.analyze(
            input = SmsAnalysisInput(
                sender = "Vodafone365",
                body = "استمتع ب750 ميجا هدية زائد 750 ميجا في الشهر ب20 جنيه لمدة شهرين وسيتم ترحيل المتبقي من باقتك"
            ),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, vodafoneOffer.verdict)
        assertEquals("telecom_offer", vodafoneOffer.scamType)
        assertTrue(vodafoneOffer.signals.first { it.signalId == "sender" }.score < 20f)
        assertEquals(null, vodafoneOffer.realityCheckTarget)
    }

    @Test
    fun `shared-suffix sender guard, hardened URL lookalike, and non-wallet category resolution`() = runTest {
        val config = loadConfig()

        // Benign verified senders must not be flagged as typosquats even against unrelated brands
        listOf("we-data", "UberEgypt", "DHL Egypt", "Verify", "TWVerify", "Vodafone365").forEach { sender ->
            val m = com.smsguard.egypt.domain.extractor.TextNormalizer.computeSenderLookalike(sender, config.providers)
            assertEquals("Expected null lookalike for verified sender $sender", null, m)
        }
        assertNotNull(com.smsguard.egypt.domain.extractor.TextNormalizer.computeSenderLookalike("VF-Cesh", config.providers))

        // Hardened URL lookalike catches 3-char hyphenated bank phishing while clearing Maps/Forms/MyFawry/WA3I/unrelated hosts
        val doms = config.providers.flatMap { it.officialDomains }
        val tokens = com.smsguard.egypt.domain.extractor.TextNormalizer.extractProtectedBrandTokens(config)
        assertTrue(com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("nbe-egypt-portal.com", doms, tokens) >= 0.90f)
        assertTrue(com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("cib-egypt-help.com", doms, tokens) >= 0.90f)
        assertEquals(0f, com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("maps.app.goo.gl", doms, tokens), 0.01f)
        assertEquals(0f, com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("forms.office.com", doms, tokens), 0.01f)
        assertEquals(0f, com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("myfawryapp.com", doms, tokens), 0.01f)
        assertEquals(0f, com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("wa3i.net", doms, tokens), 0.01f)
        assertTrue(com.smsguard.egypt.domain.extractor.TextNormalizer.computeDomainLookalikeScore("digitalocean.com", doms, tokens) < 0.72f)

        val safeClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(0.06f, 0.05f, 0.02f, 0.05f, 0.05f)
        }
        val coordinator = SmsAnalysisCoordinator(safeClassifier, VerdictFusionEngine())

        // Official domain URL must evaluate to 8f (not 40f default!) in offline mode
        val vfOfficialUrl = coordinator.analyze(
            input = SmsAnalysisInput("Vodafone", "تنبيه: تم استهلاك 90% من باقتك. جدد عبر https://vf.eg/extra"),
            config = config,
            thresholds = UserThresholds(),
            cloudGateway = null,
            cloudConsentGranted = false,
            offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, vfOfficialUrl.verdict)
        assertTrue(vfOfficialUrl.signals.first { it.signalId == "url" }.score <= 15f)

        // Multi-sector SAFE + non-wallet RealityCheck suppression
        val hueNotice = coordinator.analyze(
            input = SmsAnalysisInput("HUE", "جامعة حورس: تم إعلان جداول امتحانات الفصل الثاني."),
            config = config, thresholds = UserThresholds(), cloudGateway = null, cloudConsentGranted = false, offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, hueNotice.verdict)
        assertEquals("education_notice", hueNotice.scamType)
        assertEquals(null, hueNotice.realityCheckTarget)

        val hueOtp = coordinator.analyze(
            input = SmsAnalysisInput("HUE", "جامعة حورس: كود التفعيل المؤقت للنظام الجامعي هو 718293."),
            config = config, thresholds = UserThresholds(), cloudGateway = null, cloudConsentGranted = false, offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, hueOtp.verdict)
        assertEquals("legit_otp", hueOtp.scamType)
        assertEquals(null, hueOtp.realityCheckTarget)

        val lab = coordinator.analyze(
            input = SmsAnalysisInput("ALMOKHTABAR", "معمل المختبر: نتيجتك الطبية جاهزة الآن للاستلام من الفرع."),
            config = config, thresholds = UserThresholds(), cloudGateway = null, cloudConsentGranted = false, offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, lab.verdict)
        assertEquals("healthcare_notice", lab.scamType)
        assertEquals(null, lab.realityCheckTarget)

        val intlOtp = coordinator.analyze(
            input = SmsAnalysisInput("+17868305741", "Welcome! Your login PIN 539182 expires in 5 minutes."),
            config = config, thresholds = UserThresholds(), cloudGateway = null, cloudConsentGranted = false, offlineOnlyMode = true
        )
        assertEquals(Verdict.SAFE, intlOtp.verdict)
        assertEquals("legit_otp", intlOtp.scamType)

        // Unverified disconnection threat must NOT collapse to SAFE
        val threatClassifier = object : ScamClassifierEngine {
            override fun predict(features: FloatArray) = OnDevicePrediction(0.68f, 0.85f, 0.15f, 0.55f, 0.30f)
        }
        val threatCoord = SmsAnalysisCoordinator(threatClassifier, VerdictFusionEngine())
        val unverifiedThreat = threatCoord.analyze(
            input = SmsAnalysisInput("AS.A.SH", "تنبيه هام سيتم إيقاف خط فودافون بيزنس الآن لعدم سداد الفاتورة رجاء رجوع للمفوض 01021020044"),
            config = config, thresholds = UserThresholds(), cloudGateway = null, cloudConsentGranted = false, offlineOnlyMode = true
        )
        assertTrue("Expected non-SAFE verdict for unverified threat, was ${unverifiedThreat.verdict}", unverifiedThreat.verdict != Verdict.SAFE)
    }
}
