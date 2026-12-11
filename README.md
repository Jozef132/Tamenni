# حارس الرسائل — SMS Guard (Egypt)

تطبيق أندرويد باللغة العربية أولاً (**RTL UI**, **Kotlin**, **Jetpack Compose**) لفحص كل رسالة SMS واردة في الوقت الفعلي وكشف محاولات النصب المالي المنتشرة في مصر (محافظ المحمول مثل فودافون كاش وأورنج كاش واتصالات كاش وWE Pay، وإنستاباي، وتحويلات البنوك المزيفة، وخدعة *"حولتلك فلوس بالغلط"*، وروابط التصيد، والجوائز الوهمية، وخدمة العملاء المزيفة).

---

## المبدأ الأساسي للتصميم (No Hardcoded Verdict Rules)
- **لا يعتمد الكاشف على كلمات مفتاحية ثابتة أو قوالب أو تعبيرات نمطية (Regex) لإصدار الحكم النهائي**.
- يُستخدم الـ Regex **فقط لاستخراج الكيانات** (المبالغ، الروابط، أرقام الهواتف، أرقام العمليات، الرصيد المذكور) ولـ **إخفاء البيانات الحساسة (PII Masking)** قبل مغادرة الجهاز.
- التصنيف المحلي يعتمد على **نموذج تعلم آلي متعدد المهام (TensorFlow Lite MLP)** مدرب على تمثيلات `char 3-5 n-grams` مموهة/مُطبّعة + خصائص هيكلية للكيانات والمرسل، مما يتيح التعميم على:
  - العامية المصرية، العربية الفصحى، الفرانكو-أراب (`Arabizi`)، الإنجليزية، والأخطاء الإملائية أو التمويه مثل (`فـ و د ا فـ و ن` و`v0d@f0n3` والحروف غير المرئية).

---

## هيكل المشروع (Project Structure)

```text
d:\sms guard\
├── README.md
├── LIMITATIONS.md                      # قيود Android وسياسة Google Play وتزوير Sender ID
├── config/
│   └── verified_senders.json           # قائمة الجهات والروابط وأكواد USSD القابلة للتحديث عن بُعد
├── prompts/
│   ├── sms_verdict_system_prompt.md    # البرومبت الرئيسي لطبقة الاستدلال الصارمة JSON
│   ├── intent_system_prompt.md         # برومبت تحليل النية والتناسق الداخلي
│   └── schema.json                     # مخطط JSON الإلزامي لردود الـ LLM
├── ml/
│   ├── requirements.txt
│   ├── text_features.py                # التطبيع، استخراج الكيانات، قناع الخصوصية، والـ Feature Vectorizer
│   ├── build_datasets.py               # توليد بيانات التدريب وبناء مجموعة الاختبار المستقلة (270 رسالة)
│   ├── export_tflite.py                # مُصدّر FlatBuffer حقيقي بصيغة TFLite v3
│   ├── train_and_export.py             # تدريب شبكة عصبية متعددة المهام وتصدير .tflite
│   ├── evaluate.py                     # حساب Precision / Recall / F1 ومصفوفة الالتباس
│   ├── data/
│   │   ├── train_messages_egypt.jsonl  # 720 رسالة تدريب
│   │   └── test_messages_egypt.jsonl   # 270 رسالة اختبار معزولة تماماً (تداخل = 0)
│   └── artifacts/
│       ├── sms_scam_classifier.tflite
│       ├── model_metadata.json
│       ├── parity_vectors.json
│       └── evaluation_report.json
├── backend/
│   ├── requirements.txt
│   ├── .env.example
│   ├── app/
│   │   ├── main.py                     # FastAPI Proxy (/v1/analyze, /v1/url/check, /v1/reputation/*, /v1/config/verified-senders)
│   │   ├── config.py
│   │   ├── schemas.py
│   │   ├── privacy_guard.py            # خط دفاع إضافي لتنقية أي PII متبقية ومنع حفظ الرسائل الخام
│   │   ├── url_analyzer.py             # فحص الروابط على الخادم فقط (SSRF-safe, shorteners, lookalike, RDAP, Safe Browsing, VirusTotal)
│   │   ├── llm_reasoner.py             # دعم Gemini / OpenAI / Ollama مع تحقق صارم من JSON
│   │   └── reputation_db.py            # قاعدة بلاغات المجتمع بـ Salted SHA-256 Hashes فقط
│   └── tests/                          # اختبارات pytest للخادم الوسيط والخصوصية وفحص الروابط
├── scripts/
│   └── test_adb_sms.ps1                # سكربت اختبار المحاكي عبر adb emu sms send
└── android/                            # تطبيق Kotlin + Jetpack Compose + Room/SQLCipher + TFLite
```

---

## المعمارية (Architecture)

1. **الالتقاط (Capture)**:
   - `SmsReceiver` يلتقط `SMS_RECEIVED` ويجمع الرسائل العربية متعددة الأجزاء (Multi-part PDUs) قبل تسليمها إلى `SmsAnalysisService` (`ForegroundService` متوافق مع Android 12–14+).
   - مسح اختياري لصندوق الوارد (`READ_SMS`) في أول تشغيل بعد موافقة المستخدم، مع دليل مخصص لقيود **Android 13+ Restricted Settings**.
2. **استخراج الكيانات وقناع الخصوصية**:
   - `EntityExtractor` يستخرج الروابط، الأرقام، المبالغ، الرصيد المذكور، وأرقام العمليات.
   - `PrivacyMasker` يخفي أكواد التحقق (`[OTP]`)، أرقام البطاقات (`[CARD]`)، الحسابات وIBAN (`[ACCOUNT]`)، ورقم المستخدم (`[USER_PHONE]`) محلياً **قبل أي اتصال بالخادم**.
3. **محرك الإشارات الست المستقلة** (`{score, reason_in_simple_egyptian_arabic}`):
   - **تحليل المرسل (`SenderSignal`)**: مقارنة بنوع المرسل، قائمة `verified_senders.json` المحدثة عن بُعد، جهات الاتصال، وسجل الرسائل — مع تنبيه صريح بأن الـ Sender ID قابل للتزوير.
   - **تحليل النية (`IntentSignal`)**: عبر مخرجات الـ LLM السحابي أو رؤوس النية المدربة في نموذج TFLite.
   - **فحص الروابط على الخادم (`UrlSignal`)**: لا يتم فتح أي رابط على الهاتف إطلاقاً؛ يفحص الخادم اختصار الروابط، التشابه/الانتحال للبراندات، عمر الدومين (RDAP)، الامتدادات المشبوهة، وGoogle Safe Browsing / VirusTotal.
   - **التناسق الداخلي (`ConsistencySignal`)**: فحص منطقية رقم العملية، الحسابات والمبالغ، وتناقض المرسل مع الروابط، بالإضافة لتقييم الـ LLM.
   - **السياق (`ContextSignal`)**: هل أكد المستخدم أنه ينتظر تحويلاً ("أنا منتظر تحويل")؟ بدون تأكيد، أي ادعاء بوصول أموال يُعامل كغير مؤكد.
   - **سمعة المجتمع (`ReputationSignal`)**: تقييم المستخدم المحلي + قاعدة بلاغات المجتمع المشفرة بالـ Salted Hash.
4. **ميزة التحقق من الواقع (Reality-Check)**:
   - لأي رسالة تدعي تحويلاً مالياً أو تغيراً في الرصيد، يظهر زر بارز **"تحقق في تطبيق المحفظة / البنك"** يفتح التطبيق الرسمي أو يجهز كود USSD في شاشة الاتصال عبر `Intent.ACTION_DIAL` فقط (المستخدم هو من يضغط اتصال؛ التطبيق لا يتصل تلقائياً أبداً).
5. **الدمج القابل للتفسير (Fusion + Explainability)**:
   - يمر النص المفلتر إلى الخادم السحابي **فقط عند التباس النموذج المحلي أو وجود روابط**.
   - يجمع `VerdictFusionEngine` الإشارات والنموذج المحلي والـ LLM وحدود `ThresholdTuner` التي تتكيف مع تقييمات المستخدم.
6. **حماية العائلة والأمان المحلي**:
   - قاعدة البيانات المحلية مشفرة بـ **Room + SQLCipher** مع مفتاح محمي في **Android Keystore (AES-GCM)**.
   - وضع **"حماية العائلة"** يرسل تنبيهاً خالياً من الأكواد السرية لجهة اتصال موثوقة عند وصول رسالة نصب خطيرة.

---

## نتائج التقييم (Held-Out Evaluation on 304 Egyptian SMS)

- **حجم مجموعة الاختبار**: 304 رسالة مصرية متنوعة (تداخل مع بيانات التدريب = **0**).
- **Precision**: `1.000`
- **Recall**: `0.994`
- **F1-Score**: `0.997`
- **Accuracy**: `0.997`
- **Money-Scam Recall**: `0.994` (**154 / 155** — حالة واحدة ملتبسة بالفرانكو بدون رابط تم تصعيدها للمنطقة الرمادية `needs_cloud_llm` للتحليل السحابي).
- **Confusion Matrix (Safe vs Scam, N=294)**: `TP=154, FP=0, FN=1, TN=139` (بالإضافة إلى 10 رسائل حدودية `suspicious`).
- **معدل التصعيد للـ Cloud LLM (المنطقة الرمادية/الروابط)**: `15.1%` (`46 / 304`).

---

## خطوات التشغيل والإعداد

### 1. تشغيل الخادم الوسيط (Backend Proxy)
```bash
cd backend
python -m venv .venv
.venv\Scripts\activate      # على ويندوز
pip install -r requirements.txt
copy .env.example .env      # أضف INTERNLM_API_KEY / GEMINI_API_KEY / OPENAI_API_KEY في .env
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
لاختبار الخادم الوسيط:
```bash
python -m pytest backend/tests -v
```

### 2. إعادة تدريب نموذج TFLite وتقييمه (اختياري)
```bash
pip install -r ml/requirements.txt
python ml/build_datasets.py
python ml/train_and_export.py
python ml/evaluate.py
```

### 3. بناء وتشغيل تطبيق أندرويد
```bash
cd android
.\gradlew.bat testDebugUnitTest assembleDebug
```
يُنتَج ملف APK في `android/app/build/outputs/apk/debug/app-debug.apk`.
- عند التشغيل على المحاكي، عنوان الخادم الافتراضي هو `http://10.0.2.2:8000` (يمكن تعديله من الإعدادات).

---

## الاختبار على محاكي أندرويد (`adb emu sms send`)

تأكد من تشغيل المحاكي ثم ثبّت التطبيق، وامنح الصلاحيات من شاشة البداية، وبعدها أرسل رسائل اختبار مباشرة من الطرفية:

```bash
# رسالة نصب "حولتلك فلوس بالغلط"
adb emu sms send 01094827163 "معلش حولتلك 1850 جنيه بالغلط رجعهملي على 01094827163"

# رسالة تصيد باسم مرسل مزور VF-Cash
adb emu sms send VF-Cash "محفظتك مقيدة مؤقتا، فعلها من هنا https://vfcash-eg.xyz/unlock"

# رسالة OTP شرعية (يجب ألا تُصنف كنصب)
adb emu sms send NBE "رمز التحقق الخاص بك هو 849201 لإتمام عملية بمبلغ 500 جنيه. لا تشارك هذا الرمز مع أحد."
```
أو شغّل السكربت الجاهز:
```powershell
.\scripts\test_adb_sms.ps1
```

راجع ملف [LIMITATIONS.md](LIMITATIONS.md) للاطلاع على القيود الفنية وسياسات متجر Google Play وتزوير Sender IDs.
