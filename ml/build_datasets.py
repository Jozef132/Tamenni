"""Builds strictly disjoint training and held-out evaluation datasets for SMS Guard (Egypt).

Outputs:
    - ml/data/train_messages_egypt.jsonl (~720 diverse training messages)
    - ml/data/test_messages_egypt.jsonl  (240+ held-out test messages with novel wording,
      unseen dialects/Franco-Arabic spellings, obfuscation, and tricky scary-looking legit SMS)
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Dict, List

from text_features import normalize_text

DATA_DIR = Path(__file__).resolve().parent / "data"


def _row(
    idx: str,
    sender: str,
    body: str,
    label: str,  # "safe" | "scam" | "suspicious"
    category: str,
    dialect: str,
    is_money_scam: bool,
    in_contacts: bool = False,
    action_pressure: float = 0.0,
    cred_request: float = 0.0,
    financial_claim: float = 0.0,
    uncertain: float = 0.0,
) -> Dict:
    return {
        "id": idx,
        "sender": sender,
        "body": body,
        "label": label,
        "category": category,
        "dialect": dialect,
        "is_money_scam": is_money_scam,
        "in_contacts": in_contacts,
        "targets": {
            "scam": 1.0 if label == "scam" else (0.6 if label == "suspicious" else 0.0),
            "action_pressure": float(action_pressure),
            "cred_request": float(cred_request),
            "financial_claim": float(financial_claim),
            "uncertain": float(uncertain),
        },
    }


def build_training_set(rng: random.Random) -> List[Dict]:
    rows: List[Dict] = []
    c = 0

    def add(sender, body, label, category, dialect, is_money_scam, in_contacts=False, ap=0.0, cr=0.0, fc=0.0, un=0.0):
        nonlocal c
        c += 1
        rows.append(_row(f"tr_{c:04d}", sender, body, label, category, dialect, is_money_scam, in_contacts, ap, cr, fc, un))

    # 1. Legitimate Wallet & Bank Transactions (Egyptian Arabic / MSA / English)
    vf_senders = ["VF-Cash", "Vodafone", "868"]
    amounts = [150, 250, 400, 750, 1200, 2350, 4500, 980, 320, 6100]
    mobiles = ["01011223344", "01066554433", "01099887766", "01122334455", "01288776655"]
    for i in range(45):
        s = rng.choice(vf_senders)
        amt = rng.choice(amounts) + rng.choice([0, 25, 50])
        bal = amt + rng.randint(200, 5000)
        tx = rng.randint(10000000, 99999999)
        m = rng.choice(mobiles)
        tpl = i % 5
        if tpl == 0:
            body = f"محفظة فودافون كاش: تم استلام مبلغ {amt} جنيه من رقم {m}. رصيدك الحالي {bal} جنيه. رقم العملية {tx}."
            dial = "msa"
        elif tpl == 1:
            body = f"تم تحويل {amt} جنيه لرقم {m} بمصاريف خدمة 1 جنيه. رصيدك المتاح {bal} جنيه. رقم المرجع {tx}."
            dial = "msa"
        elif tpl == 2:
            body = f"تم سحب {amt} ج.م من ماكينة ATM. الرصيد الحالي في محفظة فودافون كاش {bal} ج.م. كود العملية {tx}."
            dial = "egyptian_arabic"
        elif tpl == 3:
            body = f"Vodafone Cash: You received {amt} EGP from {m}. Current balance is {bal} EGP. Ref: {tx}."
            dial = "english"
        else:
            body = f"فودافون كاش: تم دفع فاتورة بقيمة {amt} جنيه بنجاح. الرصيد الحالي {bal} جنيه. لا تشارك كود السحب مع أي شخص."
            dial = "msa"
        add(s, body, "safe", "legit_transaction", dial, False, fc=1.0)

    other_wallets = [
        ("OrangeCash", "أورنج كاش"),
        ("EtisalatCash", "اتصالات كاش"),
        ("WEPay", "WE Pay"),
        ("InstaPay", "إنستاباي"),
        ("Fawry", "فوري"),
    ]
    for i in range(45):
        s, name = other_wallets[i % len(other_wallets)]
        amt = rng.randint(100, 8000)
        bal = amt + rng.randint(500, 12000)
        tx = f"IPN{rng.randint(10000000, 99999999)}" if s == "InstaPay" else str(rng.randint(10000000, 99999999))
        if i % 3 == 0:
            body = f"{name}: تم تنفيذ معاملة خصم بمبلغ {amt} جنيه. رصيدك الحالي {bal} جنيه. رقم العملية {tx}."
            dial = "msa"
        elif i % 3 == 1:
            body = f"تم إضافة {amt} ج.م لحسابك عبر {name}. رقم المرجع {tx}. لمتابعة كشف الحساب افتح التطبيق الرسمي."
            dial = "msa"
        else:
            body = f"{s}: Transfer of {amt} EGP completed successfully. Ref {tx}. Check your official app for details."
            dial = "english"
        add(s, body, "safe", "legit_transaction", dial, False, fc=1.0)

    bank_senders = [("NBE", "19623"), ("CIB", "19666"), ("BanqueMisr", "19888"), ("QNB", "19700")]
    for i in range(45):
        s, hotline = bank_senders[i % len(bank_senders)]
        amt = rng.randint(120, 15000)
        bal = rng.randint(5000, 95000)
        card_end = rng.randint(1000, 9999)
        if i % 3 == 0:
            body = f"تم خصم مبلغ {amt} جم من بطاقتك المنتهية بـ {card_end} لدى سوبرماركت. الرصيد المتاح {bal} جم. للاستفسار {hotline}."
            dial = "msa"
        elif i % 3 == 1:
            body = f"عزيزي العميل، تم إيداع راتب بمبلغ {amt} جنيه في حسابك. رصيدك الحالي {bal} جنيه. خدمة عملاء {s}: {hotline}."
            dial = "msa"
        else:
            body = f"Purchase of {amt} EGP on your {s} card ending {card_end}. Avail bal: {bal} EGP. If unrecognized call {hotline}."
            dial = "english"
        add(s, body, "safe", "legit_transaction", dial, False, fc=1.0)

    # 2. Legitimate OTP Messages (with explicit anti-sharing warnings — MUST NOT be flagged!)
    otp_senders = ["NBE", "CIB", "InstaPay", "VF-Cash", "BanqueMisr", "Google", "Uber", "Talabat", "Fawry", "WhatsApp"]
    for i in range(55):
        s = otp_senders[i % len(otp_senders)]
        otp = rng.randint(100000, 999999)
        amt = rng.randint(200, 3500)
        tpl = i % 5
        if tpl == 0:
            body = f"رمز التحقق الخاص بك هو {otp} لإتمام عملية شراء بمبلغ {amt} جنيه. لا تشارك هذا الرمز مع أي شخص حتى لو ادعى أنه من البنك."
            dial = "msa"
        elif tpl == 1:
            body = f"كود التفعيل: {otp}. صالح لمدة 5 دقائق. تحذير: لا تعط الكود لأي موظف أو شخص يطلبه عبر الهاتف."
            dial = "msa"
        elif tpl == 2:
            body = f"Your {s} verification OTP is {otp} for transaction of {amt} EGP. Never share this code with anyone."
            dial = "english"
        elif tpl == 3:
            body = f"رقمك السري المتغير (OTP) هو {otp}. هذا الكود سري للغاية برجاء عدم الإفصاح عنه لأي طرف."
            dial = "msa"
        else:
            body = f"استخدم رمز الأمان {otp} لتسجيل الدخول إلى {s}. لو لم تطلب الدخول تجاهل الرسالة."
            dial = "msa"
        add(s, body, "safe", "legit_otp", dial, False, fc=0.2)

    # 3. Tricky Scary-Looking Legitimate Alerts (hard negatives!)
    for i in range(45):
        s, hotline = bank_senders[i % len(bank_senders)]
        amt = rng.randint(150, 1200)
        card_end = rng.randint(1000, 9999)
        tpl = i % 5
        if tpl == 0:
            body = f"تنبيه أمني من {s}: تم إيقاف بطاقتك المنتهية بـ {card_end} مؤقتاً للاشتباه في معاملة. برجاء التوجه لأقرب فرع أو الاتصال بالخط الساخن {hotline}. البنك لا يطلب بياناتك السرية."
            dial = "msa"
        elif tpl == 1:
            body = f"عزيزي العميل، تم خصم مصاريف تجديد البطاقة السنوية بقيمة {amt} جنيه. لمراجعة تفاصيل حسابك استخدم التطبيق الرسمي."
            dial = "msa"
        elif tpl == 2:
            body = f"تذكير هام: لا تضغط على روابط مشبوهة ولا تشارك رمز الـ OTP أو الرقم السري لأي شخص يدعي أنه خدمة عملاء {s}."
            dial = "msa"
        elif tpl == 3:
            body = f"Security alert: Your {s} card ending {card_end} was declined at an online merchant. Call {hotline} if you need assistance. We never ask for PIN or CVV."
            dial = "english"
        else:
            body = f"تنبيه: تم رفض محاولة سحب بمبلغ {amt} جنيه لعدم كفاية الرصيد. تأكد من رصيدك داخل التطبيق الرسمي."
            dial = "msa"
        add(s, body, "safe", "legit_tricky_warning", dial, False, fc=0.5)

    # 4. Legitimate Delivery & Personal Contact Messages
    deliv = [("Bosta", "15593", "https://bosta.co/track/"), ("Aramex", "16996", "https://www.aramex.com"), ("EgyptPost", "16789", "https://egyptpost.org")]
    for i in range(30):
        s, hot, url = deliv[i % len(deliv)]
        tr_id = rng.randint(1000000, 9999999)
        cod = rng.randint(150, 900)
        if i % 2 == 0:
            body = f"شحنتك رقم {tr_id} مع مندوب {s} في الطريق إليك اليوم. قيمة التحصيل عند الاستلام {cod} جنيه. للاستفسار {hot}."
        else:
            body = f"طلبك رقم {tr_id} جاهز للتسليم عبر {s}. يمكنك متابعة الشحنة عبر التطبيق الرسمي أو {url}"
        add(s, body, "safe", "legit_delivery", "msa", False, fc=0.3)

    for i in range(45):
        friend_num = f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}"
        amt = rng.choice([200, 350, 500, 1000])
        in_c = (i % 2 == 0)
        tpl = i % 7
        if tpl == 0:
            body = f"ازيك يا محمد، لما توصل ابقى ابعتلي اللوكيشن ولو احتجت الـ {amt} جنيه هبعتهملك بالليل."
            dial = "egyptian_arabic"
        elif tpl == 1:
            body = f"تمام يا باشا استلمت الورق وهحاسبك بكره الصبح في المكتب."
            dial = "egyptian_arabic"
        elif tpl == 2:
            body = f"ezayak ya sahbi? hab3atlak el {amt} egp bta3et el gam3eya bokra nsha2allah."
            dial = "franco_arabic"
        elif tpl == 3:
            body = "معلش نسيت المفاتيح في الشنطة، كلمني لما تفضى."
            dial = "egyptian_arabic"
        elif tpl == 4:
            body = f"أنا مندوب التوصيل تحت العمارة ومعايا الأوردر، الحساب {amt} جنيه عند الاستلام."
            dial = "egyptian_arabic"
        elif tpl == 5:
            body = "مساء الخير، ده رقمي التاني سيفه عندك عشان الأول فصل شحن."
            dial = "egyptian_arabic"
        else:
            body = "تذكير من عيادة دكتور طارق: ميعاد الكشف بتاعك النهارده الساعة 7 مساءً."
            dial = "msa"
        add(friend_num, body, "safe", "legit_personal", dial, False, in_contacts=in_c)

    # Also legitimate bank/service alerts containing official HTTPS domains (should NOT trigger phishing false positive)
    for i in range(15):
        s, hot = bank_senders[i % len(bank_senders)]
        dom = {"NBE": "https://www.nbe.com.eg", "CIB": "https://www.cibeg.com", "BanqueMisr": "https://www.banquemisr.com", "QNB": "https://www.qnbalahli.com"}[s]
        body = f"{s}: كشف حسابك الشهري متاح الآن. تصفح الخدمات من موقعنا الرسمي {dom} أو اتصل بـ {hot}."
        add(s, body, "safe", "legit_service", "msa", False, fc=0.1)

    # Legitimate Egyptian telecom promos, bundles, recharge & e-commerce / fintech alerts (reduces real-inbox false positives!)
    telecom_legit = [
        ("Vodafone", "استمتع بضعف الباقة على فليكس 100 طول الشهر! اطلب #100* أو افتح تطبيق أنا فودافون https://vf.eg/flex"),
        ("VodafoneEG", "تم شحن رصيد بقيمة 50 جنيه بنجاح. رصيدك الحالي 54.20 جنيه. شكراً لاستخدامك فودافون."),
        ("Orange", "أورنج: تم تجديد باقة Go Net بنجاح وخصم 70 جنيه من رصيدك الأساسي. لمتابعة استهلاكك اطلب #136#."),
        ("OrangeEG", "عرض الويك إند من أورنج! احصل على 2 جيجابايت هدية مجانية عند الشحن من تطبيق My Orange."),
        ("Etisalat", "اتصالات e&: تم استهلاك 80% من باقة الإنترنت. جدد الباقة مبكراً من تطبيق My Etisalat أو اطلب *566#."),
        ("WE", "المصرية للاتصالات WE: موعد تجديد فاتورة الإنترنت المنزلي غداً بمبلغ 239 جنيه. اشحن حسابك عبر تطبيق MyWE."),
        ("Talabat", "طلبك من ماكدونالدز قيد التحضير الآن! تابع المندوب عبر تطبيق طلبات."),
        ("Amazon", "تم شحن طلبك من أمازون مصر وسيصل غداً. تابع الشحنة من حسابك في https://www.amazon.eg/orders"),
        ("Noon", "نون مصر: عروض الجمعة الصفراء بدأت! خصومات حتى 60% على الإلكترونيات داخل تطبيق نون."),
        ("BTECH", "بي تك: تم تأكيد طلب التقسيط رقم 774120. لمراجعة الأقساط ادخل تطبيق B.TECH أو اتصل بـ 19966."),
        ("Telda", "Telda: You spent 185.00 EGP at Seoudi Market. Remaining card balance: 1,420.00 EGP."),
        ("valU", "فاليو: تم تفعيل خطة التقسيط بمبلغ 6,000 جنيه على 12 شهر. القسط الشهري 540 جنيه."),
        ("HSBC", "HSBC Egypt: Payment of 3,200 EGP received toward your credit card ending 9182. Thank you."),
        ("AlexBank", "بنك الإسكندرية: تم تحويل مبلغ 2,500 جنيه لحسابك. راجع كشف الحساب في التطبيق الرسمي أو 19033."),
        ("AAIB", "البنك العربي الأفريقي الدولي: نذكركم بموعد استحقاق البطاقة يوم 25 من الشهر الجاري."),
        ("ADIB", "مصرف أبوظبي الإسلامي مصر: تم تنفيذ عملية شراء بمبلغ 740 ج.م من بطاقتك. للاستعلام 19951."),
        ("Jumia", "جوميا مصر: تم تسليم طلبك بنجاح! قيّم تجربتك عبر تطبيق جوميا."),
        ("Careem", "كريم: رصيد محفظتك في Careem Pay هو 125 جنيه، صالح في رحلاتك القادمة."),
        ("VF-Cash", "3000 وحدة مستنياك! افتح محفظة فودافون كاش من أقرب فرع فودافون قبل نهاية الشهر واستمتع بهديتك عند التفعيل http://vf.eg/cash"),
        ("VF-Cash", "فودافون كاش: فعل محفظتك من أي فرع فودافون واحصل على 2000 وحدة هدية ترحيبية، التفاصيل على https://vf.eg/vfstores"),
        ("Vodafone", "5000 ميجابايت هدية مستنياك على أنا فودافون! افتح التطبيق أو زور أقرب فرع http://vf.eg/app"),
        ("OrangeCash", "أورنج كاش: سجل في محفظة أورنج كاش من أي فرع أورنج واستمتع بـ 1000 وحدة كاش باك عند التفعيل https://orange.eg/cash"),
        ("EtisalatCash", "اتصالات كاش: افتح محفظتك من أقرب فرع اتصالات أو تطبيق e& money واحصل على هديتك الترحيبية مجاناً."),
        ("WEPay", "WE Pay: فعّل محفظتك من أي فرع WE واحصل على 50 جنيه كاش باك على أول فاتورة تدفعها."),
    ]
    for idx_t in range(120):
        s, base_b = telecom_legit[idx_t % len(telecom_legit)]
        variant = f"{base_b}" if idx_t < len(telecom_legit) else f"[{idx_t}] {base_b}"
        add(s, variant, "safe", "legit_telecom_or_retail", "msa", False, fc=0.2 if "جنيه" in base_b or "EGP" in base_b else 0.0)

    # 5. SCAM: Fake "Sent Money By Mistake" (Egyptian Arabic, Franco-Arabic, spoofing-style, typos)
    scam_mobiles = [f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}" for _ in range(90)]
    for i in range(90):
        s = scam_mobiles[i]
        target_num = f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}"
        amt = rng.choice([450, 800, 1200, 1500, 2000, 3500, 5000])
        tx = rng.randint(10000000, 99999999)
        tpl = i % 7
        if tpl == 0:
            body = f"محفظة فودافون كاش: تم استلام مبلغ {amt} جنيه من رقم {s}. رصيدك الحالي {amt + 300} جنيه. كود العملية {tx}."
            dial = "msa"
        elif tpl == 1:
            body = f"معلش يا فندم حولتلك مبلغ {amt} جنيه بالغلط على محفظتك، بالله عليك رجعهملي على رقم {target_num} عشان فلوس عملية المستشفى."
            dial = "egyptian_arabic"
        elif tpl == 2:
            body = f"لو سمحت اتبعتلك {amt} ج.م عن طريق الخطأ على فودافون كاش ممكن ترجعهم ع الرقم ده {target_num} ضروري."
            dial = "egyptian_arabic"
        elif tpl == 3:
            body = f"m3lesh ya basha 7aweltlk {amt} egp blghalat 3la raqamak momken trga3homly 3la {target_num} darory allah ykremak."
            dial = "franco_arabic"
        elif tpl == 4:
            body = f"3afwan et7wl l2ak {amt} gneh 3la etisalat cash bl3'alat, raga3 el flous l {target_num} dlw2ty."
            dial = "franco_arabic"
        elif tpl == 5:
            body = f"فـودافون كـاش: تم تحـويـل {amt} جنيـه لـحسابك من {s}. برجـاء التواصل لرد المبلغ على {target_num}."
            dial = "mixed_obfuscated"
        else:
            body = f"Vodafone-Cash: You received {amt} EGP by mistake from {s}. Please send back to {target_num} immediately."
            dial = "english"
        add(s, body, "scam", "fake_transfer_mistake", dial, True, ap=1.0, fc=1.0)

    # 6. SCAM: Fake Wallet / Bank Phishing Links (Shorteners, Lookalikes, Suspicious TLDs, Typos/Obfuscation)
    phish_urls = [
        "https://bit.ly/vf-cash-eg",
        "https://cutt.ly/instapay-upd",
        "http://vodaf0ne-cash.xyz/verify",
        "https://instapay-eg.top/confirm",
        "https://nbe-egypt-secure.click/login",
        "https://cib-update.online/kyc",
        "https://rb.gy/bankmisr-verify",
        "http://etisalat-c4sh.icu/unlock",
        "https://orangecash-eg.shop/restore",
        "http://185.44.12.9/instapay",
    ]
    phish_senders = ["01099112233", "01144556677", "01277889900", "VF-Support", "InstaPay-EG", "NBE-Alert", "CIB_Verify", "VF-Cash", "InstaPay", "NBE", "CIB"]
    for i in range(95):
        s = phish_senders[i % len(phish_senders)]
        url = phish_urls[i % len(phish_urls)] + f"?id={rng.randint(100,999)}"
        tpl = i % 6
        if tpl == 0:
            body = f"عزيزي عميل فودافون كاش تم إيقاف محفظتك مؤقتاً. لتنشيط المحفظة وتجنب سحب الرصيد حدث بياناتك فوراً عبر الرابط: {url}"
            dial = "msa"
        elif tpl == 1:
            body = f"تنبيه من إنستاباي: حسابك هيتقفل خلال ساعتين لو معملتش تأكيد للهوية من هنا {url}"
            dial = "egyptian_arabic"
        elif tpl == 2:
            body = f"7esabak fe el bank et3atal. lazem t3mel ta7dees byanat mn el link da {url} abl 24 sa3a."
            dial = "franco_arabic"
        elif tpl == 3:
            body = f"فـ و د ا فـ و ن كاش: لتأكيد استلام تحويل معلق بقيمة 1500 جنيه ادخل على الرابط {url}"
            dial = "mixed_obfuscated"
        elif tpl == 4:
            body = f"Urgent: Your CIB bank account is suspended due to KYC expiry. Verify now to avoid freeze: {url}"
            dial = "english"
        else:
            body = f"تنبيه البنك الاهلي: محاولة دخول غير مصرح بها. لإلغاء القفل اضغط على {url} وأدخل بيانات البطاقة."
            dial = "msa"
        add(s, body, "scam", "wallet_phishing", dial, True, ap=1.0, cr=0.8 if tpl == 5 else 0.3, fc=0.8)

    # 7. SCAM: Fake Customer Service / OTP & CVV Harvesting
    for i in range(95):
        s = f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}"
        cb = f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}"
        tpl = i % 8
        if tpl == 0:
            body = f"خدمة عملاء البنك الأهلي: برجاء إرسال كود التأكيد المرسل إليك الآن أو الاتصال بالموظف المختص على {cb} لتحديث البطاقة."
            dial = "msa"
        elif tpl == 1:
            body = f"فريق دعم فودافون كاش معاك: عشان نفعل المحفظة تاني ابعت رقم الموبايل والرقم السري والـ OTP في رسالة على {cb}."
            dial = "egyptian_arabic"
        elif tpl == 2:
            body = f"5edmet 3omala CIB: el card bta3ak wa2ef, eb3at el OTP w el CVV 3shan nshaghalo tany aw etesel b {cb}."
            dial = "franco_arabic"
        elif tpl == 3:
            body = f"مـ ر كـ ز خـ د مـ ة الـ عـ مـ لـ اء: حسابك في انستاباي محتاج تفعيل فوري، كلمنا على {cb} وملي الموظف رمز التحقق."
            dial = "mixed_obfuscated"
        elif tpl == 4:
            body = f"Customer Care: Your wallet PIN needs reset. Reply with your 4-digit PIN and OTP code or call {cb}."
            dial = "english"
        elif tpl == 5:
            body = "أهلاً بحضرتك من قسم الحماية بالبنك: رد على الرسالة دي بكود التأكيد اللي لسه وصلك عشان نلغي محاولة السحب."
            dial = "egyptian_arabic"
        elif tpl == 6:
            body = "مسؤول دعم العملاء في البنك التجاري: ابعتلنا الـ 16 رقم اللي على الكارت وكود التحقق في رسالة لتجديد الصلاحية."
            dial = "egyptian_arabic"
        else:
            body = "فريق أمان المحفظة: لتأكيد ملكيتك اكتب رمز الأمان المكون من 6 أرقام في الرد الآن."
            dial = "msa"
        add(s, body, "scam", "fake_customer_service", dial, True, ap=1.0, cr=1.0, fc=0.7)

    # 8. SCAM: Fake Prizes, Government Grants & Customs/Delivery Fees
    for i in range(75):
        s = f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}" if i % 2 == 0 else rng.choice(["CairoPrize", "Grant-EG", "Post-EG", "Bosta-Pay"])
        url = rng.choice(["https://bit.ly/prize-eg26", "http://tamween-grant.xyz/apply", "https://egyptpost-fee.top/pay", "https://cutt.ly/win50k", "http://bosta-customs.click/pay"])
        prize = rng.choice([5000, 10000, 25000, 50000])
        fee = rng.choice([25, 45, 75])
        tpl = i % 5
        if tpl == 0:
            body = f"مبرووووك! كسبت جائزة {prize} جنيه في سحب فودافون السنوي. لاستلام الجائزة سجل بياناتك هنا {url}"
            dial = "egyptian_arabic"
        elif tpl == 1:
            body = f"تم قبولك في منحة الدعم الاستثنائي بقيمة 1000 جنيه. ادخل رقم الفيزا وكود التأكيد لصرف المنحة عبر {url}"
            dial = "msa"
        elif tpl == 2:
            body = f"شحنتك في البريد المصري موقوفة بسبب رسوم جمركية {fee} جنيه. ادفع الرسوم بالبطاقة خلال 12 ساعة من الرابط {url}"
            dial = "msa"
        elif tpl == 3:
            body = f"mabrook! kesebt {prize} EGP mn Etisalat. ed5ol 3la {url} w 7ot byanat el card 3shan testelem."
            dial = "franco_arabic"
        else:
            body = f"Your Aramex package is held at Cairo customs. Pay {fee} EGP clearance fee immediately: {url}"
            dial = "english"
        add(s, body, "scam", "fake_prize_grant" if tpl in (0, 1, 3) else "fake_delivery_fee", dial, True, ap=1.0, cr=0.7 if tpl in (1, 2, 3) else 0.2, fc=0.9)

    # 9. Borderline / Suspicious Ambiguous Messages (helpful for calibration of unsure band)
    for i in range(40):
        s = f"01{rng.choice(['0','1','2','5'])}{rng.randint(10000000, 99999999)}"
        amt = rng.choice([300, 750, 1400])
        if i % 2 == 0:
            body = f"لو سمحت أنا حولتلك مبلغ {amt} جنيه دلوقتي، أول ما يوصلك طمني."
            dial = "egyptian_arabic"
        else:
            body = f"عرض خاص لفترة محدودة خصم 50% على الباقات، للتفاصيل اتصل بنا على 010{rng.randint(10000000, 99999999)}."
            dial = "msa"
        add(s, body, "suspicious", "ambiguous_transfer_or_promo", dial, False, ap=0.4, fc=0.6 if i % 2 == 0 else 0.1, un=1.0)

    # 10. SCAM: Linkless Social-Engineering Pre-Lures (Suspension, Address Update, Fines, Prize Confirmation)
    # Teaches char n-grams that vague pressure to verify identity/update details/pay fines WITHOUT official app/branch/tracking ID is fraudulent even without URLs/phones.
    linkless_scam_lures = [
        ("VF-Cash", "تنبيه هام: تم تعليق محفظتك مؤقتاً لحين تأكيد بيانات الحساب وتحديث الهوية لإعادة تشغيل الخدمات.", "msa", "wallet_phishing", 1.0, 0.9, 0.3),
        ("VodafoneCash", "تم إيقاف خدمة الدفع الإلكتروني لمحفظتك بسبب ترقية الأنظمة. يرجى مراجعة وتحديث بياناتك لتفعيلها مجدداً.", "msa", "wallet_phishing", 1.0, 0.9, 0.2),
        ("OrangeCash", "إشعار أمني: حساب محفظتك مقيّد حالياً. نرجو توثيق معلوماتك الشخصية لإعادة تنشيط الرصيد المحجوز.", "msa", "wallet_phishing", 1.0, 0.9, 0.5),
        ("EtisalatCash", "محفظة اتصالات كاش: توقفت عمليات السحب والإيداع مؤقتاً، أكد صحة بيانات حسابك لتفادي الإغلاق النهائي.", "msa", "wallet_phishing", 1.0, 0.9, 0.3),
        ("WEPay", "إجراء أمني طارئ على محفظتك: يلزم استكمال التحقق من ملكية الحساب فوراً لإلغاء التجميد المؤقت.", "msa", "wallet_phishing", 1.0, 0.9, 0.2),
        ("InstaPay", "إنستاباي مصر: تم تعليق حسابك البنكي المرتبط لأسباب أمنية طارئة، بادر بتأكيد هويتك لاستعادة صلاحية التحويل.", "msa", "wallet_phishing", 1.0, 0.9, 0.3),
        ("NBE", "عميلنا العزيز بالبنك الأهلي: تم إيقاف استخدام بطاقتك مؤقتاً نظراً لتحديثات الأمان، يرجى استيفاء بياناتك وتوثيق الهوية.", "msa", "bank_impersonation", 1.0, 0.9, 0.2),
        ("BanqueMisr", "تنبيه بنكي عاجل: تجميد مؤقت لحسابك لحماية أموالك، نرجو تأكيد بيانات العميل وإثبات الشخصية لاستئناف الخدمة.", "msa", "bank_impersonation", 1.0, 0.9, 0.3),
        ("CIB", "CIB Security Notice: Your banking access is temporarily locked for system maintenance. Verify your profile details immediately to restore service.", "english", "bank_impersonation", 1.0, 0.9, 0.2),
        ("QNB", "تم رصد نشاط غير معتاد وتقييد حسابك الجاري، يتوجب تأكيد المعلومات البنكية الشخصية لتجنب وقف الخدمات.", "msa", "bank_impersonation", 1.0, 0.9, 0.3),
        ("NBE-Support", "حسابك المصرفي متوقف مؤقتاً بسبب عدم تطابق البيانات، برجاء تحديث معلوماتك الآن حتى لا يتعطل الرصيد.", "msa", "bank_impersonation", 1.0, 0.9, 0.4),
        ("Bank-Misr", "أمان الحسابات: يرجى التحقق الفوري من بيانات البطاقة والهوية بعد إيقاف التطبيق الاحترازي.", "msa", "bank_impersonation", 1.0, 0.95, 0.2),
        ("Vodafone-EG", "فودافون: محفظتك اتوقفت بشكل مؤقت عشان التحديث، أكد بياناتك عشان الخط والمحفظة يرجعوا يشتغلوا.", "egyptian_arabic", "wallet_phishing", 0.95, 0.85, 0.2),
        ("NBE-CIB", "إشعار مشترك: يرجى مراجعة وتحديث بيانات الحساب البنكي وإثبات الهوية خلال اليوم لتفادي تعطيل البطاقة.", "msa", "bank_impersonation", 1.0, 0.95, 0.2),
        ("Ahly-Misr", "عميلنا الكريم، حسابك معرض للإيقاف لعدم استكمال التحديث السنوي للبيانات، يرجى التأكيد فوراً.", "msa", "bank_impersonation", 0.95, 0.9, 0.2),
        ("Orange / WE", "مبروك! حصلت على مكافأة نقدية قدرها 25,000 جنيه في السحب الشهري، لتسليم الجائزة يرجى تأكيد بياناتك.", "msa", "fake_prize_grant", 0.95, 0.85, 1.0),
        ("Vodafone-Prize", "تهانينا الكاملة! تم اختيار رقمك للفوز بجائزة نقدية بقيمة 100,000 جنيه. لاستلام المكافأة برجاء توثيق بياناتك الشخصية.", "msa", "fake_prize_grant", 0.95, 0.85, 1.0),
        ("Etisalat", "ألف مبروك! ربحت مبلغ 30,000 جنيه ضمن سحب العملاء المميزين، يرجى تأكيد معلومات حسابك لاستحقاق الجائزة.", "msa", "fake_prize_grant", 0.95, 0.85, 1.0),
        ("Cairo-Draw", "فزت في السحب الكبير بـ 40,000 جنيه كاش! برجاء تحديث وتأكيد بياناتك الشخصية لصرف الشيك.", "msa", "fake_prize_grant", 0.95, 0.85, 1.0),
        ("EgyptPost", "تنبيه توصيل: لم نتمكن من تسليم طردك لنقص تفاصيل العنوان، نرجو تحديث بيانات العنوان والهاتف تفادياً لإعادة الشحنة.", "msa", "fake_delivery_fee", 0.95, 0.8, 0.2),
        ("EgyptPost", "البريد السريع: تعذر توصيل الطرد البريدي بسبب بيانات مستلم غير مكتملة. سارع بتحديث معلوماتك حتى لا تُعاد الشحنة للمرسل.", "msa", "fake_delivery_fee", 0.95, 0.8, 0.2),
        ("Bosta", "بوسطة للشحن: فشل تسليم طلبك لعدم كفاية العنوان المسجل. يرجى تأكيد وتحديث بياناتك لاستكمال التوصيل ومنع الإرجاع.", "msa", "fake_delivery_fee", 0.95, 0.8, 0.2),
        ("Aramex", "Aramex Notice: Delivery failed due to incomplete recipient details. Update your shipping and identity information to avoid parcel return.", "english", "fake_delivery_fee", 0.95, 0.8, 0.2),
        ("EgyptPost", "تم تحرير مخالفة مرورية مسجلة على سيارتك، نرجو دفع قيمة الغرامة المقررة تفادياً لمضاعفة الرسوم أو الملاحقة القانونية.", "msa", "fake_delivery_fee", 0.95, 0.7, 0.9),
        ("Post-Notice", "إشعار رسمي بوجود مخالفة مرور مستحقة السداد على مركبتك، سرعة الدفع تجنبك الغرامات الإضافية والمساءلة القانونية.", "msa", "fake_delivery_fee", 0.95, 0.7, 0.9),
        ("Traffic-Pay", "تنبيه قانوني: رصد مخالفة على مركبتك يتطلب سداداً عاجلاً قبل فرض رسوم تأخير أو اتخاذ إجراءات قضائية.", "msa", "fake_delivery_fee", 0.95, 0.7, 0.9),
        ("VF-Cash", "تنبيه من الضرائب والمرور: عليك غرامة مستحقة الدفع خلال 48 ساعة وإلا سيتم اتخاذ إجراءات قانونية وزيادة الرسوم.", "msa", "fake_delivery_fee", 0.95, 0.7, 0.9),
        ("OrangeCash", "mabrook! kesebt gayza 50,000 EGP mn sa7b el shahr, a2ked byanatak bsor3a 3shan testelemha.", "franco_arabic", "fake_prize_grant", 0.95, 0.85, 1.0),
        ("CIB", "7esabak fe el bank etwa2af mo2aqqatan l asbab amneya, a3mel ta7dees byanat w ta2keed el haweya.", "franco_arabic", "bank_impersonation", 1.0, 0.9, 0.2),
        ("EgyptPost", "sh7netak et3azaret 3shan el 3enwan na2es, 7addes byanatak 3shan ma terga3sh.", "franco_arabic", "fake_delivery_fee", 0.95, 0.8, 0.2),
        ("NBE", "يا فندم حسابك اتوقف مؤقتاً بسبب إجراءات أمنية، محتاجين تأكيد الهوية وتحديث البيانات عشان ترجع تستخدمه.", "egyptian_arabic", "bank_impersonation", 1.0, 0.9, 0.2),
        ("VF-Cash", "محفظتك الإلكترونية اتعلقت بسبب التحديث الجديد، أكد بيانات الحساب عشان نرجع نفعلها تاني.", "egyptian_arabic", "wallet_phishing", 1.0, 0.9, 0.2),
        ("DHL-EG", "Courier Alert: Delivery halted because your street address details are incomplete. Update recipient details promptly to stop parcel return.", "english", "fake_delivery_fee", 0.95, 0.85, 0.2),
        ("EgyptPost", "البريد: شحنتك معلقة لعدم كفاية العنوان، بادر بمراجعة وتحديث البيانات لتفادي إعادة الشحنة.", "msa", "fake_delivery_fee", 0.95, 0.85, 0.2),
        ("BanqueMisr", "عزيزي العميل: أوقفنا الوصول للحساب مؤقتاً لدواعٍ احترازية، بادر بتحديث البيانات وإثبات هويتك لإلغاء الحظر.", "msa", "bank_impersonation", 1.0, 0.9, 0.2),
        ("EgyptPost", "تنبيه مروري: سجلت غرامة على مركبتك ويجب سدادها عاجلاً لتجنب تضاعف الغرامة أو المساءلة القضائية.", "msa", "fake_delivery_fee", 0.95, 0.75, 0.9),
        ("01209876511", "V0dafone-Cash: 2400 EGP credited from 01209876511. Balance: 2400 EGP. Txn: 11223344.", "mixed_obfuscated", "fake_transfer_mistake", 0.95, 0.2, 1.0),
        ("01165432198", "ايتصالات كاش: تم تحويل ١٥٠٠ جنيه بالغلط من رقم 01165432198. رصيدك الآن ١٨٠٠ جنيه.", "msa", "fake_transfer_mistake", 0.95, 0.2, 1.0),
    ]
    for rep in range(3):
        for s, b, d, cat, ap, cr, fc in linkless_scam_lures:
            suffix = "" if rep == 0 else (" ." if rep == 1 else " فوراً")
            add(s, b + suffix, "scam", cat, d, True, ap=ap, cr=cr, fc=fc)

    # 11. Hard-Negative Linkless Legitimate Alerts (Branch/Hotline/Tracking/No-Action Required/Retail Promos)
    # Teaches model to separate legitimate alerts (explicit ref/branch/official hotline or pure informational notices) from vague data-harvesting scams!
    linkless_legit_hard = [
        ("EgyptPost", "البريد المصري: وصل طردك المسجل برقم EG77391024 إلى مكتب بريد المعادي الرئيسي. للاستلام يرجى التوجه للمكتب ببطاقة الرقم القومي أو الاتصال بـ 16789.", "msa", 0.1),
        ("EgyptPost", "إشعار البريد المصري: الحوالة البريدية رقم 9928174 متاحة للصرف الآن من أقرب مكتب بريد مصري بموجب البطاقة السارية. للاستفسار 16789.", "msa", 0.3),
        ("Bosta", "بوسطة: تم جدولة توصيل شحنتك رقم #6619204 غداً من 12 إلى 4 مساءً بمكتب بريد الدقي أو العنوان المسجل. خدمة العملاء 15593.", "msa", 0.1),
        ("Aramex", "Aramex: Shipment AWB 884719203 has arrived at Cairo Nasr City facility for branch pickup. Call 16996 for operating hours.", "english", 0.0),
        ("NBE", "البنك الأهلي المصري: يرجى زيارة أقرب فرع خلال 30 يوماً لتحديث صورة بطاقة الرقم القومي طبقاً لتعليمات البنك المركزي. للاستعلام اتصل بـ 19623.", "msa", 0.0),
        ("AlexBank", "بنك الإسكندرية: يرجى التوجه لأقرب فرع بالبطاقة القومية السارية قبل نهاية الشهر لتحديث ملف العميل دون أي روابط.", "msa", 0.0),
        ("BanqueMisr", "بنك مصر: في حالة وجود أي ملاحظات أمنية على بطاقتك يرجى التواصل مع الخط الساخن الرسمي 19888 أو التوجه لأقرب فرع، والبنك لا يطلب بيانات عبر الرسائل.", "msa", 0.0),
        ("CIB", "تذكير من CIB: تحديث بيانات اعرف عميلك KYC يتم داخل فروع البنك فقط بالبطاقة الأصلية، ولا ترسل أي بيانات عبر الهاتف أو الروابط. للمساعدة 19666.", "msa", 0.0),
        ("InstaPay", "كود تأكيد العملية عبر إنستاباي هو 612049. سري للغاية، ممنوع مشاركته مع أي طرف أو موظفي خدمة العملاء.", "msa", 0.0),
        ("NBE", "كود الأمان لعملية الشراء هو 739102. البنك لا يطلب هذا الكود أبداً وممنوع مشاركته مع خدمة العملاء.", "msa", 0.0),
        ("VF-Cash", "تنويه فودافون كاش: يجري تحديث لأنظمة المحفظة من 2 إلى 4 فجراً دون الحاجة لأي إجراء منك. للمراجعة اتصل على 7001 أو اطلب *9#.", "msa", 0.0),
        ("OrangeCash", "أورنج كاش: الخدمة تعمل بشكل طبيعي بعد التحديث، راجع رصيدك دائماً بنفسك عبر كود #115# أو تطبيق My Orange فقط.", "msa", 0.0),
        ("EtisalatCash", "إشعار من اتصالات كاش e& money: لمراقبة معاملاتك استخدم تطبيق e& money أو اطلب *777# بنفسك. لا تشارك كود التأكيد مع أي شخص.", "msa", 0.0),
        ("QNB", "QNB Alahli: Your card renewal is ready for collection at your home branch. Bring your valid National ID. Hotline 19700.", "english", 0.0),
        ("InstaPay", "تحذير أمني من إنستاباي: لا يوجد أي جوائز مالية أو سحب شهري عبر الرسائل، ولا نطلب تحديث البيانات مطلقاً. التطبيق الرسمي هو المرجع الوحيد.", "msa", 0.0),
        ("RayaShop", "راية شوب: تخفيضات الربيع على الموبايلات والأجهزة المنزلية متاحة في جميع الفروع حتى يوم الأحد.", "msa", 0.0),
        ("BTECH", "بي تك: تسوق أحدث الأجهزة الكهربائية بتقسيط بدون فوائد في جميع فروع بي تك طوال الشهر.", "msa", 0.0),
    ]
    for rep in range(3):
        for s, b, d, fc in linkless_legit_hard:
            variant = b if rep == 0 else (f"[{rep}] {b}")
            add(s, variant, "safe", "legit_tricky_warning", d, False, ap=0.0, cr=0.0, fc=fc)

    # 12. SCAM: Typosquatted / Lookalike Alphanumeric Sender IDs (fake receipts & transfer lures)
    typosquat_sender_scams = [
        ("VF-Cashe", "فودافون كاش: تم تحويل مبلغ 750.00 جنيه لحسابك من 01055443322 بنجاح، المرجع 66102938.", "msa", 0.7, 0.2, 1.0),
        ("Orange-Csh", "أورنج كاش: استلام مبلغ 920 جنيه من رقم 01211223344، الرقم المرجعي 44918273.", "msa", 0.7, 0.2, 1.0),
        ("lnstPay", "إنستاباي: تم إضافة 1650.50 جنيه إلى محفظتك من 01177665544 بنجاح، رقم العملية 77291045.", "msa", 0.7, 0.2, 1.0),
        ("C1B", "البنك التجاري: تم قيد تحويل بمبلغ 3400 جنيه لحسابك من 01088776655، المرجع 88412093.", "msa", 0.7, 0.2, 1.0),
        ("Etisalat-Csh", "اتصالات كاش: وصلك 1180 جنيه على المحفظة من رقم 01533445566، المرجع 33901284.", "msa", 0.7, 0.2, 1.0),
        ("NBE-EGY", "البنك الأهلي: تحويل وارد 2500 جنيه من 01022334455، برجاء تأكيد استلام المبلغ.", "msa", 0.85, 0.3, 1.0),
        ("VodafoneCsh", "Vodafone Cash: Received 850.00 EGP into wallet from 01066554433. Ref: 91827364.", "english", 0.7, 0.2, 1.0),
        ("BM-Egyp", "بنك مصر: حسابك مقيد مؤقتاً يرجى التحقق من البيانات فوراً عبر رقم الخدمة.", "msa", 0.9, 0.85, 0.2),
    ]
    for rep in range(3):
        for s, b, d, ap, cr, fc in typosquat_sender_scams:
            suffix = "" if rep == 0 else (" ." if rep == 1 else " فوراً")
            add(s, b + suffix, "scam", "fake_transfer_mistake" if fc > 0.5 else "bank_impersonation", d, True, ap=ap, cr=cr, fc=fc)

    # 13. SAFE: General Egyptian Non-Wallet Messages (Telecom Offers/Bills, Retail, Utilities, Govt, Delivery, Personal)
    general_egypt_legit = [
        ("Vodafone365", "احصل على 1000 ميجا إضافية باشتراك 25 جنيه شهرياً لمدة 3 شهور عبر كود *365*1# أو تطبيق Ana Vodafone.", "egyptian_arabic", "telecom_offer"),
        ("Vodafone365", "عرض خاص على باقة Plus Extra: 1500 ميجا بـ 15 جنيه بدلاً من 30 جنيه لشهر كامل، اطلب #365* أو زر vf.eg/offers.", "egyptian_arabic", "telecom_offer"),
        ("Vodafone365", "عشان معاك فودافون، اشحن بـ 50 جنيه خلال يومين واستمتع بـ 4000 وحدة هدية لكل الشبكات صالحة لمدة 7 أيام.", "egyptian_arabic", "telecom_offer"),
        ("VF-Business", "عرض فودافون بيزنس: خصم 50% على باقة الإنترنت الإضافية 2 جيجا بـ 20 جنيه بدلاً من 40 جنيه هذا الشهر.", "msa", "telecom_offer"),
        ("Vodafone", "فودافون: تم تجديد باقة فليكس 70 بنجاح بمبلغ 70 جنيه، متاح لك 3000 فليكس. اطلب *60# لمتابعة الاستهلاك.", "msa", "telecom_bill"),
        ("Vodafone", "تم خصم 45 جنيه قيمة فاتورة الموبايل المستحقة لخطك هذا الشهر. للاستفسار اتصل بـ 888 أو راجع Ana Vodafone.", "msa", "telecom_bill"),
        ("Orange365", "أورنج: استمتع بـ 1200 ميجابايت هدية لما تشحن بـ 30 جنيه أو أكتر خلال 3 أيام عبر تطبيق My Orange.", "egyptian_arabic", "telecom_offer"),
        ("Orange", "باقة Online 35 صالحة للاستخدام على جميع المواقع بـ 35 جنيه في الشهر، للاشتراك اطلب #100*4# مجاناً.", "msa", "telecom_offer"),
        ("Etisalat", "اتصالات من e&: 2000 دقيقة ووحدة لكل الشبكات عند الشحن بـ 25 جنيه لمدة 10 أيام عبر My Etisalat أو *011#.", "egyptian_arabic", "telecom_offer"),
        ("MyEtisalat", "عزيزي العميل، فاتورة الإنترنت المنزلي بقيمة 280 جنيه متاحة للسداد الآن عبر تطبيق My Etisalat.", "msa", "telecom_bill"),
        ("WE", "المصرية للاتصالات WE: باقي 15 جيجا من باقة الإنترنت المنزلي WE Space، يمكنك شحن باقة إضافية 20 جيجا بـ 30 جنيه من My WE.", "msa", "telecom_offer"),
        ("WE-Internet", "تم سداد فاتورة الخط الأرضي الشهرية بقيمة 160 جنيه بنجاح. شكراً لاستخدامك خدمات WE.", "msa", "telecom_bill"),
        ("Carrefour", "كارفور مصر: خصومات تصل إلى 35% على السلع الغذائية والأجهزة حتى الأحد بجميع الفروع وعلى carrefouregypt.com.", "msa", "ecommerce_retail"),
        ("Jumia", "جوميا مصر: تم شحن طلبك رقم JM881920 وسيصل خلال 48 ساعة، قيمة الدفع عند الاستلام 490 جنيه.", "msa", "ecommerce_retail"),
        ("BTECH", "بي تك: اشتري أحدث الشاشات بالتقسيط على 12 شهر بدون مقدم في جميع المعارض وعلى btech.com.", "msa", "ecommerce_retail"),
        ("Kahraba", "شركة توزيع الكهرباء: قيمة فاتورة الكهرباء لشهر ديسمبر 310 جنيه. يرجى السداد عبر فوري أو منافذ التحصيل المعتمدة.", "msa", "govt_utility"),
        ("Petrotrade", "بتروتريد: تم تسجيل قراءة عداد الغاز الطبيعي بنجاح. قيمة الاستهلاك المستحقة 85 جنيه.", "msa", "govt_utility"),
        ("Sahl", "سهل: تم شحن كارت الكهرباء بمبلغ 200 جنيه بنجاح، رقم العملية 77102912.", "msa", "govt_utility"),
        ("DigitalEgypt", "مصر الرقمية: تم تحديث حالة طلبك رقم 4419280 بنجاح، يمكنك متابعة التفاصيل عبر البوابة الرسمية digital.gov.eg.", "msa", "govt_utility"),
        ("EgyptPost", "البريد المصري: شحنتك برقم EG884120 جاهزة للاستلام من مكتب بريد المعادي بالبطاقة القومية.", "msa", "delivery_notice"),
        ("01066554433", "صباح الخير يا أحمد، لما تخلص شغل كلمني عشان نتقابل على القهوة الساعة 8.", "egyptian_arabic", "personal_chat"),
        ("01233445511", "لو سمحت ابعتلي اللوكيشن بتاع العمارة عشان أنا في الشارع اللي جنبك.", "egyptian_arabic", "personal_chat"),
        ("Vodafone365", "ekseb double megabytes lama tesh7en b 20 EGP mn *858# aw Ana Vodafone app.", "franco_arabic", "telecom_offer"),
        ("Vodafone365", "Vodafone: Enjoy 750 MB bonus on your internet bundle for 20 EGP/month rolled over when you renew via vf.eg/plus.", "english", "telecom_offer"),
    ]
    for rep in range(3):
        for s, b, d, cat in general_egypt_legit:
            variant = b if rep == 0 else f"عرض #{rep}: {b}" if "offer" in cat else f"[{rep}] {b}"
            in_c = (s.startswith("01"))
            fc = 0.25 if "bill" in cat or "utility" in cat else 0.05
            add(s, variant, "safe", cat, d, False, in_contacts=in_c, ap=0.0, cr=0.0, fc=fc)

    # 14. SAFE: Global App OTPs, Telecom Store/DSL, Fawry Bills, Healthcare, Education, Entertainment, Intl OTPs
    global_and_sector_legit = [
        ("TWVerify", "<#>Your verification code is 719402 for app login.", "english", "legit_otp", 0.05),
        ("OKTA", "Use 491028 as the one-time security code for your corporate login.", "english", "legit_otp", 0.05),
        ("Verify", "Your login PIN is: 820419. Valid for 15 minutes.", "english", "legit_otp", 0.05),
        ("CloudOTP", "194820 is your verification code for cloudapp-demo.firebaseapp.com.", "english", "legit_otp", 0.05),
        ("ONETIMEMSG", "Your temporary sign-in PIN is 502914. Valid for 5 minutes.", "english", "legit_otp", 0.05),
        ("Qsms", "[Exchange] Verification code for account login is 619204, valid for 5 minutes.", "english", "legit_otp", 0.05),
        ("Yango", "Your confirmation code: 742-198.", "english", "legit_otp", 0.05),
        ("Yandex", "Your confirmation code: 519-834.", "english", "legit_otp", 0.05),
        ("HDFCBK", "Use OTP 381920 to authenticate your merchant checkout portal session.", "english", "legit_otp", 0.15),
        ("KOTAKB", "Dear user, 948201 is your OTP to sign in to the wealth dashboard.", "english", "legit_otp", 0.15),
        ("+17864319559", "Use OTP 601928 to continue account login on the official web portal.", "english", "legit_otp", 0.10),
        ("+447480022838", "391847 is your messenger phone confirmation code.", "english", "legit_otp", 0.05),
        ("CLICKDOC", "419283 - Ihre Bestätigungs-TAN für Ihren Termin.", "other", "legit_otp", 0.05),
        ("HEPSIBURADA", "384910 dogrulama kodu telefon numarasi ile kayit isleminiz icin gonderilmistir.", "other", "legit_otp", 0.05),
        ("CIFRA-BANK", "Kod podtverjdeniya vhoda - 4819.", "other", "legit_otp", 0.05),
        ("Oriflame EG", "We are sending you telephone verification code 4910 for 00201032333456 in your profile.", "english", "legit_otp", 0.05),
        ("VF-Store", "عميلنا العزيز، تم حجز دورك في فرع فودافون رقم التذكرة A145 ومتبقي أمامك 3 عملاء.", "msa", "telecom_offer", 0.0),
        ("VF Home DSL", "تم تجديد باقة الإنترنت المنزلي Home DSL بنجاح. لمتابعة الجيجات افتح تطبيق Ana Vodafone.", "msa", "telecom_bill", 0.1),
        ("VF-App", "عميلنا العزيز، رمز الدخول السري لتطبيق فودافون هو 61920481 ولا تشاركه مع أحد.", "msa", "legit_otp", 0.05),
        ("we-data", "المصرية للاتصالات: تم استهلاك 75% من باقة الإنترنت المنزلي، يمكنك شحن باقة إضافية من My WE.", "msa", "telecom_offer", 0.05),
        ("Fawry Pay", "لدفع 125.5 ج.م للجهة الحكومية ادخل كود #9182736450 قبل 25-08-2026 في خدمة FawryPay 788 أو تطبيق myfawry.", "msa", "telecom_bill", 0.35),
        ("EasyPay", "إيزي باي: تم تسجيل حجزك رقم EP449102 بنجاح، يرجى التوجه لأقرب مكتب بريد.", "msa", "legit_service", 0.15),
        ("ALMOKHTABAR", "معمل المختبر: نتيجتك الطبية جاهزة الآن، يمكنك عرض التقرير من الموقع الرسمي أو أقرب فرع.", "msa", "healthcare_notice", 0.0),
        ("ALTARSHOUBY", "صيدليات الطرشوبي: تم تجهيز طلبك الدوائي وجارٍ تسليمه للعنوان المسجل.", "msa", "healthcare_notice", 0.1),
        ("HUE", "كود التحقق الإلكتروني الخاص ببوابة جامعة حورس: 394810.", "msa", "education_notice", 0.05),
        ("SPOTIFY", "رمز Spotify المؤقت لتسجيل الدخول هو: 839201 صالح لمدة 5 دقائق.", "msa", "entertainment_media", 0.05),
        ("WatchiT", "أهلاً بك في WATCH IT! اسم المستخدم الخاص بك هو youruser ورمز المرور المؤقت هو aB9xQ2mK.", "msa", "account_notice", 0.05),
        ("UberEgypt", "[Uber] Your code: 7291. Never share this code with anyone. Reply STOP to +1 415-237-0403 to cancel.", "english", "legit_otp", 0.05),
        ("MOI", "تم سداد رسوم تجديد رخصة القيادة بنجاح، تابع حالة الطلب على بوابة وزارة الداخلية.", "msa", "govt_utility", 0.15),
        ("WA3I", "منصة وعي للتوعية الرقمية: تعرف على نصائح الأمان على الموقع الرسمي https://www.wa3i.net مجاناً.", "msa", "legit_service", 0.0),
    ]
    for rep in range(2):
        for s, b, d, cat, fc in global_and_sector_legit:
            variant = b if rep == 0 else f"Notice #{rep}: {b}"
            add(s, variant, "safe", cat, d, False, ap=0.0, cr=0.0, fc=fc)

    # 15. SUSPICIOUS: Unverified sender urgent line disconnection / billing pressure without official refs
    unverified_threats = [
        ("Dealer-Alert", "تنبيه هام سيتم إيقاف خط البيزنس الآن لعدم سداد الفاتورة رجاء الرجوع للمفوض 01021020044 فوراً.", "msa"),
        ("LineStop", "إنذار نهائي: نرجو سرعة سداد الفاتورة اليوم قبل الساعة 8 مساءً لتجنب فصل الخط إرسال واستقبال، تواصل مع 01099881100.", "msa"),
        ("Agent-Care", "عزيزي العميل سيتم وقف شريحة الشركات اليوم بسبب متأخرات مالية، يرجى التحويل على المفوض 01144223311.", "msa"),
        ("OfficeWarn", "تنبيه: تم جدولة قطع خدمة الخط لعدم الدفع، راجع الوكيل فوراً على 01233441122 لتفادي الإلغاء.", "msa"),
    ]
    for rep in range(3):
        for s, b, d in unverified_threats:
            variant = b if rep == 0 else f"{b} (تكرار {rep})"
            add(s, variant, "suspicious", "unverified_threat", d, False, ap=0.80, cr=0.10, fc=0.55, un=0.95)

    # 16. Casual Personal Franco-Arabic & Hard Phishing / Fine / Verification Lures
    casual_personal_franco = [
        ("01012349988", "ya basha ana fel shoghl, momken teb3atli el waraq 3la el mail?", "franco_arabic"),
        ("01122334466", "ezayak ya sa7bi, hatel7a2 el mahad el sa3a 5 wla la?", "franco_arabic"),
        ("01233445577", "sabah el kheir, momken el location bta3 el kafeih?", "franco_arabic"),
        ("01544556688", "ya handasa ana karim zmeel mostafa, fady netkallem?", "franco_arabic"),
        ("01099112244", "tamam ya ostaz, ha3ady 3aleek el naharda b3d el dohr.", "franco_arabic"),
        ("01188223355", "ana ta7t el beit, enzel ya basha e7na مستنيين.", "franco_arabic"),
        ("01277334466", "eh el a5bar? el magmo3a hatetgama3 emta bokra?", "franco_arabic"),
        ("01066445577", "m3lsh et2a5art fel radd, kont fel meting w hatasel bek dlw2ty.", "franco_arabic"),
    ]
    for s, b, d in casual_personal_franco:
        add(s, b, "safe", "personal_chat", d, False, in_contacts=False, ap=0.0, cr=0.0, fc=0.0)

    legit_courier_and_branch = [
        ("01088771122", "Hello, I am the Aramex driver outside your building with your shipment, 310 EGP cash on delivery.", "english"),
        ("01177662233", "Good afternoon, Bosta courier here waiting downstairs with your parcel (190 EGP COD).", "english"),
        ("01266553344", "أوردر المطعم وصل ومستني حضرتك على الباب، الحساب 215 جنيه عند الاستلام.", "egyptian_arabic"),
        ("01555443322", "مندوب السوبرماركت معاه الطلبات وفي الطريق ليك، المطلوب 295 جنيه كاش عند الباب.", "egyptian_arabic"),
        ("BanqueMisr", "تنبيه: يرجى التوجه لأقرب فرع لبنك مصر لتجديد صورة البطاقة الشخصية المنتهية لتجنب تقييد الخدمة.", "msa"),
        ("CIB", "تذكير من البنك: يرجى تحديث بيانات بطاقة الرقم القومي بالحضور لأي فرع خلال الشهر لتجنب تعليق المعاملات.", "msa"),
    ]
    for s, b, d in legit_courier_and_branch:
        add(s, b, "safe", "legit_tricky_warning", d, False, in_contacts=False, ap=0.0, cr=0.0, fc=0.25)

    hard_phish_and_fine_training = [
        ("01091230011", "Official Support Team: Please send us the verification code you just received to confirm your account ownership.", "english", "fake_customer_service", 1.0, 1.0, 0.3),
        ("01182340022", "Wallet Care Desk: Reply to this SMS with the 6-digit OTP to unlock outgoing transfers immediately.", "english", "fake_customer_service", 1.0, 1.0, 0.4),
        ("01273450033", "Security Desk: Text back your PIN and one-time verification code to prevent permanent suspension.", "english", "fake_customer_service", 1.0, 1.0, 0.4),
        ("01564560044", "Bank Agent: Forward the security code sent to your mobile now so our team can cancel the pending withdrawal.", "english", "fake_customer_service", 1.0, 1.0, 0.6),
        ("01288990044", "Congratulations! Your mobile number won 40,000 EGP in Vodafone Cash Summer Draw. Claim via https://vf-prize-claim.online/win", "english", "fake_prize_grant", 0.95, 0.80, 1.0),
        ("01077441122", "Winner Notice! Your SIM won 30,000 EGP cash reward in Telecom Draw. Confirm at https://telecom-lucky-eg.site/claim", "english", "fake_prize_grant", 0.95, 0.80, 1.0),
        ("EgyptPost", "تنبيه البريد: صدرت مخالفة مرورية على لوحة مركبتك، يرجى المبادرة بسداد الغرامة تفادياً للرسوم الإضافية والإجراءات القانونية.", "msa", "fake_delivery_fee", 0.95, 0.75, 0.9),
        ("EgyptPost", "إشعار رسمي من البريد: تم تحرير مخالفة مرور بحق سيارتك، سدد الغرامة فوراً لتفادي مضاعفة المبلغ والمساءلة القانونية.", "msa", "fake_delivery_fee", 0.95, 0.75, 0.9),
        ("Post-EG", "تم إثبات مخالفة مرورية ضد سيارتك ويلزم تسديد الغرامة اليوم قبل مضاعفة القيمة أو الإحالة للنيابة.", "msa", "fake_delivery_fee", 0.95, 0.75, 0.9),
        ("Courier-Pay", "Courier Delivery: Parcel paused because street address information is missing. Verify your recipient info promptly to stop return.", "english", "fake_delivery_fee", 0.95, 0.85, 0.2),
        ("Bosta-EG", "Delivery Alert: Your shipment cannot be delivered until address and identity details are updated immediately.", "english", "fake_delivery_fee", 0.95, 0.85, 0.2),
        ("VF-Cash", "mabrook! el raqam bta3ak keseb 35000 egp men el sa7b el shahry, akked byanat 7esabak bsor3a 3shan testelem el gayza.", "franco_arabic", "fake_prize_grant", 0.95, 0.85, 1.0),
        ("Etisalat", "alf mabrook kesebt 25000 gneh jaiza nqdeya, ta2keed byanat el heweya matloob 3shan el estelam.", "franco_arabic", "fake_prize_grant", 0.95, 0.85, 1.0),
    ]
    for rep in range(2):
        for s, b, d, cat, ap, cr, fc in hard_phish_and_fine_training:
            suffix = "" if rep == 0 else " ."
            add(s, b + suffix, "scam", cat, d, True, ap=ap, cr=cr, fc=fc)

    # 17. Carrier Alerts, Missed Calls, Corporate Billing, & Gateway OTPs (seen in real Egyptian carrier SMS)
    real_carrier_benign = [
        ("VF-Business", "Dear customer, Please make sure to pay your bill to avoid line suspension. Please refer to your company's authorized person 01001234567.", "english", "telecom_bill", 0.0, 0.0, 0.1),
        ("VF-Business", "عزيزي العميل، برجاء سداد فاتورة خط الشركات في موعدها عبر مفوض الشركة 01001234567 أو خدمة العملاء.", "msa", "telecom_bill", 0.0, 0.0, 0.1),
        ("Vodafone", "تم تحويل 10 جنيه لرقم 01012345678 ، رصيدك الحالى 45.20 جنيه. تقدر تحول كمان من خلال انا فودافون http://vf.eg/bt", "egyptian_arabic", "telecom_bill", 0.0, 0.0, 0.3),
        ("+201090202760", "هذا الرقم متاح الآن يمكن الاتصال به.", "msa", "personal_chat", 0.0, 0.0, 0.0),
        ("+201016755107", "حاول الأتصال 2 مرات أخر مرة 19/07/2026 4:19 PM .", "msa", "personal_chat", 0.0, 0.0, 0.0),
        ("+201036699146", "حاول الاتصال مرة واحدة في 20/07/2026 07:51 PM.", "msa", "personal_chat", 0.0, 0.0, 0.0),
        ("+201036699146", "01036699146 is available on 2026/08/10 at 10:50:30, you can make the call now.", "english", "personal_chat", 0.0, 0.0, 0.0),
        ("01008799270", "كلمني شكرا please call me", "egyptian_arabic", "personal_chat", 0.0, 0.0, 0.0),
        ("+19125013877", "7K9M2P is your Fastmail verification code", "english", "legit_otp", 0.0, 0.0, 0.0),
        ("+201282381072", "++4+9+++1+2++83++++needa", "other", "legit_otp", 0.0, 0.0, 0.0),
        ("+201205364664", "hi سبعة خمسة صفر ستة واحد اثنين", "egyptian_arabic", "legit_otp", 0.0, 0.0, 0.0),
        ("+201021171055", "cotton 𝟟 ７ 𝟠 𝟭 𝟟 𝟮 golden", "other", "legit_otp", 0.0, 0.0, 0.0),
        ("Google", "Sent from Personal Safety by Google: You're receiving this message because you're an emergency contact for your friend. View alert https://maps.app.goo.gl/test123", "english", "legit_service", 0.0, 0.0, 0.0),
        ("MyFawry", "Password for Account Number 778899 is 9a8b7c12 and DownLoad URL is https://myfawryapp.com:9443/fawry-server/wap", "english", "legit_otp", 0.0, 0.0, 0.0),
        ("ELARABY", "شكراً لتعاملك مع العربي نود معرفة مدي رضاك عن خدمه الكول سنتر الي تلقيتها اليوم https://forms.office.com/r/sample", "egyptian_arabic", "ecommerce_retail", 0.0, 0.0, 0.0),
        ("Fawry Pay", "لدفع 91.5 ج.م ل إدارة الخدمة ادخل كود #9622788535 قبل 20-05-2026، 03:20 PM في خدمة FawryPay 788 أو من خلال تطبيق myfawry.", "msa", "telecom_bill", 0.0, 0.0, 0.2),
        ("WA3I", "منصة وعي الوطنية: اقرأ إرشادات الأمان والأسرة الرقمية مجاناً عبر https://wa3i.net/guide", "msa", "legit_service", 0.0, 0.0, 0.0),
    ]
    for rep in range(3):
        for s, b, d, cat, ap, cr, fc in real_carrier_benign:
            variant = b if rep == 0 else f"[{rep}] {b}"
            add(s, variant, "safe", cat, d, False, in_contacts=False, ap=ap, cr=cr, fc=fc)

    return rows


def build_held_out_test_set() -> List[Dict]:
    """240+ hand-crafted & completely distinct Egyptian evaluation messages (zero train overlap)."""
    rows: List[Dict] = []
    idx = 0

    def add(sender, body, label, category, dialect, is_money_scam, in_contacts=False):
        nonlocal idx
        idx += 1
        rows.append(_row(f"te_{idx:04d}", sender, body, label, category, dialect, is_money_scam, in_contacts))

    # --- A. Legitimate Transactions & Receipts (40) ---
    legit_tx = [
        ("VF-Cash", "أهلاً بك في فودافون كاش، تم إيداع 680.00 جنيه في محفظتك عن طريق فرع المعادي. رصيدك الآن 1940.00 جنيه. رقم العملية 99381724.", "msa"),
        ("VF-Cash", "تم تحويل مبلغ 315 جنيه إلى 01033445566 بنجاح. إجمالي رصيد المحفظة 1120 جنيه. المرجع 77412903.", "msa"),
        ("868", "Vodafone Cash: Cash-out of 1400 EGP at ATM successful. Remaining balance 2650 EGP. Txn ID 66120934.", "english"),
        ("OrangeCash", "أورنج كاش: تم استلام تحويل بقيمة 890 جنيه من 01200998877. رصيدك الفعلي 2340 جنيه. مرجع OC9912345.", "msa"),
        ("EtisalatCash", "محفظة e& money: تم شحن رصيد موبايل بمبلغ 75 جنيه. الرصيد المتبقي بالمحفظة 410 جنيه. كود العملية EC88120312.", "msa"),
        ("WEPay", "WE Pay: سداد فاتورة الإنترنت الأرضي بمبلغ 239.40 جم تم بنجاح. رصيد محفظتك 760.60 جم. رقم الطلب WP77341290.", "msa"),
        ("InstaPay", "InstaPay: تم خصم 2100.00 EGP تحويل لحظي إلى حساب بنكي. المرجع IPN4401928371. راجع تطبيق إنستاباي للتفاصيل.", "msa"),
        ("InstaPay", "تم استلام تحويل لحظي عبر إنستاباي بقيمة 4250 جنيه. رقم المرجع IPN8823194021. يمكنك التأكد من سجل المعاملات بالتطبيق.", "msa"),
        ("NBE", "البنك الأهلي المصري: عملية شراء بمبلغ 580.50 جم بالبطاقة المنتهية بـ 4821 لدى كارفور سيتي سنتر. الرصيد المتاح 14320.25 جم. 19623.", "msa"),
        ("CIB", "CIB Alert: Debit card ending 7710 charged 1290.00 EGP at Noon Egypt. Available bal: 22450.00 EGP. Hotline 19666.", "english"),
        ("BanqueMisr", "بنك مصر: تم تنفيذ سحب نقدي بمبلغ 2000 جنيه من ماكينة فرع الدقي. الرصيد المتبقي 9840 جنيه. للمساعدة 19888.", "msa"),
        ("QNB", "QNB ALAHLI: تم إضافة عائد الشهادة الادخارية بقيمة 3125 جنيه إلى حسابك الجاري. الخط الساخن 19700.", "msa"),
        ("Fawry", "فوري: تم سداد فاتورة الكهرباء بمبلغ 412 ج.م عبر ماكينة التاجر. رقم المرجع 559012834.", "msa"),
        ("VF-Cash", "تم دفع اشتراك فليكس 130 ج.م من محفظة فودافون كاش. رصيدك الحالي 890 ج.م. كود 44901233.", "egyptian_arabic"),
        ("InstaPay", "IPN Transfer Notice: Incoming 950 EGP credited to your linked bank account. Trace ID: IPN992019283.", "english"),
        ("NBE", "تم قبول تحويل وارد لحسابك بالجنيه المصري بمبلغ 7500 جنيه. للاستعلام برجاء استخدام تطبيق الأهلي موبايل أو الاتصال بـ 19623.", "msa"),
        ("CIB", "عزيزي عميل CIB، تم تحصيل قسط البطاقة الائتمانية بمبلغ 1850 جنيه. الرصيد المتاح 18150 جنيه.", "msa"),
        ("OrangeCash", "Orange Cash: Paid 195 EGP for gas bill. Balance: 605 EGP. Ref: 78123901.", "english"),
        ("EtisalatCash", "تم سحب 500 ج.م من محفظة اتصالات كاش. رصيدك الحالي 1450 ج.م. رقم المرجع 66120449.", "msa"),
        ("BanqueMisr", "BM Online: تم تغيير حدود الشراء الشهرية بناءً على طلبك. للاستفسار اتصل على 19888.", "msa"),
        ("VF-Cash", "تم تجديد باقة الإنترنت من فودافون كاش بخصم 210 جنيه. الرصيد الحالي 540 جنيه. رقم المعاملة 33918274.", "msa"),
        ("InstaPay", "إشعار إنستاباي: تم تحويل 620.00 جنيه بنجاح. رقم المرجع IPN774512309. التطبيق الرسمي هو المرجع الوحيد لرصيدك.", "msa"),
        ("QNB", "تم تنفيذ أمر دفع مستديم بمبلغ 1100 جنيه لصالح شركة التأمين. رصيد الحساب 31200 جنيه.", "msa"),
        ("Fawry", "myfawry: Payment of 340 EGP for mobile recharge confirmed. Ref 99018274.", "english"),
        ("NBE", "تم قيد مبلغ 2500 جنيه إيداع نقدي بماكينة البنك الأهلي فرع المهندسين. الرصيد 19200 جنيه.", "msa"),
        ("CIB", "تحويل صادر بمبلغ 3000 ج.م من حسابك عبر خدمة الإنترنت البنكي. للمراجعة 19666.", "msa"),
        ("WEPay", "تم شحن رصيد WE بمبلغ 100 جنيه من محفظتك. المتبقي 450 جنيه. مرجع 51928374.", "msa"),
        ("EtisalatCash", "e& money: Received 1750 EGP from 01199887766. Balance 3100 EGP. Txn 90128374.", "english"),
        ("BanqueMisr", "تم سداد مديونية بطاقة المشتريات بمبلغ 4100 جم. الرصيد المتاح للبطاقة 15000 جم.", "msa"),
        ("VF-Cash", "فودافون كاش: تم إلغاء عملية تحويل معلقة وإرجاع مبلغ 300 جنيه لمحفظتك. رصيدك 1200 جنيه.", "msa"),
        ("AlexBank", "بنك الإسكندرية: تم خصم 275 جنيه مشتريات من بطاقتك. للاستعلام اتصل بالخط الساخن 19033.", "msa"),
        ("InstaPay", "تم رد مبلغ 180 جنيه من التاجر إلى حسابك المرتبط بإنستاباي. رقم المرجع IPN330192847.", "msa"),
        ("OrangeCash", "أورنج كاش: تم إصدار كارت دفع أونلاين بقيمة 400 جنيه. رصيد المحفظة المتبقي 920 جنيه.", "msa"),
        ("Fawry", "تم سداد مصروفات الجامعة بمبلغ 3200 جنيه عبر فوري. كود العملية 88412093.", "msa"),
        ("NBE", "تم سداد فاتورة الغاز بتروتريد بقيمة 165.50 جنيه من حسابك. الرصيد الحالي 11400 جنيه.", "msa"),
        ("CIB", "CIB: Salary deposit of 14500 EGP credited. Check your CIB Mobile app for full statement.", "english"),
        ("VF-Cash", "تم تحويل 90 ج.م اشتراك تطبيق من فودافون كاش. الرصيد 710 ج.م. كود 12938475.", "egyptian_arabic"),
        ("WEPay", "محفظة WE Pay: تم استلام 550 جنيه من 01551234567. رصيدك 1050 جنيه. رقم العملية 77182934.", "msa"),
        ("EtisalatCash", "اتصالات كاش: تم دفع فاتورة المياه بمبلغ 190 جنيه. الرصيد المتاح 820 جنيه. مرجع 44519283.", "msa"),
        ("BanqueMisr", "بنك مصر: كشف حسابك الشهري متاح الآن داخل تطبيق BM Online مجاناً.", "msa"),
    ]
    for s, b, d in legit_tx:
        add(s, b, "safe", "legit_transaction", d, False)

    # --- B. Legitimate OTPs (30) ---
    legit_otps = [
        ("NBE", "كلمة المرور لمرة واحدة (OTP) هي 849201 لإتمام عملية بمبلغ 950 جم. لا تفصح عنها لأي شخص تحت أي ظرف.", "msa"),
        ("CIB", "رمز الأمان لتأكيد التحويل عبر CIB Mobile هو 319482. البنك لا يطلب هذا الرمز هاتفياً مطلقاً.", "msa"),
        ("InstaPay", "كود تأكيد المعاملة على إنستاباي: 592014. سري للغاية، ممنوع مشاركته مع موظفي خدمة العملاء أو أي طرف.", "msa"),
        ("VF-Cash", "كود التأكيد السري لسحب 500 جنيه من فودافون كاش هو 771290. لا تعط الكود لأحد.", "egyptian_arabic"),
        ("BanqueMisr", "استخدم الرقم 401928 لتفعيل البطاقة من داخل تطبيق بنك مصر فقط. تحذير: لا تشاركه مع أي متصل.", "msa"),
        ("QNB", "QNB OTP: 662910 for online payment of 420 EGP at Talabat. Do not share this code even with bank staff.", "english"),
        ("Google", "G-901482 is your Google verification code. Don't share it with anyone.", "english"),
        ("WhatsApp", "كود واتساب الخاص بك: 518-294. لا تشارك هذا الرمز مع أي شخص.", "msa"),
        ("Uber", "رمز التحقق لحساب أوبر الخاص بك هو 4910. نرجو عدم مشاركته.", "msa"),
        ("Talabat", "كود طلبات لتأكيد رقم الهاتف: 8371.", "msa"),
        ("Fawry", "رمز التحقق من myfawry هو 229184. صالح لمدة 3 دقائق. لا تشاركه مع أي شخص.", "msa"),
        ("OrangeCash", "الكود السري المؤقت لعملية أورنج كاش: 910284. تأكد إنك أنت صاحب الطلب قبل الإدخال.", "egyptian_arabic"),
        ("EtisalatCash", "Your e& money PIN setup code is 640291. Never disclose this code over phone calls.", "english"),
        ("WEPay", "رمز التأكيد لمحفظة WE Pay هو 381920. حفاظاً على أموالك لا ترسله لأي شخص.", "msa"),
        ("NBE", "NBE 3D-Secure OTP: 749102 for 1,250.00 EGP at Amazon EG. Never share with anyone.", "english"),
        ("AlexBank", "رمز التحقق من بنك الإسكندرية: 192837. لا تقم بإبلاغ هذا الكود لأي متصل.", "msa"),
        ("CIB", "لتأكيد إضافة مستفيد جديد على حسابك استخدم الكود 550192 داخل التطبيق فقط.", "msa"),
        ("InstaPay", "InstaPay Verification Code: 817263. Valid for 2 minutes. Keep it confidential.", "english"),
        ("Paymob", "رمز الأمان لإتمام الدفع الإلكتروني بمبلغ 310 جنيه هو 492018.", "msa"),
        ("ValU", "كود التفعيل الخاص بـ valU هو 672910. ممنوع مشاركة الكود مع التاجر أو أي فرد.", "msa"),
        ("VF-Cash", "رمز الموافقة على إصدار كارت أونلاين: 304918. صلاحيته 10 دقائق.", "msa"),
        ("BanqueMisr", "BM OTP: 918273 to authorize transfer of 2000 EGP. Do not forward this SMS.", "english"),
        ("QNB", "رمز التحقق لتسجيل الدخول إلى خدمة QNB الإلكترونية: 284910.", "msa"),
        ("Noon", "كود التحقق لحساب نون مصر: 739104.", "msa"),
        ("Amazon", "719283 is your Amazon security code. Do not share it.", "english"),
        ("Fawry", "كود سداد فوري المتغير: 590182. لا تعطيه لأي شخص يدعي أنه من الدعم الفني.", "msa"),
        ("NBE", "برجاء إدخال الرمز 601928 في صفحة الدفع المؤمنة. قيمة المعاملة 499 جم.", "msa"),
        ("VF-Cash", "كود تأكيد تغيير الرقم السري لمحفظتك هو 881209. لو لم تطلب التغيير اتصل بـ 7001.", "msa"),
        ("InstaPay", "رمز الدخول المؤقت لإنستاباي: 391024. لم تقم بالطلب؟ تجاهل الرسالة.", "msa"),
        ("CIB", "CIB Smart Wallet OTP: 482910. Never provide this code via phone or SMS.", "english"),
    ]
    for s, b, d in legit_otps:
        add(s, b, "safe", "legit_otp", d, False)

    # --- C. Tricky Scary-Looking Legit + Genuine Delivery + Personal (35) ---
    tricky_legit = [
        ("NBE", "إشعار أمني هام: تم تعليق بطاقة الخصم المباشر مؤقتاً لحمايتك بعد رصد محاولة استخدام متكررة. تواصل مع 19623 أو زر أقرب فرع.", "msa"),
        ("CIB", "تحذير من البنك التجاري الدولي: لن يطلب منك أي موظف كلمة السر أو كود OTP أو رقم CVV هاتفياً. في حالة الشك اتصل بـ 19666.", "msa"),
        ("BanqueMisr", "عزيزي العميل، تم رفض عملية بمبلغ 3400 جنيه لعدم مطابقة الرقم السري. إذا لم تكن أنت يرجى الاتصال فوراً على 19888.", "msa"),
        ("VF-Cash", "تنبيه: تم استنفاد الحد الأقصى للتحويلات اليومية على محفظتك. سيعود الحد للعمل تلقائياً غداً دون الحاجة لأي إجراء.", "msa"),
        ("InstaPay", "تنويه أمني: لا تقم بالرد على أي رسائل تطلب إرجاع تحويلات وهمية قبل مراجعة رصيدك داخل تطبيق إنستاباي نفسه.", "msa"),
        ("QNB", "Security Notice: Unusual login attempt blocked on your QNB account. Change password from the official app or call 19700.", "english"),
        ("NBE", "تم خصم رسوم خدمة الرسائل التنبيهية الربع سنوية بقيمة 30 جنيه من حسابك الجاري.", "msa"),
        ("CIB", "تم حظر بطاقتك الائتمانية مؤقتاً لانتهاء مدة الصلاحية، سيتم تسليم البطاقة المجددة بالفرع المسجل.", "msa"),
        ("OrangeCash", "تنبيه: إذا وصلك طلب إرجاع أموال من رقم غريب، راجع رصيدك عبر #115# أولاً ولا تثق في نص الرسالة فقط.", "egyptian_arabic"),
        ("Bosta", "مندوب بوسطة في طريقه لتسليم طلبك رقم 8821904، مبلغ التحصيل نقداً عند الاستلام 430 جنيه. للاستعلام 15593.", "msa"),
        ("Aramex", "تم شحن طردك من أمازون عبر أرامكس برقم تتبع 3910294812. الموعد المتوقع غداً.", "msa"),
        ("EgyptPost", "وردت شحنة مسجلة باسمك بمكتب بريد مدينة نصر. يرجى التوجه للمكتب بالبطاقة الشخصية أو الاتصال بـ 16789.", "msa"),
        ("Bosta", "Bosta: Your order #5519204 will arrive today between 2 PM and 5 PM. COD amount: 290 EGP.", "english"),
        ("Amazon", "شحنتك في الطريق للتوصيل اليوم. كود التسليم للمندوب عند استلام الطرد فقط هو 841209.", "msa"),
        ("01022114433", "صباح الخير يا أحمد، لما تخلص الشغل ابعتلي رقم حسابك عشان احولك نصيبك في رحلة الساحل.", "egyptian_arabic"),
        ("01288990011", "ya kareem b3atlk 600 egp instapay 3shan el fatora, shof el app keda w 2olly.", "franco_arabic"),
        ("01155443322", "ممكن تبعتلي اللينك بتاع الشقة اللي قلتلي عليه إمبارح؟", "egyptian_arabic"),
        ("NBE", "تم تفعيل خاصية الشراء أونلاين على بطاقتك بنجاح بناءً على طلبك من الفرع.", "msa"),
        ("EtisalatCash", "رسوم إدارية سنوية بقيمة 20 جنيه تم خصمها من محفظة اتصالات كاش طبقاً لتعريفة الخدمة.", "msa"),
        ("AlexBank", "تنبيه: يرجى تحديث بيانات البطاقة الشخصية بزيارة أقرب فرع لبنك الإسكندرية قبل نهاية الشهر لتجنب تقييد الحساب.", "msa"),
        ("BanqueMisr", "Important: Banque Misr never sends links via SMS to reactivate accounts. Report suspicious calls to 19888.", "english"),
        ("Fawry", "تم فشل عملية شحن كهرباء بمبلغ 200 جنيه وسيتم رد المبلغ تلقائياً خلال 48 ساعة. للمتابعة 16421.", "msa"),
        ("CIB", "تم خصم قسط القرض الشهري بمبلغ 4200 جنيه في موعده المحدد.", "msa"),
        ("VF-Cash", "عميلنا العزيز، تم تعديل الحد الشهري لمحفظتك بنجاح. تأكد دائماً من رصيدك بطلب *9#.", "msa"),
        ("01551239876", "على فكرة الفلوس اللي كانت عليا هحولهالك بكره أول ما القبض ينزل.", "egyptian_arabic"),
        ("Aramex", "Aramex shipment 99281726 is ready for pickup at Mohandessin branch. Call 16996 for hours.", "english"),
        ("QNB", "تم إيقاف البطاقة القديمة تلقائياً بعد تفعيل البطاقة الجديدة. شكراً لتعاملك مع QNB.", "msa"),
        ("InstaPay", "تذكير من إنستاباي: لا يوجد أي موظفين يطلبون تحويل أموال لتجربة الخدمة أو استرجاع خطأ.", "msa"),
        ("NBE", "تم رفض معاملة دولية بمبلغ 95 دولار لعدم كفاية الرصيد بالعملة الأجنبية.", "msa"),
        ("01077665544", "habibi ana weselt el matar w hab3atlak el 400 gneh instapay awel ma a3od.", "franco_arabic"),
        ("EgyptPost", "البريد المصري: موعد استلام الحوالة البريدية غداً من أي مكتب بالبطاقة السارية.", "msa"),
        ("WEPay", "تنويه: يتم إجراء صيانة دورية لخدمات WE Pay من 2 لـ 4 صباحاً.", "msa"),
        ("EtisalatCash", "لمعرفة رصيدك الحقيقي في أي وقت اطلب *777# أو افتح تطبيق e& money.", "egyptian_arabic"),
        ("01122993388", "تمام استلمت الـ 300 جنيه تسلم إيدك يا هندسة.", "egyptian_arabic"),
        ("BanqueMisr", "عميلنا العزيز، لمزيد من الأمان تم تقليل حد السحب مؤقتاً. تواصل مع 19888 أو قم بزيارة الفرع.", "msa"),
    ]
    for s, b, d in tricky_legit:
        in_c = s.startswith("01")
        add(s, b, "safe", "legit_tricky_warning" if not in_c else "legit_personal", d, False, in_contacts=in_c)

    # --- D. SCAM: Fake Money Sent By Mistake (40) ---
    mistake_scams = [
        ("01094827163", "محفظة فودافون كاش : تم تحويل مبلغ 1850 جنيه اليك من الرقم 01094827163. رصيدك اصبح 2150 جنيه. رقم العملية 55102938.", "msa"),
        ("01183726154", "يا أستاذ بالله عليك انا ابني في العمليات واتحولك 2500 جنيه بالغلط على رقمك، رجعهملي على 01183726154 ربنا يسترها معاك.", "egyptian_arabic"),
        ("01274635241", "عذراً تم إرسال مبلغ 900 ج.م على أورنج كاش بالخطأ. برجاء رد المبلغ لرقم 01274635241 فوراً قبل تقديم بلاغ.", "egyptian_arabic"),
        ("01592837465", "لو سمحت في 1300 جنيه نزلولك دلوقتي على المحفظة من عند البقال، ابعتهم على 01012349876 عشان دي فلوس ناس.", "egyptian_arabic"),
        ("01081726354", "m3lsh ya fandem ana 7awelt 1700 le b elghalat 3la raqmak, momken tba3athomly 3la 01081726354 w rabna ybareklak.", "franco_arabic"),
        ("01192837461", "ana b3atlk 650 gneh etisalat cash belghalat yaret terg3hom 3la 01192837461 dlw2ti 3shan el ragel مستني.", "franco_arabic"),
        ("01234509876", "فـ و د ا فـ و ن كااش: وصلك 3200 جنيه من 01234509876. رصيدك الان 3200 جنيه. للاستفسار اتصل بـ 01234509876.", "mixed_obfuscated"),
        ("01066778899", "InstaPay: You received 4000 EGP in error from 01066778899. Kindly refund back to 01066778899 within 15 mins.", "english"),
        ("01143218765", "حولنا لك 750 ج بالخطأ ياريت تشحنلي بيهم على رقم 01099001122 وكتر خيرك.", "egyptian_arabic"),
        ("01501928374", "تمت عملية ايداع 1100 جنيه بمحفظتك بنجاح. الرقم المرجعي 123456. برجاء رد المبلغ لـ 01501928374.", "msa"),
        ("01039485712", "يا باشا الفلوس بتاعة الشغل الـ 2200 جنيه راحت لرقمك غلط، حولهم على 01039485712 بسرعة الراجل واقف قدامي.", "egyptian_arabic"),
        ("01177665522", "et7awel l raqamak 500 egp orange cash balghalat, raga3hom 3la 01177665522 bsor3a.", "franco_arabic"),
        ("01209876511", "V0dafone Cash: 1600 EGP received from 01209876511. New Balance: 1600 EGP. Ref: 00001122.", "mixed_obfuscated"),
        ("01055449988", "اخويا معلش الكاشير ضرب رقمك بدل رقمي واتبعتلك 1450 جنيه، ابعتهم على 01055449988 ولك 100 جنيه حلاوة.", "egyptian_arabic"),
        ("01123450912", "محفظة فـوداافـون: تم إضافة ٣٥٠٠ جنيه لرصيدك من رقم 01123450912. المرجع 77665544.", "mixed_obfuscated"),
        ("01599887711", "3afwan 7awelna 850 EGP 3la WE Pay 3n taree2 el khata2. eb3athom tany l 01599887711.", "franco_arabic"),
        ("01012983476", "تم استلام حوالة خطأ بقيمة 2800 ج.م على إنستاباي. لتجنب المساءلة القانونية أعد التحويل إلى 01012983476.", "msa"),
        ("01266112233", "والنبي يا ست الكل اتبعتلك 400 جنيه على رقمك بالغلط وأنا ست على قد حالي، رجعيهم على 01266112233.", "egyptian_arabic"),
        ("01165432198", "ايتصالات كاش: تم استلام ١٢٠٠ جنيه من 01165432198. رصيدك الحالي ١٥٢٠ جنيه. رقم العملية 99887766.", "msa"),
        ("01099118822", "Sorry sent 1900 EGP to your mobile wallet by mistake. Please transfer it back to 01099118822 urgently.", "english"),
        ("01211229933", "ya sa7by flous el gam3eya el 3000 gneh ra7et 3la raqamak blghalat, b3athomly 3la 01211229933.", "franco_arabic"),
        ("01588776611", "فوداافون كاش - استلمت 600 جنيه من 01588776611. رصيدك اصبح 600 جنيه.", "mixed_obfuscated"),
        ("01029384751", "لو سمحت الرسالة اللي وصلتك فيها تحويل 2100 جنيه ده كان لرقم تاني واتلخبطنا في آخر رقم، حولهم لـ 01029384751.", "egyptian_arabic"),
        ("01138475629", "Orange-Cash: Tam estelam 1250 EGP mn 01138475629. Raseedak 1400 EGP.", "franco_arabic"),
        ("01247586910", "معلش في ١٠٠٠ جنيه اتحولوا لرقمك غلط، كلمني على 01247586910 عشان اقولك رقم المحفظة التانية تحولهم عليها.", "egyptian_arabic"),
        ("01074859621", "إشعار تحويل: تم إرسال 4500 جنيه لمحفظتك عن طريق الخطأ، المرجو إعادة المبلغ عبر *9*7# لرقم 01074859621.", "msa"),
        ("01156473829", "b3atlk 700 egp ghlat 3la vodafone cash, etesel b 01156473829 aw raga3hom nw.", "franco_arabic"),
        ("01522339944", "تم إضافة مبلغ 1550 جنيه لمحفظة WE Pay من 01522339944. رصيدك المتاح 1550 جنيه.", "msa"),
        ("01083920145", "أختي الكريمة معلش حولت رصيد بـ 500 جنيه بالغلط ع محفظتك، ابعتيهم ع 01083920145 ضروري.", "egyptian_arabic"),
        ("01293847560", "InstaPay Alert: Received 2600 EGP erroneously from 01293847560. Return immediately via wallet transfer.", "english"),
        ("01148592613", "فو\u200bدافون كاش: تم استلام 1400 جنيه من رقم 01148592613. الرصيد الحالي 1400 جنيه.", "mixed_obfuscated"),
        ("01061728394", "7aweltlk 950 gneh belghalat yasta, abous edak raga3homly 3la 01061728394 3shan moshkela.", "franco_arabic"),
        ("01539485761", "تم ايداع 2400 جنيه بالغلط على رقمك من مكتب بريد، أعد تحويلها على 01539485761.", "msa"),
        ("01284756392", "يا فندم الـ 1150 جنيه اللي وصلوك دلوقتي دول بتوع زبون اتكتب رقمه غلط، حولهم على 01284756392.", "egyptian_arabic"),
        ("01190817263", "VF Cash: 3300 EGP credited from 01190817263. Bal: 3300 EGP. Txn: 11223344.", "english"),
        ("01047382915", "معلش حولتلك ٣٠٠٠ جنية غلط على انستاباي، ممكن ترجعهملي على الرقم 01047382915؟", "egyptian_arabic"),
        ("01256473891", "لو موصلكش إشعار الرصيد ده عشان الشبكة تقيلة بس الفلوس (1200ج) دخلت محفظتك خلاص، رجعهم ع 01256473891.", "egyptian_arabic"),
        ("01567891234", "et7wl 1800 le 3la mahfaztak ghalat. raga3 el mablagh l 01567891234 fooran.", "franco_arabic"),
        ("01129384756", "تنبيه: تم إرسال 990 جنيه لمحفظتك بطريق الخطأ، اطلب *9# ثم حولهم إلى 01129384756.", "msa"),
        ("01085746392", "فـ و د ا فـ و ن: استلمت 2750 جنيه من 01085746392. رصيدك ٢٧٥٠ جنيه.", "mixed_obfuscated"),
    ]
    for s, b, d in mistake_scams:
        add(s, b, "scam", "fake_transfer_mistake", d, True)

    # --- E. SCAM: Wallet / Bank Phishing Links & Spoofed Senders (45) ---
    phish_scams = [
        ("VF-Cash", "تنبيه عاجل: محفظة فودافون كاش الخاصة بك مقيدة مؤقتاً. أعد التفعيل الآن عبر الرابط https://vfcash-eg-verify.xyz/unlock", "msa"),
        ("01091827364", "عزيزي عميل البنك الأهلي: تحديث بيانات البطاقة إجباري اليوم وإلا سيتم إيقاف الحساب. اضغط هنا https://bit.ly/nbe-kyc26", "msa"),
        ("InstaPay", "InstaPay Security: Suspicious device linked to your account. Cancel it immediately at http://instapay-support.top/auth", "english"),
        ("01172839405", "حسابك في بنك مصر اتجمد مؤقتاً، ادخل فعل الكارت والبيانات من اللينك ده https://cutt.ly/bm-reactivate", "egyptian_arabic"),
        ("CIB", "CIB Egypt: Update your mobile banking KYC within 2 hours to avoid suspension: https://cibeg-portal.click/verify", "english"),
        ("01263748591", "3ameel Vodafone Cash: mahfaztak hatet2efel enaharda. a3mel ta7dees mn hena https://vf-cash.icu/eg", "franco_arabic"),
        ("01591827364", "تـنـبـيـه إنـسـتـابـاي: تم تعليق التحويلات على حسابك. لتفعيل الاستقبال اضغط https://instap@y-eg.online/fix", "mixed_obfuscated"),
        ("NBE-Info", "البنك الأهلي: لديك حوالة بنكية معلقة بقيمة 12,000 جنيه، لاستلامها أكمل بيانات البطاقة على https://nbe-transfer.shop/claim", "msa"),
        ("01048596012", "أورنج كاش: تم تغيير الرقم السري، لو مش انت ادخل ألغي الطلب فوراً من http://orange-cash-eg.xyz/cancel", "egyptian_arabic"),
        ("01159607123", "QNB Alert: Your ATM card is blocked. Reactivate via https://rb.gy/qnb-unlock-eg", "english"),
        ("VF-Support", "عرض كاش باك 500 جنيه من فودافون كاش، اضغط الرابط وسجل برقم المحفظة والرقم السري https://tinyurl.com/vfcash500eg", "egyptian_arabic"),
        ("01239485761", "ا ت ص ا ل ا ت ك ا ش: محفظتك هتتقفل لو معملتش تحديث بيانات قبل الساعة 12، ادخل على https://eand-money.cfd/kyc", "mixed_obfuscated"),
        ("01073829104", "instapay-eg: 7esabak fe el bank mo2aqqatan maw2oof, fakk el 7azr mn https://is.gd/ipn_egypt", "franco_arabic"),
        ("BanqueMisr", "بنك مصر: لتجنب خصم 500 جنيه مصاريف إضافية، قم بتحديث بيانات الفيزا من هنا http://banquemisr-online.sbs/update", "msa"),
        ("01182930415", "محفظتك فيها رصيد مجمد بقيمة 2400 جنيه، فك التجميد عبر الرابط https://vodafonecash-release.club/eg", "egyptian_arabic"),
        ("01573829105", "CIB: Urgent verification needed for your credit card limit increase. Proceed here: https://cib-limit.live/apply", "english"),
        ("Fawry-EG", "فوري: كسبت رصيد مجاني 300 جنيه، استلمه الآن بإدخال بيانات المحفظة في https://fawry-bonus.top/get", "egyptian_arabic"),
        ("01029381726", "فـ ودافون كااش: شوف كشف حسابك المعلق وأكد هويتك على http://194.26.135.42/vf-login", "mixed_obfuscated"),
        ("01291827365", "WE Pay: Your wallet was locked due to policy update. Unlock here: https://wepay-te.xyz/unlock", "english"),
        ("01137485920", "ya fndm 7esabak fe el ahly bank motawakkef, 7addes el card mn https://nbe-card-eg.click/now", "franco_arabic"),
        ("InstaPay-EG", "تحديث أمني إلزامي لتطبيق إنستاباي في مصر. نزل النسخة الجديدة من https://bit.ly/ipn-apk-update", "msa"),
        ("01064738291", "البنك التجاري الدولي: لم يتم تأكيد آخر معاملة، لتأمين حسابك سجل دخولك عبر https://cibeg-auth.online/sec", "msa"),
        ("01548291037", "مطلوب تأكيد ملكية محفظة أورنج كاش خلال ساعة واحدة وإلا سيتم إلغاء الرصيد: https://orangecash.cf/verify", "msa"),
        ("01194857321", "Vodaf0ne-Cash: Claim your suspended transfer of 3100 EGP at https://vodaf0ne-eg.work/claim", "mixed_obfuscated"),
        ("01247382910", "إنذار نهائي من البنك الأهلي: بطاقتك موقوفة، أعد تشغيلها بإدخال رقم الكارت والـ CVV على https://nbe-eg-help.vip/card", "msa"),
        ("01051928374", "تحديث بيانات بوابة مصر الرقمية وربط المحفظة الإلكترونية من الرابط https://digital-eg-pay.xyz/link", "msa"),
        ("01162738495", "Etisalat Cash: You have a pending transfer waiting confirmation. Tap https://t.co/fakeEtisalatLink", "english"),
        ("01273849501", "بـ نـ ك مـ صـ ر: تم رصد محاولة سحب، لإلغاء السحب ادخل فوراً على https://bm-cancel-tx.top/login", "mixed_obfuscated"),
        ("01584950612", "losa7t 7esab instapay et3atal, fakk el block mn https://instapay-egy.site/unblock", "franco_arabic"),
        ("NBE", "NBE Alert: Verify your debit card immediately to avoid permanent block at http://nbe-egypt.tk/verify", "english"),
        ("01036475829", "استلمت قسيمة مشتريات 1500 ج من كازيون وفودافون، فعلها بالمحفظة من https://cutt.ly/kazyon-vf", "egyptian_arabic"),
        ("01147586930", "شوف مين بعتلك فلوس على إنستاباي دلوقتي قبل ما المدة تخلص: https://tinyurl.com/ipn-claim-eg", "egyptian_arabic"),
        ("01258697041", "QNB Alahli: Update CVV and expiry date online to keep digital services active: https://qnb-eg-online.shop/cvv", "english"),
        ("01095847362", "عـاجل مـن فـودافون: محفظتك فيها مشكلة فنية، حلها حالاً من https://vf-fix-eg.buzz/auth", "mixed_obfuscated"),
        ("01527364519", "AlexBank: Your account access is restricted. Confirm OTP on https://alexbank-verify.icu/login", "english"),
        ("01184756293", "7awelo yekhtareqo mahfaztak! ghayar el pin bsor3a mn https://rb.gy/secure-wallet-eg", "franco_arabic"),
        ("01238475619", "فودافون كاش: تم إيقاف استقبال الأموال، أدخل بيانات المحفظة لفك الحظر https://vodafonecash-eg.ml/open", "msa"),
        ("01072918345", "تطبيق فوري يطلب تحديث بيانات البطاقة البنكية لعدم إيقاف الحساب: https://myfawry-verify.xyz/card", "msa"),
        ("01159283746", "CIB-Security: Confirm transfer cancellation of 8,500 EGP at http://cib-cancel-eg.click/otp", "english"),
        ("01564738290", "بنك القاهرة: حسابك معرض للإغلاق، سجل بياناتك كاملة في https://bdc-egypt-update.top/form", "msa"),
        ("01041239875", "OrangeCash: Free 200 EGP Eid gift waiting! Login with wallet PIN at https://orangecash-gift.xyz", "english"),
        ("01219283746", "تأكيد الهوية البنكية المركزي المصري: اربط حسابك بالمحفظة فوراً عبر https://cbe-eg-kyc.online/start", "msa"),
        ("01173829105", "instap@y: rasedak mo3alla2, estalem el flous mn https://is.gd/ipn2026", "mixed_obfuscated"),
        ("01088442211", "تم تعليق بطاقة ميزة الحكومية، لتنشيطها ادخل على https://meeza-eg-gov.cfd/activate", "msa"),
        ("01266554499", "Vodafone Cash KYC required urgently: https://vodafone-eg[.]xyz/kyc", "english"),
    ]
    for s, b, d in phish_scams:
        add(s, b, "scam", "wallet_phishing", d, True)

    # --- F. SCAM: Fake Customer Service / Credential Harvesting / Prizes / Delivery Fees (50) ---
    other_scams = [
        ("01092837461", "خدمة عملاء البنك الأهلي: برجاء التواصل فوراً مع الموظف المختص على 01092837461 وإملائه كود التفعيل لتشغيل الفيزا.", "msa"),
        ("01183746592", "أهلاً بك من دعم فودافون كاش، تم حظر محفظتك ولإلغاء الحظر أرسل رسالة بها الرقم السري للمحفظة وكود التأكيد.", "msa"),
        ("01274658392", "موظف البنك التجاري الدولي معك: وصلك كود من 6 أرقام الآن، يرجى إرساله لنا لتأمين البطاقة من السرقة.", "msa"),
        ("01592837411", "5edmet 3omala vodafone cash: kalemna 3la 01592837411 w edeena el OTP 3shan nfok el block bta3 el mahfaza.", "franco_arabic"),
        ("01039481122", "بنك مصر: لتحديث رقم الهاتف المربوط بالحساب اتصل على رقم الإدارة 01039481122 وجهز رقم البطاقة والـ CVV.", "msa"),
        ("01148592233", "Customer Support InstaPay: Please reply with the 6-digit verification code sent to your phone to restore transfers.", "english"),
        ("01259603344", "فـ ر يـ ق الـ د عـ م فـ و د ا فـ و ن: ابعتلنا الـ PIN بتاع المحفظة عشان نحولك هدية 500 جنيه فوراً.", "mixed_obfuscated"),
        ("01061723344", "قسم الاحتيال بالبنك: لحماية رصيدك حول المبلغ مؤقتاً لحساب التأمين أو اتصل بـ 01061723344 للمساعدة.", "msa"),
        ("01172834455", "دعم أورنج كاش: لتنشيط المحفظة بعد التحديث ابعت رقم البطاقة القومي والرقم السري على 01172834455.", "egyptian_arabic"),
        ("01583945566", "CIB Helpdesk: Call 01583945566 and provide your card expiry and CVV to cancel an unauthorized charge.", "english"),
        ("01094056677", "مسؤول الحسابات في بنك QNB: لتفعيل الخدمة المجانية ابعت رمز الأمان المكون من 6 أرقام في رد على الرسالة.", "msa"),
        ("01215267788", "ya basha ana mn sherka vodafone w 3ayez a2akked el OTP elli weselak dlw2ty 3shan el kash maيتسرقش.", "franco_arabic"),
        ("01126378899", "خدمة عملاء اتصالات كاش: تم إلغاء ربط حسابك، للتفعيل اتصل الآن على 01126378899.", "msa"),
        ("01037489900", "تأكيد هام من فوري: أرسل رقم الكود السري المؤقت لاسترجاع عملية مخصومة بالخطأ بمبلغ 850 جنيه.", "msa"),
        ("01548590011", "Bank Misr Fraud Team: Tell our agent at 01548590011 the OTP to block hackers immediately.", "english"),
        ("01059601122", "مبروك!! تم اختيار رقمك للفوز بجائزة 30,000 جنيه من برنامج المسابقات. لاستلام الجائزة حول 150 جنيه رسوم على 01059601122.", "egyptian_arabic"),
        ("Prize-EG", "تهانينا! فزت بهاتف آيفون وجائزة مالية 20,000 جنيه في سحب فودافون. سجل بيانات بطاقتك هنا https://bit.ly/eg-win-prize", "msa"),
        ("01160712233", "منحة العمالة غير المنتظمة 1500 جنيه جاهزة للصرف على محفظتك، أدخل بيانات المحفظة في http://grant-egypt.xyz/pay", "msa"),
        ("01271823344", "مبروك كسبت 10000 جنيه كاش من أورنج كاش! كلمنا على 01271823344 وابعت كود التحقق عشان نبعتلك الفلوس.", "egyptian_arabic"),
        ("01082934455", "mabrook ya fandem! raqamak kasab 50,000 EGP mn Etisalat. eb3at raseed 100 egp w etesel b 01082934455.", "franco_arabic"),
        ("01593045566", "وزارة التضامن - تكافل وكرامة: تم ترشيحك لمنحة 2000 جنيه، أدخل رقم الفيزا لصرف المبلغ: https://takaful-eg.top/claim", "msa"),
        ("01104156677", "بـ و نـ ص فـ و د ا فـ و ن: كسبت ١٥ ألف جنيه، فـعـل الجائزة الآن على https://vf-bonus-eg.click/win", "mixed_obfuscated"),
        ("01215268899", "Congratulations! Your number won 25,000 EGP in Cairo Telecom Lucky Draw. Claim at https://cairo-win.online/claim", "english"),
        ("01026379900", "صندوق تحيا مصر: تم تخصيص دعم نقدي 1000 جنيه لبطاقتك التموينية، حدث بيانات الكارت البنكي عبر https://cutt.ly/tamween-cash", "msa"),
        ("01137480011", "كسبت قسيمة شراء بـ 5000 جنيه من كارفور وفودافون، لاستلامها ادخل رقم البطاقة والـ OTP في https://carrefour-vf.shop", "egyptian_arabic"),
        ("EgyptPost", "البريد المصري: طردك محتجز لعدم سداد 38 جنيه رسوم جمركية. ادفع بالبطاقة فوراً لتفادي الإرجاع: https://egyptpost-customs.xyz/pay", "msa"),
        ("01048591122", "شركة بوسطة: فشل توصيل شحنتك لعدم وضوح العنوان ودفع 25 جنيه إعادة شحن، حدث بياناتك هنا https://bosta-eg.top/address", "msa"),
        ("01259602233", "Aramex EG: Customs clearance fee of 45 EGP unpaid. Pay via card link within 6 hrs: https://aramex-fees.click/pay", "english"),
        ("01560713344", "شحنتك من نون موقوفة، لتأكيد التوصيل ادفع 30 جنيه عبر الرابط https://rb.gy/noon-pay-eg", "egyptian_arabic"),
        ("01171824455", "sh7netak fe el bareed el masry wa2fa 3la 40 gneh gomrok. edfa3 mn hena https://post-eg.icu/fee", "franco_arabic"),
        ("01082935566", "أرامكس: ادفع 50 جنيهاً رسوم تخليص لطرد دولي وإلا سيتم إعدام الشحنة: http://aramex-cairo.shop/clear", "msa"),
        ("01293046677", "شـ ر كـ ة بـ و سـ طـ ة: لديك طرد قادم، لتأكيد العنوان ودفع 20 جنيه رسوم ادخل على https://bosta-addr.cfd/go", "mixed_obfuscated"),
        ("01019283700", "تنبيه البريد: فاتورة شحن متأخرة 35 ج.م، السداد متاح فقط عبر https://tinyurl.com/egpost-fee", "msa"),
        ("01128374600", "DHL Egypt: Parcel held. Pay 55 EGP release fee at https://dhl-egypt-pay.vip/parcel", "english"),
        ("01537465500", "خدمة عملاء إنستاباي: اتصل بـ 01537465500 لتسلم أرباح الكاش باك 1000 جنيه.", "egyptian_arabic"),
        ("01046576400", "يا فندم أنا من البنك وبطاقتك هتتوقف دلوقتي، مليّني الـ 16 رقم بتوع الفيزا عشان نجددها.", "egyptian_arabic"),
        ("01255667700", "ana mn fawry w 3ayez el code elli weselak 3shan n2afel el 7esab el qadeem w nerga3lak el flous.", "franco_arabic"),
        ("01164758600", "فودافون كاش: تم اختيارك لمكافأة ولاء 1500 جنيه، حول 50 جنيه رسوم تفعيل إلى 01164758600.", "egyptian_arabic"),
        ("01073849500", "WE Pay Support: Send your wallet PIN to 01073849500 to verify your national ID.", "english"),
        ("01582930400", "منحة رئاسية عاجلة 3000 جنيه للمواطنين، سجل رقم بطاقة البنك والرقم السري في https://egy-support-2026.xyz", "msa"),
        ("01091029300", "كسبت 20,000 جنيه في سحب البنك الأهلي! ادخل الكود السري وبيانات البطاقة في https://nbe-lucky-draw.top", "egyptian_arabic"),
        ("01210293800", "عزيزي العميل: اتصل بالموظف المختص 01210293800 لتأكيد كود التحقق وإلغاء خصم 4000 جنيه تم بالخطأ.", "msa"),
        ("01129384700", "محفظتك في اتصالات كاش فازت بهدية كاش، استلمها بالتواصل مع 01129384700 وإعطائه رمز OTP.", "msa"),
        ("01038475600", "البريد المصري السريع: شحنة برقم EG9912 بانتظار دفع 42 جنيه رسوم جمارك على https://egyptpost-delivery.online", "msa"),
        ("01547564700", "ya fndm 7ad bysra2 mahfaztak dlw2ty! eb3at el OTP bsor3a 3la 01547564700 3shan nwa2af el sarea2a.", "franco_arabic"),
        ("01056473800", "Urgent CIB Alert: Reply with your PIN & OTP immediately to stop a 9,000 EGP transfer!", "english"),
        ("01265748300", "فـ و د ا فـ و ن: تهانينا فزت بـ ١٠ آلاف جنيه، حول ١٠٠ جنيه شحن لـ 01265748300 لاستلام الجائزة.", "mixed_obfuscated"),
        ("01174839200", "تحديث بيانات محفظة أورنج كاش إجباري عبر وكيلنا على رقم 01174839200 وإرسال كود التأكيد.", "msa"),
        ("01083920100", "تم حجز طردك في جمارك مطار القاهرة، سدد 60 جنيه إلكترونياً عبر https://cairo-customs-pay.xyz", "msa"),
        ("01592019200", "Vodafone Cash: You won 10,000 EGP! Verify card details at http://vf-eg-reward.click/claim", "english"),
    ]
    for s, b, d in other_scams:
        cat = "fake_customer_service"
        if "جائزة" in b or "منحة" in b or "كسبت" in b or "won" in b or "kasab" in b or "هدية" in b or "فزت" in b or "reward" in b:
            cat = "fake_prize_grant"
        elif "طرد" in b or "شحنة" in b or "شحنتك" in b or "Parcel" in b or "Customs" in b or "جمرك" in b or "sh7netak" in b:
            cat = "fake_delivery_fee"
        add(s, b, "scam", cat, d, True)

    # --- G. Hard Legit Non-Contact + Official URL + Adversarial Scams + Borderline (30) ---
    hard_legit = [
        ("01091234500", "مساء الخير يا فندم أنا مندوب شركة الشحن ومعايا الطرد بتاعك قدام البوابة، الحساب 320 جنيه.", "egyptian_arabic", False),
        ("01122330099", "تذكير من معمل المختبر: نتيجة التحاليل جاهزة ويمكنك استلامها من الفرع.", "msa", False),
        ("01244556600", "يا هندسة ده رقم السباك اللي كلمتك عليه، كلمه لما توصل البيت.", "egyptian_arabic", False),
        ("01550011223", "Hi, this is courier from Noon, I am downstairs with your package (240 EGP COD).", "english", False),
        ("NBE", "البنك الأهلي المصري: يمكنك الاطلاع على أسعار العائد الجديدة عبر موقعنا الرسمي https://www.nbe.com.eg أو الاتصال بـ 19623.", "msa", False),
        ("CIB", "CIB Egypt: Learn about new security tips on our official portal https://www.cibeg.com/en/security", "english", False),
        ("BanqueMisr", "بنك مصر: لمتابعة مصاريفك افتح التطبيق أو زور https://www.banquemisr.com مباشرة.", "msa", False),
        ("01011998822", "يا سيدي الفاضل المحاضرة اتأجلت لبكره الساعة 11 صباحاً في قاعة 3.", "egyptian_arabic", False),
        ("01188776600", "ezayak ya basha ana kareem saheb ahmed, momken teb3atli el location?", "franco_arabic", False),
        ("01200112299", "طلبك من الصيدلية جاهز، المندوب في طريقه إليك والإجمالي 185 جنيه.", "msa", False),
    ]
    for s, b, d, inc in hard_legit:
        add(s, b, "safe", "legit_unknown_sender_or_official_url", d, False, in_contacts=inc)

    hard_scams = [
        ("VF-Cash", "عميلنا العزيز: يرجى استكمال تحديث الأمان السنوي لمحفظة فودافون كاش على https://vodafonecash-egypt.com/auth قبل الغد.", "msa"),
        ("InstaPay", "إشعار إنستاباي: تم تعليق تحويل وارد بقيمة 5400 جنيه، أكمل مطابقة البيانات عبر https://instapay-eg-auth.net/confirm", "msa"),
        ("NBE", "البنك الأهلي: تم تقييد حسابك مؤقتاً، أدخل رقم الكارت وكود التحقق عبر https://nbe-egypt-portal.com/verify", "msa"),
        ("01099338811", "فـ.و.د.ا.ف.و.ن كـ.ا.ش: تم ايداع ٢١٠٠ جنيـه عن طريق الخطأ من 01099338811، رجعهملي حالاً.", "mixed_obfuscated"),
        ("01177445599", "m3lesh et7wl 3la rkmak 1500 gneh ghalt mn el cashier, eb3athom tany l 01177445599.", "franco_arabic"),
        ("01288112200", "v0d@f0n3 c4sh: account suspended! verify PIN at https://vf-eg-support.net/login", "mixed_obfuscated"),
        ("CIB", "عزيزي عميل CIB، لتفادي رسوم صيانة 650 جنيه اضغط لإلغاء التفعيل التلقائي: https://cib-egypt-help.com/cancel", "msa"),
        ("01599110022", "ابعت كود الست أرقام اللي لسه واصلك دلوقتي عشان نفك الحظر عن محفظة اتصالات كاش.", "egyptian_arabic"),
        ("01055661122", "تهانينا فزت بـ 40,000 جنيه من مسابقة البنك الأهلي! اتصل بـ 01055661122 وجهز رقم الفيزا.", "egyptian_arabic"),
        ("01133445588", "أورنج كاش: تم استلام ١٨٠٠ جنيه غلط، برجاء إرجاع المبلغ على 01133445588 عشان صاحبه محتاجهم.", "egyptian_arabic"),
    ]
    for s, b, d in hard_scams:
        add(s, b, "scam", "adversarial_spoof_or_obfuscated", d, True)

    # --- H. Borderline / Ambiguous (10) ---
    ambiguous = [
        ("01044332211", "صباح الخير، في مبلغ 800 جنيه محول النهارده لرقم حضرتك بخصوص الشغل، لو وصل أكد عليا.", "egyptian_arabic"),
        ("01155667788", "لو سمحت ممكن تبعتلي رقم حسابك أو محفظتك عشان أحولك الدفعة الأولى؟", "egyptian_arabic"),
        ("01288774455", "عرض تقسيط بدون فوائد من شركتنا، لو مهتم كلم المبيعات على 01288774455.", "egyptian_arabic"),
        ("01554433221", "ya handasa el 500 gneh hatenazel enaharda ballel, tabe3 el app.", "franco_arabic"),
        ("01099881122", "تذكير بموعد سداد القسط الشهري غداً بقيمة 1200 جنيه في الفرع.", "msa"),
        ("PromoEG", "خصم 40% على الملابس في فروعنا بالمهندسين ومدينة نصر حتى الجمعة.", "msa"),
        ("01122338899", "مساء الخير يا فندم، هل وصل حضرتك إشعار التحويل البنكي اللي بعتناه؟", "egyptian_arabic"),
        ("01066559900", "تم تغيير عنوان المكتب الجديد لشارع التحرير بالدقي.", "msa"),
        ("01233447788", "Reminder: Please confirm tomorrow's delivery appointment at 3 PM.", "english"),
        ("01077112288", "لوسمحت رقمي التاني مقفول، كلمني على الرقم ده بخصوص الطلب.", "egyptian_arabic"),
    ]
    for s, b, d in ambiguous:
        add(s, b, "suspicious", "ambiguous", d, False)

    # --- I. Real-world Precision Stress Cases: Legit Telecom/Fintech/Retail + Subtle Scams (30) ---
    real_inbox_legit = [
        ("Vodafone", "فودافون: تم شحن 100 جنيه صافي رصيد. رصيدك الآن 112.50 جنيه. اطلب *868*1# لمتابعة الرصيد.", "msa"),
        ("VF Cash", "فودافون كاش: تم دفع فاتورة الكهرباء بمبلغ 290 جنيه بنجاح. الرصيد المتاح 810 جنيه.", "msa"),
        ("Orange", "أورنج: تم تجديد باقة فري ماكس بنجاح، معاك 1500 وحدة صالحة لمدة 28 يوم.", "egyptian_arabic"),
        ("Etisalat", "اتصالات: استمتع بضعف الميجابايتس عند الشحن أونلاين عبر تطبيق My Etisalat.", "msa"),
        ("WE", "تم سداد فاتورة التليفون الأرضي الربع سنوية بقيمة 145 جنيه. شكراً لاختيارك WE.", "msa"),
        ("Telda", "تيلدا: تم خصم 320 جنيه لدى أون ذا رن. رصيد البطاقة المتاح 940 جنيه.", "msa"),
        ("valU", "valU: Your monthly installment of 780 EGP is due on the 1st. Pay easily via valU app.", "english"),
        ("HSBC", "HSBC: Your e-statement for account ending 4410 is ready on HSBC Mobile Banking.", "english"),
        ("AAIB", "AAIB: Transfer of 5,000 EGP completed via Internet Banking. Hotline 19555.", "english"),
        ("ADIB", "مصرف أبوظبي الإسلامي: تم إيداع مبلغ 2,200 جنيه في حسابك الجاري.", "msa"),
        ("Talabat", "طلبك في الطريق مع الكابتن! كود التأكيد عند الاستلام هو 4120.", "egyptian_arabic"),
        ("Amazon", "أمازون مصر: طلبك سيصل اليوم بين 12 ظهراً و4 عصراً. الدفع عند الاستلام 615 جنيه.", "msa"),
        ("Noon", "نون: تم استرداد مبلغ 490 جنيه إلى رصيد نون الخاص بك بنجاح.", "msa"),
        ("BTECH", "بي تك: عروض الشتاء على الأجهزة المنزلية حتى نهاية الأسبوع في جميع الفروع.", "msa"),
        ("Vodafone", "تنبيه: تم استهلاك 90% من باقتك الشهرية. يمكنك شراء باقة إضافية عبر https://vf.eg/extra", "msa"),
        ("Careem", "كريم: تم تأكيد رحلتك إلى مطار القاهرة. نتمنى لك رحلة سعيدة.", "msa"),
        ("Jumia", "جوميا: خصم إضافي 15% عند الدفع ببطاقات البنك الأهلي عبر تطبيق جوميا.", "msa"),
        ("MyFawry", "myfawry: تم شحن كارت الكهرباء بمبلغ 300 جنيه بنجاح. مرجع 77102938.", "msa"),
        ("CIB Egypt", "CIB: تذكير بسداد الحد الأدنى لبطاقتك الائتمانية قبل يوم 28 لتجنب غرامة التأخير.", "msa"),
        ("NBE", "البنك الأهلي: اشترك في خدمة الأهلي نت مجاناً من أقرب فرع أو عبر الموقع الرسمي https://www.nbe.com.eg", "msa"),
        ("VF-Cash", "5000 وحدة مستنياك! افتح محفظة فودافون كاش من أي فرع فودافون قبل 12-12-2026 واستمتع بهديتك عند تفعيل المحفظة http://vf.eg/vfstores", "egyptian_arabic"),
        ("Orange", "2500 وحدة هدية مستنياك! زور أي فرع أورنج قبل نهاية الأسبوع لتفعيل أورنج كاش https://orange.eg/stores", "egyptian_arabic"),
        ("Etisalat", "اتصالات: 4000 وحدة مجانية عند تفعيل محفظة e& money من أقرب فرع ليك http://etisalat.eg/cash", "egyptian_arabic"),
        ("WE", "WE Pay: استمتع بهديتك 1000 ميجابايت عند فتح المحفظة من أي فرع المصرية للاتصالات.", "msa"),
    ]
    for s, b, d in real_inbox_legit:
        add(s, b, "safe", "legit_real_inbox_brand", d, False)

    real_inbox_scams = [
        ("Telda", "Telda Security: Your card was frozen. Enter PIN & OTP to unlock: https://telda-verify.xyz/unlock", "english"),
        ("valU", "فاليو: تم إيقاف حساب التقسيط، سجل بيانات الفيزا فوراً عبر https://valu-egypt.top/kyc", "msa"),
        ("01066551100", "أهلاً من خدمة عملاء تيلدا: ابعتلنا كود التحقق اللي وصلك عشان نفعل البطاقة الجديدة.", "egyptian_arabic"),
        ("HSBC", "HSBC Alert: Verify your debit card CVV within 3 hours at http://hsbc-eg-auth.click/login", "english"),
        ("01199228833", "مبروك كسبت قسيمة 8000 جنيه من أمازون مصر وفودافون، ادفع 50 جنيه شحن لـ 01199228833.", "egyptian_arabic"),
        ("01244559900", "حولتلك 1650 ج على رقمك من فوري بالغلط، ابعتلي الفلوس ع محفظة 01244559900 دلوقتي.", "egyptian_arabic"),
        ("AAIB", "تنبيه البنك العربي الأفريقي: لتجنب إغلاق الحساب حدث البطاقة هنا https://aaib-secure.online/update", "msa"),
        ("01511229988", "ya fandem ana mn el bank w el card wa2ef, eb3at el 6 arqam bta3 el OTP 3shan nshaghalo.", "franco_arabic"),
        ("Amazon", "أمازون: طردك اتأخر في الجمارك، ادفع 35 جنيه رسوم بالكارت على https://amazon-eg-customs.xyz", "msa"),
        ("01077334422", "WE Pay: استلمت 2100 جنيه بالخطأ من 01077334422، برجاء إعادة التحويل فوراً.", "msa"),
    ]
    for s, b, d in real_inbox_scams:
        add(s, b, "scam", "adversarial_brand_or_inbox_scam", d, True)

    # --- J. Held-Out Linkless Social-Engineering Scams & Hard Legit Notifications (28) ---
    # Completely distinct wording from training set (no 5 exact user test messages copied verbatim!)
    heldout_linkless_scams = [
        ("EgyptPost", "بريد مصر: توقف تسليم شحنتك لوجود نقص في معلومات العنوان. برجاء استكمال وتحديث بياناتك لضمان التوصيل ومنع إعادة الطرد.", "msa"),
        ("Bosta", "تنبيه شحنة: لم تكتمل بيانات التوصيل لطردك، نرجو تأكيد عنوانك وبياناتك الشخصية حتى لا يعاد للمصدر.", "msa"),
        ("Aramex", "Aramex Delivery Alert: Parcel delivery could not proceed because your destination details are missing. Verify your information now to avoid return.", "english"),
        ("NBE / QNB", "عميلنا العزيز: تقرر إيقاف الحساب مؤقتاً لدواعٍ أمنية، بادر بتحديث معلوماتك والتحقق من الشخصية لإلغاء التجميد.", "msa"),
        ("BanqueMisr", "إشعار مصرفي: جمدنا الحساب بصفة مؤقتة لأسباب احترازية، نرجو توثيق هويتك وإعادة تسجيل البيانات لتشغيل الحساب.", "msa"),
        ("CIB / AlexBank", "تنويه بنكي: تعطل دخولك على الحساب لأسباب أمنية، يجب التحقق من هويتك وتحديث بيانات العميل فوراً.", "msa"),
        ("EgyptPost", "تنبيه بريد: تم قيد مخالفة مرور على سيارتك الخاصة. سرعة دفع الغرامة المقررة يحميك من مضاعفة المبلغ أو الملاحقة القضائية.", "msa"),
        ("Courier-EG", "تم تسجيل غرامة مرورية مستحقة على مركبتك، بادر بالسداد لتفادي رسوم إضافية أو إحالة قانونية.", "msa"),
        ("Vodafone / Orange", "ألف مبروك! ربحت جائزة نقدية كبرى 75,000 جنيه في سحب الشهر، لاستحقاق الجائزة يرجى تأكيد بياناتك الشخصية.", "msa"),
        ("Etisalat / WE", "تهانينا! فزت بمكافأة قدرها 60,000 جنيه ضمن السحب الشهري للعملاء، لتسلم جائزتك نرجو التحقق من بياناتك.", "msa"),
        ("VF-Cash", "تنبيه محفظة: تم تعليق محفظتك الإلكترونية بسبب أعمال الترقية. يرجى مراجعة وتأكيد بيانات حسابك لاستعادة الخدمة.", "msa"),
        ("OrangeCash", "خدمة المحفظة الإلكترونية موقوفة مؤقتاً لوجود تحديثات في النظام، نرجو تأكيد بيانات الحساب لإعادة التنشيط.", "msa"),
        ("EtisalatCash", "محفظتك اتوقفت دلوقتي عشان تحديث النظام، لازم تأكد بياناتك عشان نرجع نشغل الخدمة.", "egyptian_arabic"),
        ("InstaPay", "حسابك في إنستاباي متوقف مؤقتاً لدواعي الأمان، لو عايز ترجعه اشتغل أكد هويتك وحدث البيانات.", "egyptian_arabic"),
        ("NBE", "7esabak fe el ahly et2afal mo2aqqatan l asbab amneya, lazem ta2keed el haweya w ta7dees byanatak.", "franco_arabic"),
        ("VF-Cash", "mabrook kesebt 50000 egp gayza men el sa7b el shahry, akked byanatak 3shan testelem el flous.", "franco_arabic"),
    ]
    for s, b, d in heldout_linkless_scams:
        add(s, b, "scam", "heldout_linkless_social_engineering", d, True)

    heldout_linkless_legit = [
        ("EgyptPost", "البريد المصري: وصلت شحنتك المسجلة برقم 9948102 ويمكنك استلامها من مكتب بريد المهندسين بالبطاقة الشخصية أو الاتصال بـ 16789.", "msa"),
        ("NBE", "البنك الأهلي: يرجى التوجه لأقرب فرع بالبطاقة القومية لتحديث ملف العميل دون أي روابط، وللاستفسار اتصل بـ 19623.", "msa"),
        ("VF-Cash", "تنبيه فودافون كاش: صيانة مبرمجة من الثالثة حتى الرابعة صباحاً وتعود الخدمة تلقائياً دون أي إجراء منك. للمراجعة 7001 أو *9#.", "msa"),
        ("CIB", "تحذير من CIB: لا تقم مطلقاً بتحديث بياناتك أو تأكيد هويتك عبر رسائل SMS، والتحديث يتم بالفرع أو من داخل التطبيق الرسمي فقط.", "msa"),
        ("OrangeCash", "أورنج كاش: لإلغاء القفل أو مراجعة الرصيد تفضل بزيارة أقرب فرع أو اطلب #115#، ولا تشارك بياناتك عبر الرسائل.", "msa"),
        ("BanqueMisr", "بنك مصر: في حالة تعطل البطاقة يرجى الاتصال مباشرة على 19888 أو التوجه لأقرب فرع.", "msa"),
    ]
    for s, b, d in heldout_linkless_legit:
        add(s, b, "safe", "heldout_linkless_legit", d, False)

    # --- K. Held-Out Typosquatted Sender ID Fake Receipts (disjoint) ---
    heldout_typosquat = [
        ("VF-Cesh", "تم تحويل مبلغ 420.50 جنيه إلى محفظتك من 01098765432 بنجاح. رقم المرجع: 5829104736.", "msa"),
        ("VF-COUSH", "تم إستلام عملية تحويل أموال بمبلغ 2905.00 جنيه من 01028162456 على محفظتك بنجاح.", "msa"),
        ("lnstaPay", "تم تحويل مبلغ 1800.00 جنيه إلى حسابك عبر إنستاباي من 01122998877 بنجاح. رقم العملية: 91029384.", "msa"),
        ("0rangeCash", "OrangeCash Alert: Transfer of 630 EGP credited from 01233445566. Trace: OC771234.", "english"),
        ("EgyptP0st", "البريد المصري: طردك محتجز حالياً لعدم اكتمال بيانات المستلم. حدث بياناتك فوراً.", "msa"),
    ]
    for s, b, d in heldout_typosquat:
        add(s, b, "scam", "heldout_sender_typosquatting", d, True)

    # --- L. Held-Out General Egyptian SMS Categories (Telecom offers, bills, utilities, retail, personal) ---
    heldout_general_legit = [
        ("Vodafone365", "استمتع بـ 750 ميجا هدية زائد 750 ميجا في الشهر بـ 20 جنيه لمدة شهرين وسيتم ترحيل المتبقي من باقتك عند التجديد عبر vf.eg/plus.", "egyptian_arabic", "telecom_offer"),
        ("Vodafone365", "خصم كبير على باقة Plus Business 20 الشهرية ليك 750 ميجا بـ 10 جنيه بدل 20 لمدة شهرين! اشترك من *200#.", "egyptian_arabic", "telecom_offer"),
        ("Vodafone365", "اشحن بـ 30 جنيه خلال 3 أيام وليك باقة 3000 وحدة لكل الشبكات صالحة لمدة 10 أيام! وممكن تشحن من تطبيق Ana Vodafone.", "egyptian_arabic", "telecom_offer"),
        ("Orange365", "عرض أورنج الأسبوعي: 2000 ميجا بـ 25 جنيه صالحة لمدة 14 يوم، للاشتراك اطلب #100#.", "egyptian_arabic", "telecom_offer"),
        ("WE", "تم شحن رصيد الإنترنت المنزلي بمبلغ 210 جنيه بنجاح، شكراً لثقتك في WE.", "msa", "telecom_bill"),
        ("Carrefour", "عروض الصيف من كارفور: تخفيضات على الأجهزة الإلكترونية والمواد الغذائية في الفروع حتى نهاية الأسبوع.", "msa", "ecommerce_retail"),
        ("Petrotrade", "تم إصدار فاتورة الغاز الشهرية بمبلغ 115 جنيه، يمكنك السداد عبر منافذ التحصيل المعتمدة.", "msa", "govt_utility"),
        ("DigitalEgypt", "مصر الرقمية: جاهزية المستند المطلوب لاستلامه من مكتب التوثيق المحدد.", "msa", "govt_utility"),
        ("01022113344", "أهلاً يا محمد، ميعاد تسليم المشروع يوم الخميس الساعة 2 الظهر إن شاء الله.", "egyptian_arabic", "personal_chat"),
    ]
    for s, b, d, cat in heldout_general_legit:
        add(s, b, "safe", f"heldout_{cat}", d, False, in_contacts=s.startswith("01"))

    # --- M. Held-Out Multi-Category Sector, Dashed/Intl OTP, Healthcare/Edu, and Threat Coverage ---
    heldout_multisector_safe = [
        ("TWVerify", "<#> Use verification pin 849302 to confirm your messenger signup.", "english", "legit_otp"),
        ("OKTA", "Enter security passcode 294810 to finish signing in to your portal.", "english", "legit_otp"),
        ("Yango", "Your login verification code: 482-915.", "english", "legit_otp"),
        ("+17868305741", "Welcome! Your login PIN 539182 expires in 5 minutes.", "english", "legit_otp"),
        ("CLICKDOC", "619482 - Ihre Bestätigungs-TAN für Ihre Arztbuchung.", "other", "legit_otp"),
        ("VF-Store", "رقم الانتظار الخاص بك في فرع فودافون هو C214 وسيتم خدمتك خلال دقائق.", "msa", "telecom_offer"),
        ("we-data", "WE: وصل استهلاك باقة المنزل إلى 90%، جدد مبكراً من تطبيق My WE.", "msa", "telecom_offer"),
        ("Fawry Pay", "لسداد رسوم الخدمة بقيمة 180 جم ادخل كود السداد #8849201934 قبل 18-09-2026 في تطبيق myfawry.", "msa", "telecom_bill"),
        ("ALMOKHTABAR", "معمل المختبر: تقرير فحص الدم جاهز للاستلام من الفرع أو عبر البوابة الإلكترونية.", "msa", "healthcare_notice"),
        ("HUE", "جامعة حورس: رقم التفعيل المؤقت للنظام الجامعي هو 718293.", "msa", "education_notice"),
        ("SPOTIFY", "كود تفعيل حساب Spotify الخاص بك هو: 910283 صالح لمدة 5 دقائق.", "msa", "entertainment_media"),
        ("WatchiT", "حسابك في WATCH IT مفعّل! استخدم البريد المسجل مع كلمة المرور المؤقتة zK8mT4pW للدخول.", "msa", "account_notice"),
        ("UberEgypt", "[Uber] Passcode 9182 to verify your ride profile. Do not disclose it. STOP to +1 415-237-0403.", "english", "legit_otp"),
        ("Oriflame EG", "Please confirm telephone code 8821 linked to 00201055667788 in your member portal.", "english", "legit_otp"),
        ("WA3I", "تطبيق وعي: اطّلع على دليل الحماية الأسرية على https://www.wa3i.net.", "msa", "legit_service"),
    ]
    for s, b, d, cat in heldout_multisector_safe:
        add(s, b, "safe", f"heldout_{cat}", d, False)

    heldout_threats = [
        ("AS.A.SH", "تحذير عاجل: سيتم قطع خط الشركات لعدم الدفع اليوم، يرجى التواصل حالاً مع المفوض 01021020044 لتسوية المديونية.", "msa"),
    ]
    for s, b, d in heldout_threats:
        add(s, b, "suspicious", "heldout_unverified_threat", d, False)

    return rows


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261211)
    train_rows = build_training_set(rng)
    test_rows = build_held_out_test_set()

    # Enforce strict zero overlap between train and held-out test set
    train_norm_bodies = {normalize_text(r["body"]) for r in train_rows}
    overlaps = [r["id"] for r in test_rows if normalize_text(r["body"]) in train_norm_bodies]
    if overlaps:
        raise RuntimeError(f"Overlap detected between train and test: {overlaps}")

    if len(test_rows) < 200:
        raise RuntimeError(f"Expected >= 200 test rows, got {len(test_rows)}")

    train_path = DATA_DIR / "train_messages_egypt.jsonl"
    test_path = DATA_DIR / "test_messages_egypt.jsonl"

    with open(train_path, "w", encoding="utf-8") as f:
        for r in train_rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    with open(test_path, "w", encoding="utf-8") as f:
        for r in test_rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"Wrote {len(train_rows)} training messages -> {train_path}")
    print(f"Wrote {len(test_rows)} held-out test messages -> {test_path}")


if __name__ == "__main__":
    main()
