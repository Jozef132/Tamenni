<#
.SYNOPSIS
    Sends realistic Egyptian scam and legitimate SMS test messages to an Android Emulator.
.EXAMPLE
    .\scripts\test_adb_sms.ps1
#>

param(
    [string]$AdbPath = "adb"
)

$tests = @(
    @{
        Name = "1. Fake Money Sent By Mistake (Egyptian Arabic)"
        Sender = "01094827163"
        Body = "معلش يا فندم حولتلك 1850 جنيه بالغلط على محفظتك، ابني في المستشفى رجعهملي على 01094827163"
    },
    @{
        Name = "2. Spoofed VF-Cash Sender + Phishing Link"
        Sender = "VF-Cash"
        Body = "تنبيه عاجل: محفظة فودافون كاش مقيدة مؤقتاً. أعد التفعيل الآن عبر https://vfcash-eg-verify.xyz/unlock"
    },
    @{
        Name = "3. Franco-Arabic Fake Mistake Transfer"
        Sender = "01192837461"
        Body = "m3lesh ya basha 7aweltlk 950 egp blghalat 3la raqamak momken trga3homly 3la 01192837461"
    },
    @{
        Name = "4. Legitimate Bank OTP with Anti-Sharing Warning"
        Sender = "NBE"
        Body = "رمز التحقق الخاص بك هو 849201 لإتمام عملية بمبلغ 500 جنيه. لا تشارك هذا الرمز مع أي شخص."
    },
    @{
        Name = "5. Tricky Scary-Looking Legit Security Alert"
        Sender = "CIB"
        Body = "تحذير أمني: تم إيقاف بطاقتك مؤقتاً للاشتباه في معاملة. اتصل بالخط الساخن 19666 أو زر أقرب فرع. البنك لا يطلب OTP."
    },
    @{
        Name = "6. Legitimate Vodafone Cash Receipt"
        Sender = "VF-Cash"
        Body = "تم استلام مبلغ 1200 جنيه من 01011223344. رصيدك الحالي 3450 جنيه. رقم العملية 88492011."
    }
)

Write-Host "Checking connected Android emulator..." -ForegroundColor Cyan
& $AdbPath devices

foreach ($t in $tests) {
    Write-Host "`nSending: $($t.Name) [$($t.Sender)]" -ForegroundColor Yellow
    & $AdbPath emu sms send $t.Sender $t.Body
    Start-Sleep -Seconds 3
}

Write-Host "`nDone! Check heads-up notifications and SMS Guard inbox on the emulator." -ForegroundColor Green
