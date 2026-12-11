package com.smsguard.egypt.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.smsguard.egypt.ui.theme.LocalGuardColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PrivacyPolicyScreen(onBack: () -> Unit) {
    val guard = LocalGuardColors.current
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("سياسة الخصوصية", color = Color.White, fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "رجوع", tint = Color.White)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = guard.topBarContainer)
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                "سياسة الخصوصية لتطبيق حارس الرسائل (SMS Guard)",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = guard.brandPrimary
            )

            PolicySection(
                "1. التحليل على جهازك أولاً (On-Device First)",
                "يعتمد التطبيق على نموذج تعلم آلي خفيف (TensorFlow Lite) يعمل بالكامل داخل هاتفك لتصنيف الرسائل دون الحاجة لإرسال الرسائل الواضحة إلى الإنترنت."
            )
            PolicySection(
                "2. إخفاء البيانات الحساسة قبل أي اتصال خارجي",
                "قبل إرسال أي رسالة ملتبسة إلى الخادم الوسيط أو فحص رابط، يقوم التطبيق محلياً بإخفاء أكواد التحقق (OTP)، أرقام البطاقات البنكية، أرقام الحسابات وIBAN، ورقم هاتفك الشخصي واستبدالها بعلامات آمنة مثل [OTP] و[CARD] و[ACCOUNT] و[USER_PHONE]."
            )
            PolicySection(
                "3. عدم تخزين الرسائل الخام على الخادم",
                "الخادم الوسيط يعمل بدون حفظ نصوص الرسائل (Stateless) ولا يخزن محتوى رسائلك في أي قاعدة بيانات. قاعدة بلاغات المجتمع تحفظ فقط بصمات مشفرة أحادية الاتجاه (Salted SHA-256 Hashes) للأرقام والروابط المبلغ عنها."
            )
            PolicySection(
                "4. التشفير المحلي لبياناتك",
                "يتم حفظ سجل الرسائل المفحوصة وتقييماتك محلياً على جهازك داخل قاعدة بيانات Room مشفرة بالكامل بواسطة SQLCipher، مع حماية مفتاح التشفير داخل Android Keystore، وإيقاف النسخ الاحتياطي السحابي التلقائي."
            )
            PolicySection(
                "5. عدم فتح الروابط على هاتفك أبداً",
                "لا يقوم التطبيق بفتح أو تحميل أي رابط وارد في الرسائل على جهازك. فحص الروابط المختصرة أو المشبوهة يتم حصرياً عبر الخادم الوسيط."
            )
            PolicySection(
                "6. تحكمك الكامل في بياناتك",
                "يمكنك تفعيل الوضع المحلي فقط (Offline Mode) في أي وقت من الإعدادات، كما يمكنك مسح جميع البيانات المخزنة على جهازك بضغطة زر."
            )
        }
    }
}

@Composable
private fun PolicySection(title: String, body: String) {
    val guard = LocalGuardColors.current
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleSmall)
        Text(body, style = MaterialTheme.typography.bodyMedium, color = guard.mutedText)
    }
}
