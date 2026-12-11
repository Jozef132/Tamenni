package com.smsguard.egypt.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import com.smsguard.egypt.data.local.ThemeMode

val NileTeal = Color(0xFF0B5E58)
val NileTealDarkPrimary = Color(0xFF2DD4BF)
val NileTealContainer = Color(0xFFD5F0EC)

val VerdictSafeColor = Color(0xFF1B7A43)
val VerdictSafeBg = Color(0xFFE7F5ED)
val VerdictSuspiciousColor = Color(0xFFC97300)
val VerdictSuspiciousBg = Color(0xFFFFF4E0)
val VerdictScamColor = Color(0xFFC62828)
val VerdictScamBg = Color(0xFFFDECEC)
val VerdictUnsureColor = Color(0xFF546E7A)
val VerdictUnsureBg = Color(0xFFECEFF1)

@Immutable
data class GuardExtendedColors(
    val isDark: Boolean,
    val brandPrimary: Color,
    val topBarContainer: Color,
    val cardBorder: Color,
    val mutedText: Color,
    val subtleSurface: Color,
    val trackBackground: Color,
    val safeFg: Color,
    val safeBg: Color,
    val suspiciousFg: Color,
    val suspiciousBg: Color,
    val scamFg: Color,
    val scamBg: Color,
    val unsureFg: Color,
    val unsureBg: Color,
    val realityBg: Color,
    val realityBorder: Color,
    val realityText: Color
)

private val LightGuardColors = GuardExtendedColors(
    isDark = false,
    brandPrimary = NileTeal,
    topBarContainer = NileTeal,
    cardBorder = Color(0xFFDCE5E4),
    mutedText = Color(0xFF526362),
    subtleSurface = Color(0xFFEFF4F3),
    trackBackground = Color(0xFFE6ECEB),
    safeFg = Color(0xFF166534),
    safeBg = Color(0xFFE8F7EE),
    suspiciousFg = Color(0xFFB45309),
    suspiciousBg = Color(0xFFFFF6E4),
    scamFg = Color(0xFFB91C1C),
    scamBg = Color(0xFFFEECEC),
    unsureFg = Color(0xFF475569),
    unsureBg = Color(0xFFF1F5F9),
    realityBg = Color(0xFFE8F5F2),
    realityBorder = NileTeal,
    realityText = Color(0xFF113531)
)

private val DarkGuardColors = GuardExtendedColors(
    isDark = true,
    brandPrimary = Color(0xFF2DD4BF),
    topBarContainer = Color(0xFF0F2422),
    cardBorder = Color(0xFF243634),
    mutedText = Color(0xFF9CB0AE),
    subtleSurface = Color(0xFF192624),
    trackBackground = Color(0xFF263836),
    safeFg = Color(0xFF4ADE80),
    safeBg = Color(0xFF11291B),
    suspiciousFg = Color(0xFFFBBF24),
    suspiciousBg = Color(0xFF2B210E),
    scamFg = Color(0xFFF87171),
    scamBg = Color(0xFF2E1416),
    unsureFg = Color(0xFF94A3B8),
    unsureBg = Color(0xFF1E293B),
    realityBg = Color(0xFF112926),
    realityBorder = Color(0xFF2DD4BF),
    realityText = Color(0xFFD8F3EE)
)

val LocalGuardColors = staticCompositionLocalOf { LightGuardColors }

private val LightColors = lightColorScheme(
    primary = NileTeal,
    onPrimary = Color.White,
    primaryContainer = NileTealContainer,
    onPrimaryContainer = Color(0xFF00201D),
    secondary = Color(0xFF3E6373),
    background = Color(0xFFF4F7F7),
    surface = Color(0xFFFFFFFF),
    surfaceVariant = Color(0xFFE8EEED),
    onBackground = Color(0xFF121C1B),
    onSurface = Color(0xFF121C1B),
    onSurfaceVariant = Color(0xFF4B5C5A)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF2DD4BF),
    onPrimary = Color(0xFF002420),
    primaryContainer = Color(0xFF0D4A44),
    onPrimaryContainer = Color(0xFFD5F5EF),
    secondary = Color(0xFF7DD3FC),
    background = Color(0xFF0B1211),
    surface = Color(0xFF131D1C),
    surfaceVariant = Color(0xFF1D2B29),
    onBackground = Color(0xFFEAF1F0),
    onSurface = Color(0xFFEAF1F0),
    onSurfaceVariant = Color(0xFFA7BAB8)
)

@Composable
fun SmsGuardTheme(
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit
) {
    val useDark = when (themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    val guardColors = if (useDark) DarkGuardColors else LightGuardColors
    val colorScheme = if (useDark) DarkColors else LightColors

    CompositionLocalProvider(LocalGuardColors provides guardColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            content = content
        )
    }
}
