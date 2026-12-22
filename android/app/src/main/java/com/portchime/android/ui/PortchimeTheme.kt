package com.portchime.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF16324F),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD5E3F5),
    onPrimaryContainer = Color(0xFF0A1D33),
    secondary = Color(0xFF2B6CB0),
    onSecondary = Color.White,
    error = Color(0xFFB3261E),
    onError = Color.White,
    errorContainer = Color(0xFFF9DEDC),
    onErrorContainer = Color(0xFF410E0B),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF9EC5F0),
    onPrimary = Color(0xFF0A1D33),
    primaryContainer = Color(0xFF1E3E62),
    onPrimaryContainer = Color(0xFFD5E3F5),
    secondary = Color(0xFF7FB3E6),
    onSecondary = Color(0xFF0B2239),
)

@Composable
fun PortchimeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
