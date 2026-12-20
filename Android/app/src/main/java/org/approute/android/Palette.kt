package org.approute.android

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Material Color Utilities 0.3.0, Vibrant, seed #0060FE, contrast 0.
// Neutral hue 245, chroma 5. Use surface tones 96/7 for the grouped page.
// Secondary and tertiary use the primary hue at low chroma (Vibrant rotates them
// towards violet), so selected controls never add a second hue.
internal val lightPalette = lightColorScheme(
    background = Color(0xfff2f3f8),
    onBackground = Color(0xff191c1f),
    surface = Color(0xfff8f9fd),
    surfaceDim = Color(0xffd8dade),
    surfaceBright = Color(0xfff8f9fd),
    surfaceContainerLowest = Color(0xffffffff),
    surfaceContainerLow = Color(0xfff2f3f8),
    surfaceContainer = Color(0xffeceef2),
    surfaceContainerHigh = Color(0xffe7e8ec),
    surfaceContainerHighest = Color(0xffe1e2e7),
    onSurface = Color(0xff191c1f),
    surfaceVariant = Color(0xffe0e1f2),
    onSurfaceVariant = Color(0xff434654),
    inverseSurface = Color(0xff2e3134),
    inverseOnSurface = Color(0xffeff1f5),
    outline = Color(0xff737685),
    outlineVariant = Color(0xffc3c6d6),
    scrim = Color(0xff000000),
    surfaceTint = Color(0xff0060fe),
    primary = Color(0xff0060fe),
    onPrimary = Color(0xffffffff),
    primaryContainer = Color(0xffdbe1ff),
    onPrimaryContainer = Color(0xff003da9),
    inversePrimary = Color(0xffb4c5ff),
    secondary = Color(0xff575e71),
    onSecondary = Color(0xffffffff),
    secondaryContainer = Color(0xffdde3f7),
    onSecondaryContainer = Color(0xff0f1a3d),
    tertiary = Color(0xff575e71),
    onTertiary = Color(0xffffffff),
    tertiaryContainer = Color(0xffdde3f7),
    onTertiaryContainer = Color(0xff0f1a3d),
    error = Color(0xffba1a1a),
    onError = Color(0xffffffff),
    errorContainer = Color(0xffffdad6),
    onErrorContainer = Color(0xff93000a),
)

internal val darkPalette = darkColorScheme(
    background = Color(0xff0c0e11),
    onBackground = Color(0xffe1e2e7),
    surface = Color(0xff111417),
    surfaceDim = Color(0xff111417),
    surfaceBright = Color(0xff37393d),
    surfaceContainerLowest = Color(0xff0c0e11),
    surfaceContainerLow = Color(0xff191c1f),
    surfaceContainer = Color(0xff1d2023),
    surfaceContainerHigh = Color(0xff272a2d),
    surfaceContainerHighest = Color(0xff323538),
    onSurface = Color(0xffe1e2e7),
    surfaceVariant = Color(0xff434654),
    onSurfaceVariant = Color(0xffc3c6d6),
    inverseSurface = Color(0xffe1e2e7),
    inverseOnSurface = Color(0xff2e3134),
    outline = Color(0xff8d909f),
    outlineVariant = Color(0xff434654),
    scrim = Color(0xff000000),
    surfaceTint = Color(0xffb4c5ff),
    primary = Color(0xffb4c5ff),
    onPrimary = Color(0xff002979),
    primaryContainer = Color(0xff003da9),
    onPrimaryContainer = Color(0xffdbe1ff),
    inversePrimary = Color(0xff0052dc),
    secondary = Color(0xffc0c6dc),
    onSecondary = Color(0xff2a3042),
    secondaryContainer = Color(0xff353d52),
    onSecondaryContainer = Color(0xffdde3f7),
    tertiary = Color(0xffc0c6dc),
    onTertiary = Color(0xff2a3042),
    tertiaryContainer = Color(0xff353d52),
    onTertiaryContainer = Color(0xffdde3f7),
    error = Color(0xffffb4ab),
    onError = Color(0xff690005),
    errorContainer = Color(0xff93000a),
    onErrorContainer = Color(0xffffdad6),
)

/** A selected tile or button: the whole block filled, never an accent-coloured mark. Shared by every page. */
internal class Selected(val fill: Color, val text: Color)

private val lightSelected = Selected(Color(0xffdbe1ff), Color(0xff003da9))
private val darkSelected = Selected(Color(0xff2f4778), Color(0xffdbe1ff))

internal val selectedColors @Composable get() = if (isSystemInDarkTheme()) darkSelected else lightSelected

/** Cards sit on the page: white on the light page, a step above it on the dark one. */
internal val cardFill @Composable get() = MaterialTheme.colorScheme.let {
    if (isSystemInDarkTheme()) it.surfaceContainer else it.surfaceContainerLowest
}

/** A tile or button inside a card, one step off the card. */
internal val tileFill @Composable get() = MaterialTheme.colorScheme.let {
    if (isSystemInDarkTheme()) it.surfaceContainerHigh else it.surfaceContainer
}

/** What floats above the page: the navigation, the menus and the dialogs. */
internal val raisedFill @Composable get() = MaterialTheme.colorScheme.let {
    if (isSystemInDarkTheme()) it.surfaceContainerHighest else it.surfaceContainerLowest
}

/** On the dark page a shadow does not show, so what floats gets a hairline instead. */
internal val raisedBorder @Composable get() =
    if (isSystemInDarkTheme()) BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant) else null

/** Material's type with the tracking taken out, so a name is set the same wherever it appears. */
internal val typography = Typography().let {
    it.copy(
        titleLarge = it.titleLarge.copy(letterSpacing = 0.sp),
        titleMedium = it.titleMedium.copy(letterSpacing = 0.sp),
        bodyLarge = it.bodyLarge.copy(letterSpacing = 0.sp),
        bodyMedium = it.bodyMedium.copy(letterSpacing = 0.sp),
        bodySmall = it.bodySmall.copy(letterSpacing = 0.sp),
        labelLarge = it.labelLarge.copy(letterSpacing = 0.sp),
    )
}
