package org.approute.android

import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.DeviceFontFamilyName
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Material Color Utilities 0.3.0, Vibrant, seed #0060FE, contrast 0.
// Greys follow One UI, measured on an S25's Settings: page #F3F3F5 / #010102, card #FCFCFF / #17171A, no blue in them.
// The dark primary is the brand blue a step lighter, the same #5990FF as App/Assets.xcassets: 4.5:1 as text on what floats,
// 3:1 under a white label.
// Secondary and tertiary use the primary hue at low chroma (Vibrant rotates them
// towards violet), so selected controls never add a second hue.
internal val lightPalette = lightColorScheme(
    background = Color(0xfff3f3f5),
    onBackground = Color(0xff1a1a1c),
    surface = Color(0xfff9f9fb),
    surfaceDim = Color(0xffd9d9dc),
    surfaceBright = Color(0xfff9f9fb),
    surfaceContainerLowest = Color(0xfffcfcff),
    surfaceContainerLow = Color(0xfff3f3f5),
    surfaceContainer = Color(0xffededf0),
    surfaceContainerHigh = Color(0xffe7e7ea),
    surfaceContainerHighest = Color(0xffe1e1e5),
    onSurface = Color(0xff1a1a1c),
    surfaceVariant = Color(0xffe3e3e8),
    onSurfaceVariant = Color(0xff55555b),
    inverseSurface = Color(0xff2f2f32),
    inverseOnSurface = Color(0xfff2f2f5),
    outline = Color(0xff77777e),
    outlineVariant = Color(0xffc8c8ce),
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
    background = Color(0xff010102),
    onBackground = Color(0xfff2f2f5),
    surface = Color(0xff0e0e10),
    surfaceDim = Color(0xff0e0e10),
    surfaceBright = Color(0xff39393c),
    surfaceContainerLowest = Color(0xff010102),
    surfaceContainerLow = Color(0xff101012),
    surfaceContainer = Color(0xff17171a),
    surfaceContainerHigh = Color(0xff252528),
    surfaceContainerHighest = Color(0xff2c2c30),
    onSurface = Color(0xfff2f2f5),
    surfaceVariant = Color(0xff434348),
    onSurfaceVariant = Color(0xffb4b4ba),
    inverseSurface = Color(0xffe4e4e7),
    inverseOnSurface = Color(0xff2f2f32),
    outline = Color(0xff8e8e95),
    outlineVariant = Color(0xff3d3d42),
    scrim = Color(0xff000000),
    surfaceTint = Color(0xff5990ff),
    primary = Color(0xff5990ff),
    onPrimary = Color(0xffffffff),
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

/** The current section on the navigation: grey, so the page's own selection is the only blue block. */
internal val navigationFill @Composable get() = if (isSystemInDarkTheme()) Color(0xff45454a) else Color(0xffe7e7ea)

/** Switches: One UI's flat track with a white thumb. On is the brand blue, a step lighter on the dark page. */
internal val switchOn @Composable get() = if (isSystemInDarkTheme()) Color(0xff387aff) else Color(0xff0060fe)
internal val switchOff @Composable get() = if (isSystemInDarkTheme()) Color(0xff68686d) else Color(0xffa3a3a7)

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

/** The phone's own typeface. Android's default family stays Roboto on a Samsung phone; its interface uses the family named
 *  "sec" (One UI Sans, or the font chosen in 设置). Where that family is missing, Compose falls back to the default. */
internal val SystemFont: FontFamily = if (Build.MANUFACTURER.equals("samsung", ignoreCase = true)) {
    FontFamily(listOf(FontWeight.Normal, FontWeight.Medium, FontWeight.SemiBold, FontWeight.Bold).map {
        Font(DeviceFontFamilyName("sec"), it)
    })
} else FontFamily.Default

/** Material's type in the phone's typeface and with the tracking taken out, so a name is set the same wherever it appears. */
internal val typography = Typography().let {
    fun TextStyle.own() = copy(fontFamily = SystemFont, letterSpacing = 0.sp)
    Typography(
        displayLarge = it.displayLarge.own(), displayMedium = it.displayMedium.own(), displaySmall = it.displaySmall.own(),
        headlineLarge = it.headlineLarge.own(), headlineMedium = it.headlineMedium.own(), headlineSmall = it.headlineSmall.own(),
        titleLarge = it.titleLarge.own(), titleMedium = it.titleMedium.own(), titleSmall = it.titleSmall.own(),
        bodyLarge = it.bodyLarge.own(), bodyMedium = it.bodyMedium.own(), bodySmall = it.bodySmall.own(),
        labelLarge = it.labelLarge.own(), labelMedium = it.labelMedium.own(), labelSmall = it.labelSmall.own(),
    )
}
