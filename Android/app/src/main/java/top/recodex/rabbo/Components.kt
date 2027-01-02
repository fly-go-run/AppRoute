package top.recodex.rabbo

import android.os.SystemClock
import android.text.format.DateUtils
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.FirstBaseline
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive

internal val Numbers = TextStyle(fontFeatureSettings = "tnum")
internal val CardRadius = 26.dp
internal val CardGap = 12.dp
/** Where text starts inside a card. */
internal val CardInset = 18.dp
internal val RowHeight = 52.dp
private val TitleHeight = 64.dp
private val BarHeight = 60.dp
private val TitleFade = 16.dp

private val PageTitle = TextStyle(fontFamily = SystemFont, fontSize = 30.sp, lineHeight = 38.sp, fontWeight = FontWeight.Bold)
private val BarTitle = TextStyle(fontFamily = SystemFont, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold)
internal val CardTitleStyle = TextStyle(fontFamily = SystemFont, fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.Bold)

/**
 * One page: a large title that fades as it scrolls away and comes back as a small bar of the page's own colour.
 * A scroll never rests halfway: it settles with the title whole or with the bar.
 * bottom: the space the navigation (or the system bar) takes at the bottom.
 */
@Composable
internal fun Screen(title: String, bottom: Dp, list: LazyListState = rememberLazyListState(), back: (() -> Unit)? = null,
                    actions: @Composable RowScope.() -> Unit = {}, overlay: @Composable BoxScope.() -> Unit = {},
                    content: LazyListScope.() -> Unit) {
    val page = MaterialTheme.colorScheme.background
    val top = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
    val bar = if (back != null) BarHeight else 0.dp
    // The title is gone before its letters reach the bar above it.
    val fade = with(LocalDensity.current) { TitleFade.toPx() }
    val progress = {
        if (list.firstVisibleItemIndex > 0) 1f else (list.firstVisibleItemScrollOffset / fade).coerceIn(0f, 1f)
    }
    val collapsed by remember { derivedStateOf { progress() > 0f } }
    LaunchedEffect(list) {
        snapshotFlow { list.isScrollInProgress }.collect { scrolling ->
            if (scrolling || list.firstVisibleItemIndex > 0) return@collect
            val offset = list.firstVisibleItemScrollOffset.toFloat()
            // Back to the whole title when the page cannot scroll far enough to hide it.
            // A touch that interrupts the settle cancels only this scroll, never the watcher.
            if (offset > 0f && offset < fade) try {
                list.animateScrollBy(if (offset < fade / 2 || !list.canScrollForward) -offset else fade - offset)
            } catch (e: CancellationException) {
                currentCoroutineContext().ensureActive()
            }
        }
    }
    Box(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.fillMaxSize(), state = list,
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = top + bar, bottom = bottom + 16.dp)) {
            item("title") {
                Row(Modifier.fillMaxWidth().heightIn(min = TitleHeight).padding(start = 8.dp, top = 4.dp)
                    .graphicsLayer { alpha = 1f - progress() }, verticalAlignment = Alignment.CenterVertically) {
                    Text(title, Modifier.weight(1f).semantics { heading() }, style = PageTitle, maxLines = 1)
                    if (back == null) Row(verticalAlignment = Alignment.CenterVertically, content = actions)
                }
            }
            content()
        }
        overlay()
        // Above the list: a tap here never reaches a row scrolled underneath.
        Column(Modifier.fillMaxWidth().pointerInput(Unit) {
            awaitPointerEventScope { while (true) awaitPointerEvent().changes.forEach { it.consume() } }
        }) {
            Spacer(Modifier.fillMaxWidth().height(top).background(page))
            if (back != null || collapsed) {
                Row(Modifier.fillMaxWidth().heightIn(min = BarHeight)
                    .graphicsLayer { if (back == null) alpha = progress() }.background(page)
                    .padding(start = if (back != null) 4.dp else 24.dp, end = 16.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    if (back != null) IconButton(onClick = back) { Icon(painterResource(R.drawable.back), stringResource(R.string.back)) }
                    Text(title, Modifier.weight(1f).padding(start = if (back != null) 4.dp else 0.dp)
                        .graphicsLayer { alpha = progress() }, style = BarTitle, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (back == null) actions()
                }
            }
        }
    }
}

/** A card drawn whole, below the one before it. */
@Composable
internal fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.padding(top = CardGap).fillMaxWidth(), shape = RoundedCornerShape(CardRadius), color = cardFill) {
        Column(Modifier.padding(vertical = 8.dp), content = content)
    }
}

/** One slice of a card drawn item by item in a lazy list: rounded only at the card's ends. */
@Composable
internal fun PanelSlice(first: Boolean, last: Boolean, content: @Composable ColumnScope.() -> Unit) {
    val top = if (first) CardRadius else 0.dp
    val bottom = if (last) CardRadius else 0.dp
    val shape = RoundedCornerShape(top, top, bottom, bottom)
    Column(Modifier.padding(top = if (first) CardGap else 0.dp).fillMaxWidth().clip(shape).background(cardFill, shape)
        .padding(top = if (first) 8.dp else 0.dp, bottom = if (last) 8.dp else 0.dp), content = content)
}

@Composable
internal fun CardTitle(title: String) {
    Text(title, Modifier.padding(start = CardInset, end = CardInset, top = 8.dp, bottom = 6.dp).semantics { heading() },
        style = CardTitleStyle)
}

/** One fact per row: the name leading, the value trailing in grey. */
@Composable
internal fun CardRow(name: String, value: String?, onClick: (() -> Unit)? = null) {
    Box(Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
        .heightIn(min = RowHeight).padding(horizontal = CardInset, vertical = 10.dp),
        contentAlignment = Alignment.CenterStart) {
        // The value takes what it needs, short of breaking a word of the name. On one baseline: a Latin name and a
        // Chinese value have different heights, so centring each sets them apart.
        Layout({
            Text(name, style = MaterialTheme.typography.bodyLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (value != null) Text(value, style = MaterialTheme.typography.bodyLarge.merge(Numbers), textAlign = TextAlign.End,
                color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }) { texts, limits ->
            val width = limits.maxWidth
            val gap = 16.dp.roundToPx()
            val word = minOf(texts[0].minIntrinsicWidth(Constraints.Infinity), width / 2)
            val trailing = texts.getOrNull(1)?.measure(Constraints(maxWidth = (width - word - gap).coerceAtLeast(0)))
            val leading = texts[0].measure(Constraints(maxWidth = (width - (trailing?.let { it.width + gap } ?: 0)).coerceAtLeast(0)))
            val baseline = maxOf(leading[FirstBaseline], trailing?.get(FirstBaseline) ?: 0)
            val top = baseline - leading[FirstBaseline]
            val end = trailing?.let { baseline - it[FirstBaseline] } ?: 0
            layout(width, maxOf(top + leading.height, end + (trailing?.height ?: 0))) {
                leading.placeRelative(0, top)
                trailing?.placeRelative(width - trailing.width, end)
            }
        }
    }
}

/** One UI's switch: a flat track, 8 by 5, with a white thumb a tenth of the height inside it.
 *  change: null where the whole row is the switch and answers the touch. */
@Composable
internal fun Toggle(checked: Boolean, change: ((Boolean) -> Unit)?, enabled: Boolean = true, height: Dp = 20.dp) {
    val at by animateFloatAsState(if (checked) 1f else 0f, spring(dampingRatio = 1f, stiffness = 900f), label = "thumb")
    val on = switchOn
    val off = switchOff
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val touch = if (change == null) Modifier else Modifier.minimumInteractiveComponentSize()
        .toggleable(checked, remember { MutableInteractionSource() }, indication = ripple(bounded = false, radius = 24.dp),
            enabled = enabled, role = Role.Switch, onValueChange = change)
    Box(touch, contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(height * 1.6f, height).alpha(if (enabled) 1f else 0.4f)) {
            drawRoundRect(lerp(off, on, at), cornerRadius = CornerRadius(size.height / 2))
            val travel = size.width - size.height
            val x = size.height / 2 + travel * if (rtl) 1 - at else at
            drawCircle(Color(0xfffcfcff), radius = size.height * 0.4f, center = Offset(x, size.height / 2))
        }
    }
}

/** A word-button in the title row, on a pill of the card's colour. */
@Composable
internal fun PillButton(label: String, enabled: Boolean, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    TextButton(onClick = onClick, enabled = enabled, modifier = Modifier.heightIn(min = 40.dp),
        contentPadding = PaddingValues(horizontal = 18.dp),
        colors = ButtonDefaults.textButtonColors(containerColor = cardFill, contentColor = colors.onSurface,
            disabledContainerColor = cardFill, disabledContentColor = colors.onSurface.copy(alpha = 0.38f))) {
        Text(label, style = MaterialTheme.typography.labelLarge.copy(fontSize = 15.sp, fontWeight = FontWeight.SemiBold))
    }
}

/** A value with its unit small, as a tile shows it: "424 MB", "↓ 1.8 MB/s". */
internal fun amount(text: String, arrow: String? = null, arrowStyle: SpanStyle, unitStyle: SpanStyle): AnnotatedString {
    val number = text.substringBefore('\u00A0')
    val unit = text.substringAfter('\u00A0', "")
    return buildAnnotatedString {
        if (arrow != null) withStyle(arrowStyle) { append("$arrow\u00A0") }
        append(number)
        if (unit.isNotEmpty()) withStyle(unitStyle) { append(" $unit") }
    }
}

/** A probe result: -2 unsupported, -1 timed out, 0 failed, else milliseconds. */
@Composable
internal fun delayLabel(ms: Int) = when (ms) {
    -2 -> stringResource(R.string.unsupported)
    -1 -> stringResource(R.string.timed_out)
    0 -> stringResource(R.string.failed)
    else -> "$ms ms"
}

/** Latency is the one coloured value: green up to 500 ms, orange from 1000 ms and on a timeout, the text colour between. */
@Composable
internal fun delayColor(ms: Int): Color {
    val dark = isSystemInDarkTheme()
    return when {
        ms == 0 || ms == -2 -> MaterialTheme.colorScheme.onSurfaceVariant
        ms == -1 || ms >= 1000 -> if (dark) Color(0xffffb36f) else Color(0xff9c4600)
        ms <= 500 -> if (dark) Color(0xff71d69b) else Color(0xff067035)
        else -> MaterialTheme.colorScheme.onSurface
    }
}

@Composable
internal fun Timer(since: Long) {
    val duration by produceState("", since) {
        while (true) {
            value = DateUtils.formatElapsedTime((SystemClock.elapsedRealtime() - since) / 1000)
            delay(1000)
        }
    }
    Text(duration, style = MaterialTheme.typography.bodyMedium.merge(Numbers),
        color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** The chosen node is below the screen: its name and a way to it, in neutral colours. */
@Composable
internal fun Jump(name: String, modifier: Modifier, go: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(onClick = go, modifier = modifier.widthIn(max = 280.dp),
        shape = RoundedCornerShape(50), color = colors.surfaceContainerHighest, shadowElevation = 3.dp) {
        Row(Modifier.heightIn(min = 40.dp).padding(start = 12.dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Icon(painterResource(R.drawable.chevron), null, Modifier.size(20.dp).rotate(90f), tint = colors.onSurfaceVariant)
            Spacer(Modifier.width(6.dp))
            Text(name, style = MaterialTheme.typography.labelLarge, color = colors.onSurface,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

internal val FieldShape = RoundedCornerShape(12.dp)
private val DialogTitle = TextStyle(fontFamily = SystemFont, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold)

/** Every dialog: raised like the menus, the cards' radius, one title size. */
@Composable
internal fun Dialog(title: String, dismiss: () -> Unit, confirm: @Composable () -> Unit, cancel: (@Composable () -> Unit)? = null,
                    text: (@Composable () -> Unit)? = null) {
    AlertDialog(onDismissRequest = dismiss, confirmButton = confirm, dismissButton = cancel,
        title = { Text(title, style = DialogTitle) }, text = text,
        shape = RoundedCornerShape(CardRadius), containerColor = raisedFill)
}
