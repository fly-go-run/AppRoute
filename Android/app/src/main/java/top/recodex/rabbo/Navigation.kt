package top.recodex.rabbo

import android.os.Build
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.changedToUpIgnoreConsumed
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.util.VelocityTracker
import androidx.compose.ui.input.pointer.util.addPointerInputChange
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs
import kotlin.math.roundToInt
import kotlin.math.sign
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

private val LAST = Section.entries.lastIndex

/** Between the filled block and the pill's edge. */
private val Inset = 4.dp

/** How far ahead a flick aims, in seconds; it reaches at most the next section. */
private const val FLICK = 0.12f

/** The fastest a release throws the block, in sections per second. */
private const val THROW = 14f

private val settle = spring<Float>(dampingRatio = 0.82f, stiffness = 420f)

/** Where the filled block is, counted in sections: 1.5 is halfway from the second to the third.
 *  Only drawing reads [at] and [pull], so moving the block recomposes nothing. */
private class Slide(start: Int, private val scope: CoroutineScope) {
    /** A finger moving along the navigation, and how far the block still is from it. */
    private class Drag(finger: Float, block: Float) {
        var finger by mutableFloatStateOf(finger)
        val gap = Animatable(block - finger)
    }

    private var block by mutableStateOf(Animatable(start.toFloat()))
    private val stretch = Animatable(0f)
    private var drag by mutableStateOf<Drag?>(null)

    /** The section under the finger; null while nothing touches the navigation. */
    var over by mutableStateOf<Int?>(null)
        private set

    val at get() = (drag?.let { it.finger + it.gap.value } ?: block.value).coerceIn(0f, LAST.toFloat())
    /** How far the pill is pulled past an end, in pixels; negative to the left. */
    val pull get() = stretch.value

    /** A finger is down: the block goes to its section at once. */
    fun press(section: Int) {
        over = section
        val b = block
        scope.launch { b.animateTo(section.toFloat(), settle) }
    }

    /** The finger moves: the block catches up with it, then stays exactly under it. */
    fun move(finger: Float, pull: Float) {
        val to = finger.coerceIn(0f, LAST.toFloat())
        val d = drag
        if (d != null) d.finger = to
        else Drag(to, at).let {
            drag = it
            scope.launch { it.gap.animateTo(0f, spring(stiffness = 1300f)) }
        }
        over = to.roundToInt()
        if (pull != stretch.value) scope.launch { stretch.snapTo(pull) }
    }

    /** Where letting go at this speed (sections per second) lands. */
    fun aim(speed: Float) = drag?.let { (it.finger + (speed * FLICK).coerceIn(-0.5f, 0.5f)).roundToInt().coerceIn(0, LAST) } ?: over

    private var destination: Int? = null

    fun release(to: Int, speed: Float) {
        destination = to
        over = null
        val dragged = drag != null
        // At once, not in the coroutine: the next touch may come before it runs.
        if (dragged) {
            block = Animatable(at)
            drag = null
        }
        val b = block
        scope.launch { b.animateTo(to.toFloat(), settle, if (dragged) speed.coerceIn(-THROW, THROW) else b.velocity) }
        scope.launch { stretch.animateTo(0f, spring(dampingRatio = 0.6f, stiffness = 420f)) }
    }

    /** The section changed without a finger here: 返回, a tile of the overview, TalkBack or a keyboard. */
    suspend fun follow(to: Int) {
        if (over == null && destination != to && block.targetValue != to.toFloat()) {
            destination = to
            block.animateTo(to.toFloat(), settle)
        }
    }
}

/** A floating pill: each section an icon over its name, the current one on a filled block that covers both. The block goes
 *  to a section as soon as a finger is on it and follows a finger dragged along the pill. The page changes when the finger
 *  lifts, not on the way: passing 应用 or 连接 must not start their work. */
@Composable
internal fun Navigation(current: Section, modifier: Modifier, select: (Section) -> Unit) {
    val scope = rememberCoroutineScope()
    val slide = remember { Slide(current.ordinal, scope) }
    val haptics = LocalHapticFeedback.current
    val now by rememberUpdatedState(current)
    val choose by rememberUpdatedState(select)
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    // The system has the segment tick since Android 14.
    val tick = if (Build.VERSION.SDK_INT >= 34) HapticFeedbackType.SegmentTick else HapticFeedbackType.TextHandleMove
    LaunchedEffect(current) { slide.follow(current.ordinal) }
    Surface(modifier.fillMaxWidth().heightIn(min = NavHeight).graphicsLayer {
        // Pulled past an end, the pill gives a little on that side.
        val pull = slide.pull
        transformOrigin = TransformOrigin(if (pull > 0) 0f else 1f, 0.5f)
        scaleX = if (size.width > 0) 1 + abs(pull) / size.width else 1f
    }, shape = RoundedCornerShape(50), color = raisedFill, shadowElevation = 6.dp, border = raisedBorder) {
        BoxWithConstraints(Modifier.padding(horizontal = Inset).pointerInput(slide, rtl) {
            fun sections(x: Float) = x / size.width * Section.entries.size
            fun section(x: Float) = sections(if (rtl) size.width - x else x) - 0.5f
            fun pull(x: Float): Float {
                val out = if (x < 0) x else (x - size.width).coerceAtLeast(0f)
                return sign(out) * 12.dp.toPx() * (1 - 1 / (abs(out) / 60.dp.toPx() + 1))
            }
            // On the initial pass, before the sections: a drag takes the touch from them, and a cancelled touch shows as an
            // up that is already consumed.
            awaitEachGesture {
                val down = awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
                if (size.width <= 0 || size.height <= 0) return@awaitEachGesture
                val velocity = VelocityTracker().apply { addPointerInputChange(down) }
                var dragging = false
                var landed = false
                slide.press(section(down.position.x).roundToInt().coerceIn(0, LAST))
                try {
                    while (true) {
                        val changes = awaitPointerEvent(PointerEventPass.Initial).changes
                        val change = changes.find { it.id == down.id } ?: break
                        // The first finger alone decides; a second must not reach a section.
                        changes.forEach { if (it !== change) it.consume() }
                        // The up too: it clears the speed of a finger that rested before it left.
                        velocity.addPointerInputChange(change)
                        val slop = viewConfiguration.touchSlop
                        if (change.position.y < -slop || change.position.y > size.height + slop ||
                            (!dragging && abs(change.position.y - down.position.y) > slop &&
                                abs(change.position.y - down.position.y) > abs(change.position.x - down.position.x))) {
                            change.consume()
                            break
                        }
                        if (change.changedToUpIgnoreConsumed()) {
                            if (change.isConsumed) break
                            val speed = if (!dragging) 0f else sections(velocity.calculateVelocity().x).let { if (rtl) -it else it }
                            val to = slide.aim(speed) ?: break
                            // The pill handles touch. The tab's selectable still
                            // handles keyboard and accessibility activation.
                            change.consume()
                            landed = true
                            slide.release(to, speed)
                            if (to != now.ordinal) choose(Section.entries[to])
                            break
                        }
                        val x = change.position.x
                        if (!dragging && abs(x - down.position.x) < viewConfiguration.touchSlop) continue
                        dragging = true
                        change.consume()
                        val before = slide.over
                        slide.move(section(x), pull(x))
                        if (slide.over != before) haptics.performHapticFeedback(tick)
                    }
                } finally {
                    if (!landed) slide.release(now.ordinal, 0f)
                }
            }
        }.padding(vertical = Inset)) {
            Block(slide, Modifier.matchParentSize())
            // The longest name fits its section, and every name has the same size.
            val style = labelStyle(1f, FontWeight.Bold)
            val measurer = rememberTextMeasurer()
            val names = Section.entries.map { stringResource(it.title) }
            val widest = remember(names, style) { names.maxOf { measurer.measure(it, style, maxLines = 1).size.width } }
            val fit = minOf(1f, (constraints.maxWidth / names.size - with(LocalDensity.current) { 10.dp.toPx() }) / widest)
            Row(Modifier.heightIn(min = NavHeight - Inset * 2).height(IntrinsicSize.Min).selectableGroup()) {
                for (s in Section.entries) Tab(s, s == current, slide, fit, Modifier.weight(1f).fillMaxHeight()) { select(s) }
            }
        }
    }
}

/** One section wide; lifted a little while a finger is down, but never past the pill. */
@Composable
private fun Block(slide: Slide, modifier: Modifier) {
    val fill = navigationFill
    val way = if (LocalLayoutDirection.current == LayoutDirection.Rtl) -1 else 1
    val lift = animateFloatAsState(if (slide.over != null) 1f else 0f, spring(dampingRatio = 0.8f, stiffness = 700f), label = "lift")
    Box(modifier) {
        Box(Modifier.fillMaxWidth(1f / Section.entries.size).fillMaxHeight().graphicsLayer {
            translationX = slide.at * size.width * way
            // The same on every side, so the margin to the pill stays even.
            val grow = 3.dp.toPx() * lift.value
            scaleX = if (size.width > 0) 1 + grow / size.width else 1f
            scaleY = if (size.height > 0) 1 + grow / size.height else 1f
        }.background(fill, CircleShape))
    }
}

/** Labels grow with the system's font only so far: never past the icons. */
@Composable
private fun labelStyle(fit: Float, weight: FontWeight): TextStyle {
    val scale = LocalDensity.current.fontScale
    val cap = minOf(scale, 1.3f) / scale * fit
    return TextStyle(fontFamily = SystemFont, fontSize = 12.sp * cap, lineHeight = 16.sp * cap, fontWeight = weight)
}

@Composable
private fun Tab(s: Section, on: Boolean, slide: Slide, fit: Float, modifier: Modifier, select: () -> Unit) {
    val plain = MaterialTheme.colorScheme.onSurfaceVariant
    val selected = MaterialTheme.colorScheme.onSurface
    val source = remember { MutableInteractionSource() }
    val focused by source.collectIsFocusedAsState()
    val icon = painterResource(s.icon)
    // As much of the selected colour as there is of the block under this section.
    val tint = { lerp(plain, selected, (1f - abs(slide.at - s.ordinal)).coerceIn(0f, 1f)) }
    val bold by remember(on) { derivedStateOf { slide.over?.let { it == s.ordinal } ?: on } }
    // The block answers a press; only a keyboard's focus needs a mark of its own.
    Column(modifier.background(if (focused) plain.copy(alpha = 0.12f) else Color.Transparent, CircleShape)
        .selectable(on, interactionSource = source, indication = null, role = Role.Tab, onClick = select),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Box(Modifier.size(24.dp).drawBehind { with(icon) { draw(size, colorFilter = ColorFilter.tint(tint())) } })
        BasicText(stringResource(s.title), Modifier.padding(top = 5.dp), maxLines = 1,
            style = labelStyle(fit, if (bold) FontWeight.Bold else FontWeight.Medium),
            color = tint)
    }
}
