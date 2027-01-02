package top.recodex.rabbo

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val TileLabel = TextStyle(fontFamily = SystemFont, fontSize = 13.sp, lineHeight = 18.sp)
private val TileValue = TextStyle(fontFamily = SystemFont, fontSize = 24.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold, lineBreak = LineBreak.Heading)
private val TileFooter = TextStyle(fontFamily = SystemFont, fontSize = 14.sp, lineHeight = 18.sp)

/** What the import and add entries do; the overview's overflow, its first-run buttons and the 节点 page's 添加 menu share them.
 *  [pasteLinks] is 粘贴链接…, [addNode] the form of 添加节点…. */
internal class Imports(val file: () -> Unit, val subscribe: () -> Unit, val export: () -> Unit,
                       val pasteLinks: () -> Unit, val addNode: () -> Unit, val editNode: (String) -> Unit,
                       val editSubscription: (String) -> Unit)

@Composable
internal fun OverviewPage(vm: HomeViewModel, state: VpnState, bottom: Dp, toggle: () -> Unit, imports: Imports,
                          go: (Section) -> Unit, open: (Detail) -> Unit) {
    val active = state.phase == Phase.ON
    val ready = (active || state.phase == Phase.OFF) && !vm.busy
    val snapshot = vm.snapshot
    val texts = texts()
    Screen(stringResource(R.string.overview), bottom, actions = { More(!vm.busy && !vm.testing, vm.hasConfig, imports) { open(Detail.SETTINGS) } }) {
        if (!vm.hasConfig || vm.empty) {
            item("setup") {
                val label = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium)
                Column(Modifier.padding(top = CardGap), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(onClick = imports.subscribe, enabled = !vm.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                        Text(stringResource(R.string.add_subscription_more), style = label)
                    }
                    FilledTonalButton(onClick = imports.pasteLinks, enabled = !vm.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                        Text(stringResource(R.string.paste_links_more), style = label)
                    }
                }
            }
            return@Screen
        }
        item("status") {
            Panel {
                Status(state, active || (ready && !vm.testing), toggle)
                Modes(vm.mode, ready, vm::changeMode)
            }
        }
        if (snapshot != null) item("exit") { Exit(vm, snapshot) { go(Section.NODES) } }
        // The rate only while connected; today's traffic stays when the VPN goes off.
        val live = state.traffic?.takeIf { active }
        val today = live?.let { Today(it.today, it.direct) } ?: vm.today
        if (today != null) item("numbers") {
            val colors = MaterialTheme.colorScheme
            val arrow = SpanStyle(fontSize = 18.sp, fontWeight = FontWeight.Medium, color = colors.onSurfaceVariant)
            val unit = SpanStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            Row(Modifier.padding(top = CardGap).fillMaxWidth().height(IntrinsicSize.Min),
                horizontalArrangement = Arrangement.spacedBy(CardGap)) {
                if (live != null) Tile(stringResource(R.string.speed), Modifier.weight(1f).fillMaxHeight(), { go(Section.CONNECTIONS) },
                    footer = { Text("↑\u00A0${rate(live.up)}", style = TileFooter.merge(Numbers), color = colors.onSurfaceVariant, maxLines = 1) }) {
                    Text(amount(rate(live.down), "↓", arrow, unit), style = TileValue.merge(Numbers), maxLines = 1)
                }
                Tile(stringResource(R.string.proxied_today), Modifier.weight(1f).fillMaxHeight(), { go(Section.CONNECTIONS) },
                    footer = if (today.direct == 0L) null else { {
                        Text(stringResource(R.string.direct_amount, bytes(today.direct)), style = TileFooter.merge(Numbers), color = colors.onSurfaceVariant, maxLines = 1)
                    } }) {
                    Text(amount(bytes(today.proxy), arrowStyle = arrow, unitStyle = unit), style = TileValue.merge(Numbers), maxLines = 1)
                }
            }
        }
        val subs = snapshot?.subscriptions.orEmpty()
        if (subs.isNotEmpty()) item("subscriptions") {
            val now = System.currentTimeMillis()
            Panel {
                CardTitle(stringResource(R.string.subscriptions))
                for (s in subs) CardRow(s.name, texts.standing(s, now) ?: s.usage()) { open(Detail.SUBSCRIPTIONS) }
            }
        }
    }
}

/** The exit: what 节点选择 resolves to, its latency below when one was measured. Not grey while off: it can still be changed. */
@Composable
private fun Exit(vm: HomeViewModel, snapshot: Snapshot, open: () -> Unit) {
    val texts = texts()
    val chosen = snapshot.select.now
    val direct = vm.mode == Mode.DIRECT
    val auto = !direct && chosen == AUTO
    val node = when {
        direct -> null
        auto -> snapshot.auto.ifBlank { null }
        else -> chosen.ifEmpty { null }
    }
    val value = when {
        direct -> stringResource(R.string.direct)
        node != null -> snapshot.label(node, texts)
        auto -> stringResource(R.string.group_auto)
        else -> "—"
    }
    val ms = node?.let { vm.delays[it] }
    Tile(stringResource(if (auto) R.string.group_auto else R.string.group_select), Modifier.fillMaxWidth().padding(top = CardGap), open,
        footer = ms?.let { { Text(delayLabel(it), style = TileFooter.merge(Numbers), color = delayColor(it), maxLines = 1) } }) {
        Text(value, style = TileValue, color = MaterialTheme.colorScheme.onSurface,
            maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

/** One big value with a small label above it; the footer sits at the bottom so tiles in a row line up. */
@Composable
private fun Tile(label: String, modifier: Modifier, onClick: () -> Unit, footer: (@Composable () -> Unit)? = null,
                 value: @Composable () -> Unit) {
    Surface(onClick = onClick, modifier = modifier, shape = RoundedCornerShape(CardRadius), color = cardFill) {
        Column(Modifier.fillMaxHeight().padding(start = CardInset, end = CardInset, top = 14.dp, bottom = 13.dp),
            verticalArrangement = Arrangement.SpaceBetween) {
            Column {
                Text(label, style = TileLabel, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                Spacer(Modifier.height(3.dp))
                value()
            }
            if (footer != null) Box(Modifier.padding(top = 4.dp)) { footer() }
        }
    }
}

@Composable
private fun Status(state: VpnState, enabled: Boolean, toggle: () -> Unit) {
    val checked = state.phase == Phase.ON || state.phase == Phase.STARTING
    val label = when (state.phase) {
        Phase.OFF -> stringResource(R.string.not_connected)
        Phase.STARTING -> stringResource(R.string.connecting)
        Phase.ON -> stringResource(R.string.connected)
        Phase.STOPPING -> stringResource(R.string.stopping)
    }
    Row(Modifier.fillMaxWidth().toggleable(checked, enabled = enabled, role = Role.Switch) { toggle() }
        .heightIn(min = 64.dp).padding(horizontal = CardInset, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = TextStyle(fontFamily = SystemFont, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold))
            if (state.phase == Phase.ON) Timer(state.since)
        }
        Spacer(Modifier.width(16.dp))
        Toggle(checked, null, enabled = enabled, height = 28.dp)
    }
}

/** Three equal buttons; the chosen one filled. */
@Composable
private fun Modes(mode: Mode, enabled: Boolean, change: (Mode) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val selected = selectedColors
    Row(Modifier.fillMaxWidth().padding(start = CardInset, end = CardInset, top = 4.dp, bottom = 10.dp).selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Mode.entries.forEach { option ->
            val on = mode == option
            Box(Modifier.weight(1f).heightIn(min = 40.dp).clip(RoundedCornerShape(20.dp))
                .background(if (on) selected.fill else tileFill)
                .selectable(on, enabled, Role.RadioButton) { change(option) }
                .padding(horizontal = 8.dp, vertical = 8.dp), contentAlignment = Alignment.Center) {
                Text(stringResource(option.label), Modifier.alpha(if (enabled) 1f else 0.5f), maxLines = 1,
                    style = MaterialTheme.typography.bodyLarge.copy(fontSize = 15.sp,
                        fontWeight = if (on) FontWeight.Bold else FontWeight.Medium),
                    color = if (on) selected.text else colors.onSurfaceVariant)
            }
        }
    }
}

/** Low-frequency actions live behind the overflow, so the page keeps one accent: the configuration file in and out, and 设置 last,
 *  where Samsung's own apps have it (adding nodes and subscriptions is the 节点 page's 添加 menu). Before there is a configuration only 从文件导入… is there. */
@Composable
private fun More(enabled: Boolean, configured: Boolean, imports: Imports, settings: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { open = true }, colors = IconButtonDefaults.iconButtonColors(containerColor = cardFill)) {
            Icon(painterResource(R.drawable.more), stringResource(R.string.more))
        }
        DropdownMenu(open, { open = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill,
            border = raisedBorder) {
            DropdownMenuItem(text = { Text(stringResource(R.string.import_file_more)) }, enabled = enabled, onClick = { open = false; imports.file() })
            if (configured) {
                DropdownMenuItem(text = { Text(stringResource(R.string.export_configuration_more)) }, enabled = enabled, onClick = { open = false; imports.export() })
                DropdownMenuItem(text = { Text(stringResource(R.string.settings)) }, onClick = { open = false; settings() })
            }
        }
    }
}
