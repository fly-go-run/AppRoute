package top.recodex.rabbo

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

private val TileName = TextStyle(fontFamily = SystemFont, fontSize = 15.sp, lineHeight = 20.sp, lineBreak = LineBreak.Heading)
private val TileDelay = TextStyle(fontFamily = SystemFont, fontSize = 13.sp, lineHeight = 16.sp)
private val TileShape = RoundedCornerShape(18.dp)

/** One lazy item of the node cards: a card's head, or one row of two tiles. */
private sealed interface Slot {
    data class Head(val section: NodeSection, val last: Boolean) : Slot
    data class Row(val section: NodeSection, val index: Int, val names: List<String>, val last: Boolean) : Slot
}

/** 节点选择's 自动选择, then the nodes one card per source (手动添加, each subscription, each imported file) with the source's actions
 *  in its head's ⋯, then the profile's other groups. Both use the same menu for each node. */
@Composable
internal fun NodesPage(vm: HomeViewModel, state: VpnState, bottom: Dp, imports: Imports) {
    val snapshot = vm.snapshot
    val texts = texts()
    val ready = (state.phase == Phase.ON || state.phase == Phase.OFF) && !vm.busy
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val sources = vm.sources
    val members = snapshot?.nodes.orEmpty()
    val selectable = members.toSet()
    val selected = snapshot?.select?.now
    val subs = snapshot?.subscriptions.orEmpty()
    val now = System.currentTimeMillis()
    val sections = remember(members, sources, subs) {
        // The document's order and names; the core's when the document was not read.
        val listed = sources.subscriptions.map { it.key to it.value.name }.ifEmpty { subs.map { it.id to it.name } }
        NodeSection.make(members, sources.manual.map { it.name }, listed, sources.locals.map { it.id to it.name })
    }
    val slots = remember(sections) {
        sections.flatMap { s ->
            val rows = s.members.chunked(2)
            listOf<Slot>(Slot.Head(s, rows.isEmpty())) + rows.mapIndexed { i, r -> Slot.Row(s, i, r, i == rows.lastIndex) }
        }
    }
    // Groups opened to choose from; not kept across sections.
    val open = remember { mutableStateListOf<String>() }
    var renaming by remember { mutableStateOf<String?>(null) }
    // The node and what deleting it breaks, once the core said.
    var deleting by remember { mutableStateOf<Pair<String, NodeReferences>?>(null) }
    var removing by remember { mutableStateOf<NodeSection?>(null) }
    val manual = sources.manual.associateBy { it.name }
    var sourceAction by remember { mutableStateOf<NodeAction?>(null) }
    val nodeTile: @Composable (String, String?, Boolean, Modifier, () -> Unit) -> Unit = { name, current, enabled, modifier, choose ->
        val own = manual[name]
        val id = if (own == null) name.substringAfterLast(" · ", "") else ""
        val local = sources.locals.any { it.id == id }
        val remote = id in sources.subscriptions || subs.any { it.id == id }
        val actions = if (own == null && !local && !remote) emptyList() else buildList {
            add("test" to stringResource(R.string.test))
            add("details" to stringResource(R.string.view_details))
            if (local || own?.editable == true) add("edit" to stringResource(R.string.edit_more))
            if (local || own != null) add("rename" to stringResource(R.string.rename_more))
            add("copy" to stringResource(R.string.copy_as_manual_more))
            if (local || own != null) add("delete" to stringResource(R.string.delete_more))
        }
        NodeTile(snapshot?.label(name, texts) ?: name.removeSuffix(" · $id"), current == name, enabled, vm.delays[name],
            modifier, actions, !vm.editing, choose) { key ->
            when {
                key == "test" -> vm.measure(name)
                own != null && key == "edit" -> imports.editNode(name)
                own != null && key == "rename" -> renaming = name
                own != null && key == "delete" -> scope.launch { deleting = name to vm.nodeReferences(name) }
                else -> sourceAction = NodeAction(name, id, key, remote)
            }
        }
    }
    // Items: title, the 节点选择 card, then the slots.
    val target = when {
        snapshot == null || selected == null -> null
        selected == AUTO -> 1
        else -> slots.indexOfFirst { it is Slot.Row && selected in it.names }.takeIf { it >= 0 }?.let { 2 + it }
    }
    val below by remember(target) { derivedStateOf {
        val t = target ?: return@derivedStateOf false
        val info = list.layoutInfo
        val row = info.visibleItemsInfo.find { it.index == t }
        if (row != null) row.offset + row.size / 2 > info.viewportEndOffset - info.afterContentPadding
        else t > (info.visibleItemsInfo.lastOrNull()?.index ?: Int.MAX_VALUE)
    } }
    // Below the small title bar, not under it.
    val clearance = with(LocalDensity.current) { (60.dp + 8.dp).roundToPx() }
    Screen(stringResource(R.string.nodes), bottom, list,
        actions = {
            if (snapshot != null && members.isNotEmpty()) PillButton(if (vm.testing) stringResource(R.string.cancel) else stringResource(R.string.test), ready) {
                if (vm.testing) vm.cancelTests() else vm.measure()
            }
            Spacer(Modifier.width(8.dp))
            AddMenu(!vm.busy && !vm.editing && !vm.testing, imports)
        },
        overlay = {
            if (below && target != null && selected != null) Jump(snapshot!!.label(selected, texts),
                Modifier.align(Alignment.BottomCenter).padding(bottom = bottom + 12.dp)) {
                scope.launch { list.animateScrollToItem(target, -clearance) }
            }
        }) {
        if (snapshot != null) item("select") {
            PanelSlice(first = true, last = true) {
                CardTitle(stringResource(R.string.group_select))
                Box(Modifier.padding(horizontal = CardInset).padding(top = 4.dp, bottom = 10.dp)) {
                    AutoTile(selected == AUTO, !vm.busy,
                        snapshot.auto.takeIf { selected == AUTO && it.isNotBlank() }?.let { snapshot.label(it, texts) }) {
                        vm.choose(SELECT, AUTO)
                    }
                }
            }
        }
        items(slots, key = { slot ->
            when (slot) {
                is Slot.Head -> "h:${slot.section.kind}:${slot.section.id}"
                is Slot.Row -> "r:${slot.section.kind}:${slot.section.id}:${slot.index}"
            }
        }) { slot ->
            when (slot) {
                is Slot.Head -> PanelSlice(first = true, last = slot.last) {
                    val s = slot.section
                    val sub = subs.find { it.id == s.id }.takeIf { s.kind == NodeSection.Kind.SUBSCRIPTION }
                    SourceHead(texts.title(s), sub?.let { texts.standing(it, now) }, when (s.kind) {
                        NodeSection.Kind.MANUAL -> emptyList()
                        NodeSection.Kind.SUBSCRIPTION -> listOfNotNull("refresh" to stringResource(R.string.update), "edit" to stringResource(R.string.edit_more), "remove" to stringResource(R.string.delete_more))
                        NodeSection.Kind.LOCAL -> listOf("remove" to stringResource(R.string.delete_more))
                    }, !vm.busy && !vm.editing) {
                        when (it) {
                            "refresh" -> vm.refreshSubscription(s.id)
                            "edit" -> imports.editSubscription(s.id)
                            else -> removing = s
                        }
                    }
                    if (slot.last) Spacer(Modifier.height(2.dp))
                }
                is Slot.Row -> PanelSlice(first = false, last = slot.last) {
                    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)
                        .padding(start = CardInset, end = CardInset, top = 8.dp, bottom = if (slot.last) 10.dp else 0.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (name in slot.names) {
                            nodeTile(name, selected, !vm.busy && name in selectable, Modifier.weight(1f).fillMaxHeight()) {
                                if (name != selected) vm.choose(SELECT, name)
                            }
                        }
                        if (slot.names.size == 1) Spacer(Modifier.weight(1f))
                    }
                }
            }
        }
        if (snapshot == null) return@Screen
        val (chosen, automatic) = snapshot.groups.partition { it.type == "select" }
        for (g in chosen + automatic) {
            val manualGroup = g.type == "select"
            val expanded = manualGroup && g.name in open
            val rows = if (expanded) g.all.chunked(2) else emptyList()
            item("gh:${g.name}") {
                PanelSlice(first = true, last = rows.isEmpty()) {
                    GroupRow(g, snapshot, manualGroup, expanded) {
                        if (expanded) open.remove(g.name) else open.add(g.name)
                    }
                }
            }
            tiles("gr:${g.name}", rows, g.now, !vm.busy, nodeTile) { if (it != g.now) vm.choose(g.name, it) }
        }
    }
    sourceAction?.let { SourceNodeDialog(vm, it) { sourceAction = null } }
    renaming?.let { name -> RenameNodeDialog(vm, name, sources) { renaming = null } }
    deleting?.let { (name, references) ->
        val sentences = texts.sentences(references)
        Dialog(stringResource(R.string.delete_title, snapshot?.label(name, texts) ?: name), { deleting = null },
            text = if (sentences.isEmpty()) null else { { Text(sentences.joinToString("\n")) } },
            confirm = {
                TextButton(onClick = { deleting = null; vm.edit("removeNodes", org.json.JSONArray().put(name).toString()) { failed ->
                    if (failed != null) vm.message = nodeEditText(failed)
                } }, colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(stringResource(R.string.delete)) }
            },
            cancel = { TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.cancel)) } })
    }
    removing?.let { s ->
        if (s.kind == NodeSection.Kind.SUBSCRIPTION) RemoveSubscriptionDialog(vm, s.id, s.name, s.members.size) { removing = null }
        else Dialog(stringResource(R.string.delete_title, texts.title(s)), { removing = null },
            text = if (s.members.isEmpty()) null else { { Text(pluralStringResource(R.plurals.deletes_nodes, s.members.size, s.members.size)) } },
            confirm = {
                TextButton(onClick = { removing = null; vm.edit("removeLocalSource", s.id) { failed ->
                    if (failed != null) vm.message = nodeEditText(failed)
                } }, colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text(stringResource(R.string.delete)) }
            },
            cancel = { TextButton(onClick = { removing = null }) { Text(stringResource(R.string.cancel)) } })
    }
}

/** A source card's head: its name, the subscription's standing as a grey word, and its actions behind ⋮. */
@Composable
private fun SourceHead(title: String, standing: String?, actions: List<Pair<String, String>>, enabled: Boolean, choose: (String) -> Unit) {
    val colors = MaterialTheme.colorScheme
    var menu by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(start = CardInset, end = 6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(title, Modifier.weight(1f).semantics { heading() }, style = CardTitleStyle, maxLines = 2, overflow = TextOverflow.Ellipsis)
        if (standing != null) Text(standing, Modifier.padding(start = 12.dp), style = MaterialTheme.typography.bodyLarge,
            color = colors.onSurfaceVariant, maxLines = 1)
        if (actions.isNotEmpty()) Box {
            IconButton(onClick = { menu = true }, enabled = enabled) {
                Icon(painterResource(R.drawable.more), stringResource(R.string.actions_for, title), Modifier.size(20.dp), tint = colors.onSurfaceVariant)
            }
            DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
                for ((key, label) in actions) DropdownMenuItem(text = { Text(label) }, onClick = { menu = false; choose(key) })
            }
        } else Spacer(Modifier.height(48.dp).width(10.dp))
    }
}

/** Where nodes and subscriptions are added, the same four entries wherever it appears. */
@Composable
internal fun AddMenu(enabled: Boolean, imports: Imports) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { open = true }, enabled = enabled, colors = IconButtonDefaults.iconButtonColors(containerColor = cardFill,
            disabledContainerColor = cardFill)) {
            Icon(painterResource(R.drawable.add), stringResource(R.string.add))
        }
        DropdownMenu(open, { open = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
            DropdownMenuItem(text = { Text(stringResource(R.string.paste_links_more)) }, onClick = { open = false; imports.pasteLinks() })
            DropdownMenuItem(text = { Text(stringResource(R.string.add_node_more)) }, onClick = { open = false; imports.addNode() })
            DropdownMenuItem(text = { Text(stringResource(R.string.add_subscription_more)) }, onClick = { open = false; imports.subscribe() })
            HorizontalDivider()
            DropdownMenuItem(text = { Text(stringResource(R.string.import_file_more)) }, onClick = { open = false; imports.file() })
        }
    }
}

/** Rows of two tiles, each row one lazy item, so a long list composes only what is on screen. */
private fun LazyListScope.tiles(key: String, rows: List<List<String>>, selected: String?, enabled: Boolean,
                                tile: @Composable (String, String?, Boolean, Modifier, () -> Unit) -> Unit,
                                choose: (String) -> Unit) {
    itemsIndexed(rows, key = { i, _ -> "$key:$i" }) { i, row ->
        PanelSlice(first = false, last = i == rows.lastIndex) {
            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)
                .padding(start = CardInset, end = CardInset, top = 8.dp, bottom = if (i == rows.lastIndex) 10.dp else 0.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (name in row) tile(name, selected, enabled, Modifier.weight(1f).fillMaxHeight()) { choose(name) }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

/** Tap selects a node and long press opens the actions for its source. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun NodeTile(name: String, on: Boolean, enabled: Boolean, ms: Int?, modifier: Modifier,
                     actions: List<Pair<String, String>> = emptyList(), actionsEnabled: Boolean = true,
                     choose: () -> Unit, act: (String) -> Unit = {}) {
    val colors = MaterialTheme.colorScheme
    val selected = selectedColors
    var menu by remember { mutableStateOf(false) }
    val press = if (actions.isEmpty() || !actionsEnabled) Modifier.selectable(on, enabled, Role.RadioButton, onClick = choose)
    else Modifier.semantics { this.selected = on }
        .combinedClickable(role = Role.RadioButton, onLongClickLabel = stringResource(R.string.actions), onLongClick = { menu = true },
            onClick = { if (enabled) choose() })
    Box(modifier) {
        // Before a test the name sits in the middle; with a result the name tops and the latency bottoms the tile.
        Column(Modifier.fillMaxSize().heightIn(min = 56.dp).clip(TileShape).background(if (on) selected.fill else tileFill)
            .then(press).padding(start = 14.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
            verticalArrangement = if (ms == null) Arrangement.Center else Arrangement.SpaceBetween) {
            Text(name, style = TileName, fontWeight = if (on) FontWeight.Bold else FontWeight.Medium,
                color = if (on) selected.text else if (enabled) colors.onSurface else colors.onSurfaceVariant,
                maxLines = 3, overflow = TextOverflow.Ellipsis)
            if (ms != null) Text(delayLabel(ms), Modifier.padding(top = 4.dp), style = TileDelay.merge(Numbers),
                color = delayColor(ms), maxLines = 1)
        }
        if (actions.isNotEmpty()) DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill,
            border = raisedBorder) {
            for ((key, label) in actions) DropdownMenuItem(text = { Text(label) }, onClick = { menu = false; act(key) })
        }
    }
}

/** 自动选择 across the card; its current member trailing while it is the choice. */
@Composable
private fun AutoTile(on: Boolean, enabled: Boolean, member: String?, choose: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val selected = selectedColors
    Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).clip(TileShape).background(if (on) selected.fill else tileFill)
        .selectable(on, enabled, Role.RadioButton, choose).padding(horizontal = 14.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.group_auto), Modifier.weight(1f), style = TileName, fontWeight = if (on) FontWeight.Bold else FontWeight.Medium,
            color = if (on) selected.text else colors.onSurface, maxLines = 1)
        if (member != null) Text(member, Modifier.padding(start = 12.dp).widthIn(max = 200.dp), style = TileName,
            color = if (on) selected.text else colors.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** A group's name and its current choice; a group chosen by hand opens to its members. */
@Composable
private fun GroupRow(g: Choice, snapshot: Snapshot, manual: Boolean, expanded: Boolean, toggle: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val texts = texts()
    Row(Modifier.fillMaxWidth().then(if (manual) Modifier.clickable(role = Role.Button, onClick = toggle) else Modifier)
        .heightIn(min = 48.dp).padding(start = CardInset, end = 14.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(snapshot.label(g.name, texts), Modifier.weight(1f), style = CardTitleStyle, maxLines = 2, overflow = TextOverflow.Ellipsis)
        // Open, the members show the choice; the row does not say it again.
        if (!expanded) Text(if (g.now.isEmpty()) "—" else snapshot.label(g.now, texts), Modifier.padding(start = 12.dp).widthIn(max = 200.dp),
            style = MaterialTheme.typography.bodyLarge, color = colors.onSurfaceVariant, textAlign = TextAlign.End,
            maxLines = 2, overflow = TextOverflow.Ellipsis)
        if (manual) Icon(painterResource(R.drawable.expand), if (expanded) stringResource(R.string.collapse) else stringResource(R.string.expand),
            Modifier.padding(start = 4.dp).size(22.dp).rotate(if (expanded) 180f else 0f), tint = colors.onSurfaceVariant)
        else Spacer(Modifier.width(4.dp))
    }
}
