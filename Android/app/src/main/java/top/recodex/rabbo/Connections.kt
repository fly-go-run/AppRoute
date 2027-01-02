package top.recodex.rabbo

import android.content.res.Resources
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleStartEffect
import org.json.JSONArray
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** The tunnel's resolver (TunnelService's VPN DNS server). */
private const val TUNNEL_DNS = "10.73.0.2"

/** One connection the engine carried (rust-core connection log); end is 0 while it is open. */
internal data class Conn(
    val start: Long, val end: Long, val target: String, val host: String, val rule: String, val payload: String,
    val chain: List<String>, val up: Long, val down: Long, val failure: String, val dns: String
) {
    val open get() = end == 0L
    /** The name the core found, else the address the app opened (TUN only sees addresses). */
    val name get() = host.ifEmpty { target.substringBeforeLast(':').removeSurrounding("[", "]") }.ifEmpty { "—" }
    val exit get() = chain.lastOrNull().orEmpty()

    companion object {
        fun parse(raw: ByteArray): List<Conn> {
            val a = JSONArray(raw.decodeToString())
            return List(a.length()) { i ->
                val o = a.getJSONObject(i)
                val chain = o.optJSONArray("chain")
                Conn(o.optLong("start"), o.optLong("end"), o.optString("target"), o.optString("host"), o.optString("rule"),
                    o.optString("payload"), List(chain?.length() ?: 0) { chain!!.getString(it) }, o.optLong("up"),
                    o.optLong("down"), o.optString("failure"), o.optString("dns"))
            }
        }
    }
}

private fun Resources.ruleText(c: Conn) = when {
    c.rule == "RuleSet" && c.payload.isNotEmpty() -> c.payload
    c.rule == "Match" -> getString(R.string.rule_final)
    c.rule.isEmpty() -> "—"
    c.payload.isEmpty() -> c.rule
    else -> "${c.rule} ${builtInName(c.payload)}"
}

@StringRes
private fun failureText(kind: String) = when (kind) {
    "offline" -> R.string.failure_offline
    "refused" -> R.string.failure_refused
    "timeout" -> R.string.timed_out
    "auth" -> R.string.failure_auth
    "dns" -> R.string.failure_dns
    "strict-direct" -> R.string.failure_strict
    else -> R.string.failed
}

private fun rejects(name: String) = name == "REJECT" || name == "REJECT-DROP"

/** A policy or node as the user knows it: DIRECT is 直连, REJECT is 拦截, a node its display name. */
private fun Snapshot?.hop(name: String, texts: Resources) = when {
    rejects(name) -> texts.getString(R.string.blocked)
    this == null -> if (name == DIRECT) texts.getString(R.string.direct) else texts.builtInName(name)
    else -> label(name, texts)
}

/** Where a connection went: the last hop of its chain, as the detail's 出口 ends. */
private fun Snapshot?.exitText(c: Conn, texts: Resources) = if (c.exit.isEmpty()) "—" else hop(c.exit, texts)

/** What the engine is carrying, then what it finished, newest first; DNS stays out (every lookup is its own flow). */
@Composable
internal fun ConnectionsPage(vm: HomeViewModel, state: VpnState, bottom: Dp) {
    // Polled only while this section is on screen.
    LifecycleStartEffect(vm) {
        vm.watchConnections(true)
        onStopOrDispose { vm.watchConnections(false) }
    }
    val snapshot = vm.snapshot
    val texts = texts()
    // Neither DNS nor Android's Private DNS probe of the tunnel's resolver (DNS over TLS to 10.73.0.2:853; nothing answers
    // there, and the system falls back to plain DNS) is traffic the user made.
    val (open, ended) = vm.connections.filter { it.dns.isEmpty() && !it.target.startsWith("$TUNNEL_DNS:") }.partition { it.open }
    var shown by remember { mutableStateOf<Conn?>(null) }
    Screen(stringResource(R.string.connections), bottom) {
        if (state.traffic == null && open.isEmpty() && ended.isEmpty()) item("none") {
            Text(stringResource(if (state.phase == Phase.ON) R.string.no_connections else R.string.not_connected), Modifier.fillMaxWidth().padding(top = 48.dp),
                style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center)
        }
        state.traffic?.let { traffic ->
            item("today") {
                Panel {
                    Row(Modifier.fillMaxWidth().heightIn(min = 44.dp).padding(horizontal = CardInset),
                        verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.proxied_today), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                        Text(amount(bytes(traffic.today), arrowStyle = SpanStyle(), unitStyle = SpanStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold)),
                            Modifier.padding(start = 16.dp), style = TextStyle(fontFamily = SystemFont, fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.Bold).merge(Numbers),
                            maxLines = 1)
                    }
                }
            }
        }
        for ((title, list) in listOf(R.string.connections_open to open, R.string.connections_ended to ended)) {
            if (list.isEmpty()) continue
            item("header-$title") { PanelSlice(first = true, last = false) { CardTitle(stringResource(title)) } }
            itemsIndexed(list, key = { i, c -> "$title-${c.start}-${c.end}-$i" }) { i, c ->
                PanelSlice(first = false, last = i == list.lastIndex) {
                    ConnectionRow(c, snapshot.exitText(c, texts)) { shown = c }
                }
            }
        }
    }
    shown?.let { c -> ConnectionSheet(c, snapshot) { shown = null } }
}

@Composable
private fun ConnectionRow(c: Conn, exit: String, open: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().clickable(onClick = open).heightIn(min = 60.dp)
        .padding(horizontal = CardInset, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(c.name, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.MiddleEllipsis)
            Text(exit, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        // A failure is said where the traffic would be; a block already says 拦截 as its exit.
        val trailing = when {
            rejects(c.exit) || c.failure == "rejected" -> null
            c.failure.isNotEmpty() -> stringResource(failureText(c.failure))
            !c.open -> bytes(c.up + c.down)
            else -> null
        }
        if (trailing != null) Text(trailing, Modifier.padding(start = 12.dp),
            style = MaterialTheme.typography.bodyMedium.merge(Numbers), color = colors.onSurfaceVariant, maxLines = 1)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ConnectionSheet(c: Conn, snapshot: Snapshot?, dismiss: () -> Unit) {
    val clock = remember { SimpleDateFormat("HH:mm:ss", Locale.ROOT) }
    val texts = texts()
    val facts = buildList {
        // Without a name the title is the address already; a fake IP (198.18.0.0/16, session.go) only stands in for the name.
        if (c.host.isNotEmpty() && c.target.isNotEmpty() && !c.target.startsWith("198.18."))
            add(R.string.address to c.target)
        add(R.string.rule to texts.ruleText(c))
        add(R.string.exit to c.chain.joinToString(" → ") { snapshot.hop(it, texts) }.ifEmpty { "—" })
        // A blocked connection says so in its exit.
        if (c.failure.isNotEmpty() && c.failure != "rejected") add(R.string.result to texts.getString(failureText(c.failure)))
        if (!c.open && c.failure.isEmpty()) add(R.string.traffic to "↑\u00A0${bytes(c.up)}   ↓\u00A0${bytes(c.down)}")
        if (c.start != 0L) add(R.string.started to clock.format(Date(c.start)))
        if (!c.open) add(R.string.ended to clock.format(Date(c.end)))
    }
    val colors = MaterialTheme.colorScheme
    ModalBottomSheet(onDismissRequest = dismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = cardFill) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, bottom = 24.dp)) {
            Text(c.host.ifEmpty { c.target.ifEmpty { "—" } }, Modifier.padding(bottom = 12.dp),
                style = TextStyle(fontFamily = SystemFont, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold))
            for ((name, value) in facts) Row(Modifier.fillMaxWidth().heightIn(min = 44.dp).padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(name), style = MaterialTheme.typography.bodyLarge, color = colors.onSurfaceVariant)
                Text(value, Modifier.weight(1f).padding(start = 24.dp), style = MaterialTheme.typography.bodyLarge.merge(Numbers),
                    textAlign = TextAlign.End)
            }
        }
    }
}
