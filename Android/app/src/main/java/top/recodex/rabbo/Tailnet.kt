package top.recodex.rabbo

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject

// Match the hosted control plane's browser policy. Check the raw authority
// as well so java.net.URI and the Android intent agree on the destination.
internal object TailnetLogin {
    fun accepts(link: String): Boolean {
        val uri = try { java.net.URI(link) } catch (_: java.net.URISyntaxException) { return false }
        val host = uri.host?.lowercase() ?: return false
        if (uri.scheme != "https" || (host != "tailscale.com" && !host.endsWith(".tailscale.com"))) return false
        val authority = uri.rawAuthority.lowercase()
        return authority == host || authority == "$host:443"
    }
}

private val hostLabel = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
private val states = mapOf("starting" to R.string.connecting, "running" to R.string.connected, "needs-login" to R.string.tailnet_login_needed,
    "needs-approval" to R.string.tailnet_approval_needed, "expired" to R.string.tailnet_login_expired, "stopped" to R.string.stopped)

private enum class Action(val code: Int) { STATUS(0), LOGIN(1), LOGOUT(2), RECONNECT(3) }

@Composable
internal fun TailnetPage(bottom: Dp, demo: JSONObject?, back: () -> Unit) {
    val context = LocalContext.current
    val settings = remember { Settings(context) }
    val vpn by TunnelService.state.collectAsStateWithLifecycle()
    var enabled by remember { mutableStateOf(demo != null || settings.tailnet) }
    var name by remember { mutableStateOf(settings.tailnetName) }
    val editable = vpn.phase == Phase.OFF
    val connected = enabled && vpn.phase == Phase.ON
    var visible by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<JSONObject?>(null) }
    var action by remember { mutableStateOf(Action.STATUS) }
    var error by remember { mutableStateOf<Int?>(null) }
    var unavailable by remember { mutableStateOf(false) }
    var naming by remember { mutableStateOf(false) }
    var confirmLogout by remember { mutableStateOf(false) }

    LifecycleStartEffect(Unit) {
        visible = true
        onStopOrDispose { visible = false }
    }
    LaunchedEffect(connected, visible, action) {
        if (!connected || !visible) {
            action = Action.STATUS
            status = null
            error = null
            unavailable = false
            confirmLogout = false
            return@LaunchedEffect
        }
        if (demo != null) { status = demo; action = Action.STATUS; return@LaunchedEffect }
        val request = action
        var attempts = 0
        while (true) {
            val command = if (attempts == 0) request else Action.STATUS
            val reply = withContext(Dispatchers.IO) { RustTunnel.tailnetRequest(command.code) }
            // Only a user-initiated login can launch a browser. Never keep
            // the one-time URL in UI state, saved state, or diagnostics.
            val link = reply?.remove("authURL") as? String
            status = reply
            unavailable = reply == null
            if (reply == null) {
                if (request != Action.STATUS) {
                    error = R.string.tailnet_try_later
                    break
                }
                delay(5000)
                continue
            }
            if (request == Action.LOGIN) {
                if (!link.isNullOrBlank()) {
                    if (!TailnetLogin.accepts(link)) {
                        error = R.string.tailnet_link_invalid
                    } else {
                        try {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
                        } catch (_: android.content.ActivityNotFoundException) {
                            error = R.string.tailnet_no_browser
                        } catch (_: SecurityException) {
                            error = R.string.tailnet_open_denied
                        }
                    }
                    break
                }
                if (reply.optString("state") in listOf("running", "needs-approval")) break
                if (++attempts >= 30) {
                    error = R.string.tailnet_no_link
                    break
                }
                delay(500)
            } else if (request != Action.STATUS) break
            else delay(5000)
        }
        action = Action.STATUS
    }

    val info = status
    val state = info?.optString("state")
    val problem = info?.optString("problem").orEmpty()
    val peers = info?.optJSONArray("peers")
    val devices = List(peers?.length() ?: 0) { peers!!.getJSONObject(it) }
    BackHandler(onBack = back)
    Screen("Tailscale", bottom, back = back) {
        item("switch") {
            Panel {
                Row(Modifier.fillMaxWidth().toggleable(enabled, enabled = editable, role = Role.Switch) {
                    settings.tailnet = it
                    enabled = it
                    error = null
                }.heightIn(min = RowHeight).padding(horizontal = CardInset), verticalAlignment = Alignment.CenterVertically) {
                    Text("Tailscale", Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                    Toggle(enabled, null, enabled = editable)
                }
                if (enabled) CardRow(stringResource(R.string.device_name), name, if (editable) { { naming = true } } else null)
            }
            when {
                !editable -> Note(stringResource(R.string.tailnet_change_when_off))
                enabled -> Note(stringResource(R.string.tailnet_runs_when_on))
            }
            if (enabled) Note(stringResource(R.string.tailnet_direct_note))
        }
        if (connected) item("status") {
            Panel {
                CardRow(stringResource(R.string.status), stringResource(when {
                    unavailable -> R.string.tailnet_unavailable
                    problem == "tailnet-lock" -> R.string.tailnet_lock_failed
                    problem.isNotEmpty() -> R.string.cannot_start
                    else -> states[state] ?: R.string.tailnet_reading
                }))
                info?.optString("tailnet")?.takeIf { it.isNotBlank() }?.let { CardRow("Tailnet", it) }
                info?.optJSONArray("ips")?.optString(0)?.takeIf { it.isNotEmpty() }?.let { CopyRow(stringResource(R.string.this_device), it, listOf(stringResource(R.string.copy_address) to it)) }
                info?.optString("suffix")?.takeIf { it.isNotBlank() }?.let { CardRow("MagicDNS", it) }
                if (!unavailable && state in states) Row(Modifier.padding(horizontal = CardInset - 12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    val ready = action == Action.STATUS
                    if (state == "needs-login" || state == "expired") {
                        TextButton({ error = null; action = Action.LOGIN }, enabled = ready) { Text(stringResource(R.string.sign_in_more)) }
                    } else TextButton({ error = null; action = Action.RECONNECT }, enabled = ready) { Text(stringResource(R.string.reconnect)) }
                    if (state == "running" || state == "needs-approval") {
                        TextButton({ confirmLogout = true }, enabled = ready) { Text(stringResource(R.string.sign_out_more)) }
                    }
                    if (!ready) CircularProgressIndicator(Modifier.padding(start = 8.dp).size(18.dp), strokeWidth = 2.dp)
                }
            }
            (error ?: R.string.tailnet_lock_note.takeIf { problem == "tailnet-lock" })?.let { Note(stringResource(it)) }
        }
        if (devices.isNotEmpty()) {
            item("devices") { PanelSlice(first = true, last = false) { CardTitle(stringResource(R.string.devices)) } }
            itemsIndexed(devices) { i, peer ->
                PanelSlice(first = false, last = i == devices.lastIndex) {
                    val label = peer.optString("name")
                    val ips = peer.optJSONArray("ips").let { a -> List(a?.length() ?: 0) { a!!.getString(it) } }
                    val v4 = ips.firstOrNull { ':' !in it }
                    val v6 = ips.firstOrNull { ':' in it }
                    CopyRow(label, if (peer.optBoolean("online")) stringResource(R.string.online) else stringResource(R.string.offline), listOfNotNull(stringResource(R.string.copy_device_name) to label,
                        v4?.let { stringResource(R.string.copy_address) to it },
                        v6?.let { stringResource(if (v4 != null) R.string.copy_ipv6 else R.string.copy_address) to it }))
                }
            }
        }
    }
    if (naming) HostnameDialog(name, { naming = false }) { settings.tailnetName = it; name = it }
    if (confirmLogout) Dialog(stringResource(R.string.sign_out_title), { confirmLogout = false },
        text = { Text(stringResource(R.string.sign_out_message)) },
        confirm = { TextButton({ confirmLogout = false; error = null; action = Action.LOGOUT }, colors = Confirming) { Text(stringResource(R.string.sign_out)) } },
        cancel = { TextButton({ confirmLogout = false }) { Text(stringResource(R.string.cancel)) } })
}

@Composable
private fun HostnameDialog(name: String, close: () -> Unit, save: (String) -> Unit) {
    var draft by rememberSaveable { mutableStateOf(name) }
    val valid = hostLabel.matches(draft)
    val submit = { if (valid) { save(draft); close() } }
    Dialog(stringResource(R.string.device_name), close,
        text = {
            OutlinedTextField(draft, { draft = it.trim().lowercase().take(63) }, singleLine = true, shape = FieldShape, isError = !valid,
                supportingText = if (valid) null else { { Text(stringResource(R.string.device_name_hint)) } },
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { submit() }))
        },
        confirm = { TextButton(submit, enabled = valid && draft != name) { Text(stringResource(R.string.save)) } },
        cancel = { TextButton(close) { Text(stringResource(R.string.cancel)) } })
}

/** A row whose touch opens the menu that copies what it names. */
@Composable
private fun CopyRow(name: String, value: String, items: List<Pair<String, String>>) {
    val context = LocalContext.current
    var open by remember { mutableStateOf(false) }
    Box {
        CardRow(name, value) { open = true }
        Box(Modifier.align(Alignment.BottomEnd)) {
            DropdownMenu(open, { open = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
                for ((label, text) in items) DropdownMenuItem(text = { Text(label) }, onClick = {
                    open = false
                    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(name, text))
                })
            }
        }
    }
}
