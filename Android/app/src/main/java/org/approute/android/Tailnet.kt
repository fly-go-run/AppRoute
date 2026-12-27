package org.approute.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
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
private val states = mapOf("starting" to "正在连接", "running" to "已连接", "needs-login" to "需要登录",
    "needs-approval" to "等待管理员批准", "expired" to "登录已过期", "stopped" to "已停止")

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
    var error by remember { mutableStateOf<String?>(null) }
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
                    error = "操作未完成，稍后再试"
                    break
                }
                delay(5000)
                continue
            }
            if (request == Action.LOGIN) {
                if (!link.isNullOrBlank()) {
                    if (!TailnetLogin.accepts(link)) {
                        error = "无法验证登录链接"
                    } else {
                        try {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
                        } catch (_: android.content.ActivityNotFoundException) {
                            error = "找不到可用的浏览器"
                        } catch (_: SecurityException) {
                            error = "系统不允许打开登录页面"
                        }
                    }
                    break
                }
                if (reply.optString("state") in listOf("running", "needs-approval")) break
                if (++attempts >= 30) {
                    error = "没有拿到登录链接，稍后再试"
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
                if (enabled) CardRow("设备名", name, if (editable) { { naming = true } } else null)
            }
            when {
                !editable -> Note("断开 AppRoute 后可更改")
                enabled -> Note("连接 AppRoute 后运行")
            }
            if (enabled) Note("直连应用不能访问 tailnet")
        }
        if (connected) item("status") {
            Panel {
                CardRow("状态", when {
                    unavailable -> "暂时不可用"
                    problem == "tailnet-lock" -> "Tailnet Lock 验证未通过"
                    problem.isNotEmpty() -> "无法启动"
                    else -> states[state] ?: "正在读取状态"
                })
                info?.optString("tailnet")?.takeIf { it.isNotBlank() }?.let { CardRow("Tailnet", it) }
                info?.optJSONArray("ips")?.optString(0)?.takeIf { it.isNotEmpty() }?.let { CopyRow("本机地址", it, listOf("拷贝地址" to it)) }
                info?.optString("suffix")?.takeIf { it.isNotBlank() }?.let { CardRow("MagicDNS", it) }
                if (!unavailable && state in states) Row(Modifier.padding(horizontal = CardInset - 12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    val ready = action == Action.STATUS
                    if (state == "needs-login" || state == "expired") {
                        TextButton({ error = null; action = Action.LOGIN }, enabled = ready) { Text("登录…") }
                    } else TextButton({ error = null; action = Action.RECONNECT }, enabled = ready) { Text("重新连接") }
                    if (state == "running" || state == "needs-approval") {
                        TextButton({ confirmLogout = true }, enabled = ready) { Text("退出登录…") }
                    }
                    if (!ready) CircularProgressIndicator(Modifier.padding(start = 8.dp).size(18.dp), strokeWidth = 2.dp)
                }
            }
            (error ?: "需要管理员确认设备签名".takeIf { problem == "tailnet-lock" })?.let { Note(it) }
        }
        if (devices.isNotEmpty()) {
            item("devices") { PanelSlice(first = true, last = false) { CardTitle("设备") } }
            itemsIndexed(devices) { i, peer ->
                PanelSlice(first = false, last = i == devices.lastIndex) {
                    val label = peer.optString("name")
                    val ips = peer.optJSONArray("ips").let { a -> List(a?.length() ?: 0) { a!!.getString(it) } }
                    val v4 = ips.firstOrNull { ':' !in it }
                    val v6 = ips.firstOrNull { ':' in it }
                    CopyRow(label, if (peer.optBoolean("online")) "在线" else "离线", listOfNotNull("拷贝名称" to label,
                        v4?.let { "拷贝地址" to it }, v6?.let { (if (v4 != null) "拷贝 IPv6 地址" else "拷贝地址") to it }))
                }
            }
        }
    }
    if (naming) HostnameDialog(name, { naming = false }) { settings.tailnetName = it; name = it }
    if (confirmLogout) Dialog("退出登录 Tailscale？", { confirmLogout = false },
        text = { Text("再次使用需要重新登录。") },
        confirm = { TextButton({ confirmLogout = false; error = null; action = Action.LOGOUT }, colors = Confirming) { Text("退出登录") } },
        cancel = { TextButton({ confirmLogout = false }) { Text("取消") } })
}

@Composable
private fun HostnameDialog(name: String, close: () -> Unit, save: (String) -> Unit) {
    var draft by rememberSaveable { mutableStateOf(name) }
    val valid = hostLabel.matches(draft)
    val submit = { if (valid) { save(draft); close() } }
    Dialog("设备名", close,
        text = {
            OutlinedTextField(draft, { draft = it.trim().lowercase().take(63) }, singleLine = true, shape = FieldShape, isError = !valid,
                supportingText = if (valid) null else { { Text("只能用小写字母、数字和中间的连字符") } },
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { submit() }))
        },
        confirm = { TextButton(submit, enabled = valid && draft != name) { Text("保存") } },
        cancel = { TextButton(close) { Text("取消") } })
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
