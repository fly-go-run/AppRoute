package org.approute.android

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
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
private val states = mapOf("starting" to "正在连接", "running" to "已连接", "needs-login" to "待登录",
    "needs-approval" to "待管理员批准", "expired" to "登录已过期", "stopped" to "已停止")

private enum class Action(val code: Int) { STATUS(0), LOGIN(1), LOGOUT(2), RECONNECT(3) }

@Composable
internal fun TailnetPage(bottom: Dp, back: () -> Unit) {
    val context = LocalContext.current
    val settings = remember { Settings(context) }
    val vpn by TunnelService.state.collectAsStateWithLifecycle()
    var enabled by remember { mutableStateOf(settings.tailnet) }
    var name by remember { mutableStateOf(settings.tailnetName) }
    val editable = vpn.phase == Phase.OFF
    val connected = enabled && vpn.phase == Phase.ON
    var visible by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<JSONObject?>(null) }
    var action by remember { mutableStateOf(Action.STATUS) }
    var error by remember { mutableStateOf<String?>(null) }
    var unavailable by remember { mutableStateOf(false) }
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
                    error = "操作未完成，请重试"
                    break
                }
                delay(5000)
                continue
            }
            if (request == Action.LOGIN) {
                if (!link.isNullOrBlank()) {
                    if (!TailnetLogin.accepts(link)) {
                        error = "无法验证登录地址"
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
                    error = "获取登录地址超时，请重试"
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
    val peers = info?.optJSONArray("peers")
    val devices = List(peers?.length() ?: 0) { peers!!.getJSONObject(it) }
    BackHandler(onBack = back)
    Screen("Tailscale", bottom, back = back) {
        item {
            Panel {
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp).heightIn(min = RowHeight),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("启用", Modifier.weight(1f))
                    Switch(checked = enabled, enabled = editable, onCheckedChange = {
                        settings.tailnet = it
                        enabled = it
                        error = null
                    })
                }
                if (enabled) {
                    HorizontalDivider()
                    if (editable) {
                        OutlinedTextField(name, { input ->
                            name = input.lowercase().take(63)
                            if (hostLabel.matches(name)) settings.tailnetName = name
                        }, label = { Text("设备名") }, singleLine = true, isError = !hostLabel.matches(name),
                            modifier = Modifier.fillMaxWidth().padding(16.dp))
                    } else CardRow("设备名", settings.tailnetName)
                }
            }
            val note = when {
                !editable -> "请先断开 AppRoute，再更改开关或设备名。"
                enabled && !hostLabel.matches(name) -> "仅可使用小写字母、数字和中间的连字符。当前生效的设备名为 ${settings.tailnetName}。"
                enabled -> "回到首页连接 AppRoute，然后在这里登录。标记为直连的应用不会经过此隧道。"
                else -> "在同一个 VPN 中访问 Tailscale 设备，无需启动第二个 VPN。"
            }
            Text(note, Modifier.padding(16.dp), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (connected) {
            item {
                Panel {
                    CardRow("状态", when {
                        unavailable -> "暂时不可用"
                        info?.optString("problem") == "tailnet-lock" -> "Tailnet Lock 验证未通过"
                        info?.has("problem") == true -> "启动失败"
                        else -> states[state] ?: "读取中"
                    })
                    info?.optString("tailnet")?.takeIf { it.isNotBlank() }?.let { CardRow("网络", it) }
                    info?.optJSONArray("ips")?.optString(0)?.let { SelectionContainer { CardRow("本机地址", it) } }
                    info?.optString("suffix")?.takeIf { it.isNotBlank() }?.let { CardRow("MagicDNS", it) }
                    Row(Modifier.padding(horizontal = 8.dp)) {
                        val ready = action == Action.STATUS
                        if (state in listOf("needs-login", "expired", "stopped") && info?.has("problem") != true) {
                            TextButton(enabled = ready, onClick = { error = null; action = Action.LOGIN }) {
                                Text(if (ready) "登录 Tailscale" else "正在获取登录地址…")
                            }
                        } else if (info?.optString("problem") == "tailnet-lock") {
                            TextButton(enabled = ready, onClick = { error = null; action = Action.RECONNECT }) { Text("重试验证") }
                        } else if (state == "running" || state == "needs-approval") {
                            TextButton(enabled = ready, onClick = { error = null; action = Action.RECONNECT }) { Text("重新连接") }
                            TextButton(enabled = ready, onClick = { confirmLogout = true }) { Text("退出登录") }
                        }
                    }
                }
                error?.let { Text(it, Modifier.padding(16.dp), color = MaterialTheme.colorScheme.error) }
            }
            if (devices.isNotEmpty()) item {
                Text("设备", Modifier.padding(16.dp), style = MaterialTheme.typography.titleSmall)
            }
            itemsIndexed(devices) { i, peer ->
                PanelSlice(i == 0, i == devices.lastIndex) {
                    if (i > 0) HorizontalDivider()
                    SelectionContainer {
                        Column(Modifier.fillMaxWidth().padding(16.dp)) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(peer.optString("name"), Modifier.weight(1f))
                                Text(if (peer.optBoolean("online")) "在线" else "离线",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    style = MaterialTheme.typography.bodySmall)
                            }
                            peer.optJSONArray("ips")?.let { ips ->
                                for (j in 0 until ips.length()) Text(ips.getString(j),
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
    if (confirmLogout) AlertDialog(onDismissRequest = { confirmLogout = false },
        title = { Text("退出 Tailscale？") }, text = { Text("下次访问此网络需要重新登录。") },
        confirmButton = { TextButton(onClick = {
            confirmLogout = false
            error = null
            action = Action.LOGOUT
        }) { Text("退出登录") } },
        dismissButton = { TextButton(onClick = { confirmLogout = false }) { Text("取消") } })
}
