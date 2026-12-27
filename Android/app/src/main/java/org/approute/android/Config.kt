package org.approute.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** One fact per line, the value trailing. */
@Composable
private fun Fact(name: String, value: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(name, Modifier.weight(1f))
        Text(value, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
internal fun ImportDialog(summary: Summary, policies: Int?, replacing: Boolean, confirm: () -> Unit, dismiss: () -> Unit) {
    // Nodes join the configuration (replacing only nodes imported the same way); a configuration file replaces it.
    val verb = if (replacing && summary.config) "替换" else "导入"
    val title = if (summary.config) "${verb}配置？" else "导入 ${summary.nodes} 个节点？"
    val plain = !summary.recovery && !summary.config && summary.reasons.isEmpty() && summary.replaced == 0
    Dialog(title, dismiss,
        text = if (plain) null else { {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (summary.recovery) {
                    Text("原配置无法解密。继续导入将替换原配置，保留加密备份，并停用无法解密的模块。")
                }
                if (summary.config) {
                    if (summary.secrets) {
                        Text("替换当前配置会覆盖已编辑的节点。")
                        // A subscription's nodes are known only once it is downloaded.
                        if (summary.nodes > 0) Fact("节点", "${summary.nodes} 个")
                        if (summary.subscriptions > 0) Fact("订阅", "${summary.subscriptions} 个")
                    } else Fact("节点和订阅地址", "不包含")
                    if (summary.groups > 0) Fact("策略组", "${summary.groups} 个")
                    if (policies != null && policies > 0) Fact("应用策略", "$policies 个")
                    summary.mode?.takeIf { it.key != "rule" }?.let { Fact("出站模式", it.label) }
                } else {
                    if (summary.replaced > 0) Text("替换之前导入的 ${summary.replaced} 个节点，覆盖对这些节点的本地修改。")
                    if (summary.reasons.isNotEmpty()) {
                        Text("跳过 ${summary.skipped} 个")
                        summary.reasons.forEach {
                            Text(it, style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        } },
        confirm = { TextButton(onClick = confirm) { Text(verb) } },
        cancel = { TextButton(onClick = dismiss) { Text("取消") } })
}

@Composable
internal fun PasswordDialog(wrong: Boolean, busy: Boolean, unlock: (String) -> Unit, edited: () -> Unit, cancel: () -> Unit) {
    var password by remember { mutableStateOf("") }
    val submit = { if (password.isNotEmpty() && !busy) unlock(password) }
    Dialog("输入密码", cancel,
        text = {
            OutlinedTextField(password, { password = it; edited() }, singleLine = true, shape = FieldShape,
                visualTransformation = PasswordVisualTransformation(), isError = wrong,
                supportingText = if (wrong) { { Text("密码不对") } } else null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { submit() }))
        },
        confirm = { TextButton(onClick = submit, enabled = password.isNotEmpty() && !busy) { Text("打开") } },
        cancel = { TextButton(onClick = cancel) { Text("取消") } })
}

/** Like the Mac's export panel: with nodes and addresses the file is encrypted, so it asks for a password twice. */
@Composable
internal fun ExportDialog(vm: HomeViewModel, close: () -> Unit) {
    var secrets by rememberSaveable { mutableStateOf(true) }
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    val submit = {
        problem = vm.export(if (secrets) password else null, confirmation) { close() }
    }
    val dismiss = { if (!vm.exporting) close() }
    Dialog("导出配置", dismiss,
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth().clickable(!vm.exporting, role = Role.Switch) { secrets = !secrets; problem = null },
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("包含节点和订阅地址", Modifier.weight(1f))
                    Toggle(secrets, null, enabled = !vm.exporting)
                }
                if (secrets) {
                    OutlinedTextField(password, { password = it; problem = null }, singleLine = true, label = { Text("密码") }, shape = FieldShape,
                        enabled = !vm.exporting, visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next))
                    OutlinedTextField(confirmation, { confirmation = it; problem = null }, singleLine = true, shape = FieldShape,
                        label = { Text("确认密码") }, enabled = !vm.exporting, isError = problem != null,
                        visualTransformation = PasswordVisualTransformation(),
                        supportingText = { Text(problem ?: "忘记密码将无法打开此文件") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { submit() }))
                }
            }
        },
        confirm = {
            TextButton(onClick = submit, enabled = !vm.exporting) {
                if (vm.exporting) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text("导出…")
            }
        },
        cancel = { TextButton(onClick = dismiss, enabled = !vm.exporting) { Text("取消") } })
}

/** A row whose ⋮ opens a menu of actions; the row's state is the trailing word. */
@Composable
private fun MenuRow(name: String, value: String, enabled: Boolean, options: List<Pair<String, String>>, choose: (String) -> Unit) {
    val colors = MaterialTheme.colorScheme
    var menu by remember { mutableStateOf(false) }
    Box {
        Row(Modifier.fillMaxWidth().clickable(enabled, role = Role.DropdownList) { menu = true }
            .heightIn(min = RowHeight).padding(start = CardInset, end = 12.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Text(name, Modifier.weight(1f), style = CardTitleStyle, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(value, Modifier.padding(start = 12.dp).widthIn(max = 180.dp), style = MaterialTheme.typography.bodyLarge,
                color = colors.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Icon(painterResource(R.drawable.more), null, Modifier.padding(start = 4.dp).size(20.dp), tint = colors.onSurfaceVariant)
        }
        Box(Modifier.align(Alignment.BottomEnd)) {
            DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill,
                border = raisedBorder) {
                for ((key, label) in options) DropdownMenuItem(
                    text = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    onClick = { menu = false; choose(key) })
            }
        }
    }
}

/** Opened from the overview's 订阅 card: one card per subscription, its name and standing, then the facts its server reports.
 *  Its ⋮ has the same 更新 / 编辑… / 删除… as the subscription's card on the 节点 page. */
@Composable
internal fun SubscriptionsPage(vm: HomeViewModel, bottom: Dp, imports: Imports, back: () -> Unit) {
    BackHandler(onBack = back)
    val subs = vm.snapshot?.subscriptions.orEmpty()
    var removing by remember { mutableStateOf<Subscription?>(null) }
    val now = System.currentTimeMillis()
    Screen("订阅", bottom, back = back) {
        items(subs, key = { it.id }) { s ->
            Panel {
                MenuRow(s.name, s.standing(now) ?: "${s.nodes} 个节点", !vm.busy && !vm.editing,
                    listOf("refresh" to "更新", "edit" to "编辑…", "remove" to "删除…")) {
                    when (it) {
                        "refresh" -> vm.refreshSubscription(s.id)
                        "edit" -> imports.editSubscription(s.id)
                        else -> removing = s
                    }
                }
                s.usage()?.let { CardRow("流量", it) }
                if (s.expire > 0) CardRow("到期",
                    java.time.Instant.ofEpochSecond(s.expire).atZone(java.time.ZoneId.systemDefault()).toLocalDate().toString())
                CardRow("上次更新", if (s.updatedAt > 0) age(now - s.updatedAt) else "未更新")
            }
        }
        item("add") {
            Box(Modifier.padding(top = CardGap)) { PillButton("添加订阅…", !vm.busy) { imports.subscribe() } }
        }
    }
    removing?.let { s -> RemoveSubscriptionDialog(vm, s.id, s.name, s.nodes) { removing = null } }
}

/** The one word a subscription's row says instead of its node count, as on the Mac (App/Logic/Subscriptions.swift): expired
 *  wins over used up, which wins over a failed update, which wins over expiring within a week. */
internal fun Subscription.standing(now: Long): String? {
    val left = expire * 1000 - now
    return when {
        expire > 0 && left <= 0 -> "已到期"
        total > 0 && used >= total -> "流量已用完"
        error != null && error != "duplicate-name" -> if (nodes > 0) "无法更新" else "没有节点"
        expire > 0 && left < 7 * DAY -> "${(left + DAY - 1) / DAY} 天后到期"
        else -> null
    }
}

/** used / total, the unit said once when both share it (12.4 / 200 GB). */
internal fun Subscription.usage(): String? {
    if (total <= 0) return null
    val base = quotaBase(total)
    val (u, unit) = bytes(used, base).split('\u00A0').let { it[0] to it[1] }
    val all = bytes(total, base)
    return if (all.endsWith("\u00A0$unit")) "$u / $all" else "${bytes(used, base)} / $all"
}

private const val DAY = 86_400_000L

private fun age(ms: Long): String {
    val s = maxOf(0L, ms / 1000)
    return when {
        s < 60 -> "刚刚"
        s < 3600 -> "${s / 60} 分钟前"
        s < 86400 -> "${s / 3600} 小时前"
        else -> "${s / 86400} 天前"
    }
}
