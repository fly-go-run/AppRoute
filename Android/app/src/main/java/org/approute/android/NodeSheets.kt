package org.approute.android

import androidx.compose.foundation.layout.*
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
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.approute.android.NodeLinkForm.Draft
import org.approute.android.NodeLinkForm.FieldId
import org.approute.android.NodeLinkForm.Kind
import org.approute.android.NodeLinkForm.Security
import org.approute.android.NodeLinkForm.Transport

internal val Confirming @Composable get() = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)

/** 重命名…: a manual node's name; the core moves the groups and rules that name it. */
@Composable
internal fun RenameNodeDialog(vm: HomeViewModel, name: String, sources: Sources, close: () -> Unit) {
    var draft by rememberSaveable { mutableStateOf(name) }
    var failure by remember { mutableStateOf<String?>(null) }
    val trimmed = draft.trim()
    val problem = if (trimmed == name) null
    else NodeLinkForm.nameProblem(draft, sources.taken, sources.manual.map { it.name }.filter { it != name })
    val message = problem ?: failure
    val save = {
        if (problem == null && trimmed != name && !vm.editing) vm.edit("renameNode", trimmed, name) { code ->
            if (code == null) close() else failure = nodeEditText(code)
        }
    }
    Dialog("重命名", { if (!vm.editing) close() },
        text = {
            OutlinedTextField(draft, { draft = it; failure = null }, singleLine = true, shape = FieldShape, label = { Text("名称") },
                isError = message != null, enabled = !vm.editing, supportingText = message?.let { { Text(it) } },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done), keyboardActions = KeyboardActions(onDone = { save() }))
        },
        confirm = {
            TextButton(onClick = save, enabled = problem == null && trimmed != name && !vm.editing) {
                if (vm.editing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text("重命名")
            }
        },
        cancel = { TextButton(onClick = close, enabled = !vm.editing) { Text("取消") } })
}

@Composable
internal fun RemoveSubscriptionDialog(vm: HomeViewModel, id: String, name: String, nodes: Int, close: () -> Unit) {
    Dialog("删除 $name？", close,
        text = if (nodes > 0) { { Text("同时删除 $nodes 个节点") } } else null,
        confirm = { TextButton(onClick = { close(); vm.removeSubscription(id) }, colors = Confirming) { Text("删除") } },
        cancel = { TextButton(onClick = close) { Text("取消") } })
}

/** 添加订阅… and 编辑…: name, address and update interval. Editing, only the stored address's host shows (来源), and an empty
 *  新地址 keeps the stored one. */
@Composable
internal fun SubscriptionDialog(vm: HomeViewModel, editing: String?, close: () -> Unit) {
    val stored = editing?.let { vm.sources.subscriptions[it] }
    var name by rememberSaveable(editing, stored != null) { mutableStateOf(stored?.name ?: "") }
    var address by rememberSaveable(editing) { mutableStateOf("") }
    var interval by rememberSaveable(editing, stored != null) { mutableIntStateOf(stored?.interval ?: ProxyDefaults.SUBSCRIPTION_INTERVAL) }
    val intervals = if (subscriptionIntervals.any { it.first == interval }) subscriptionIntervals
        else subscriptionIntervals + (interval to "$interval 秒")
    var failure by remember { mutableStateOf<String?>(null) }
    // What is wrong before the core is asked.
    var local by remember { mutableStateOf<String?>(null) }
    var sent by remember { mutableStateOf(false) }
    val busy = vm.subscribing || vm.editing
    // Adding goes through the existing path, which downloads the subscription before it closes.
    LaunchedEffect(vm.subscribing) {
        if (editing == null && sent && !vm.subscribing && vm.subscriptionError == null) close()
    }
    val error = local ?: if (editing == null) vm.subscriptionError else failure
    val nameError = error?.takeIf { it == subscriptionText("name-empty") || it == subscriptionText("name-taken") ||
        it == subscriptionText("name-control") } ?: subscriptionText("name-empty").takeIf { editing != null && name.isBlank() }
    val addressError = error?.takeIf { it != nameError }
    val canSave = !busy && if (editing == null) address.isNotBlank() else stored != null && (name.isNotBlank())
    val save = {
        val problem = subscriptionAddressProblem(address)
        if (canSave && problem != null) {
            local = problem
        } else if (canSave) {
            if (editing == null) { sent = true; vm.addSubscription(address, name, interval) }
            else {
                val change = org.json.JSONObject().put("name", name.trim()).put("interval", interval)
                if (address.isNotBlank()) change.put("url", address.trim())
                vm.edit("editSubscription", editing, change.toString()) { code ->
                    if (code == null) close() else failure = subscriptionText(code) ?: "无法保存订阅"
                }
            }
        }
    }
    val dismiss = { if (!busy) { vm.subscriptionError = null; close() } }
    Dialog(if (editing == null) "添加订阅" else "编辑订阅", dismiss,
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                stored?.host?.takeIf { it.isNotEmpty() }?.let { host ->
                    Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("来源", Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(host, Modifier.padding(start = 12.dp), color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1,
                            overflow = TextOverflow.MiddleEllipsis)
                    }
                }
                OutlinedTextField(address, { address = it; failure = null; local = null; vm.subscriptionError = null }, singleLine = true,
                    shape = FieldShape, label = { Text(if (editing == null) "地址" else "新地址") }, enabled = !busy,
                    isError = addressError != null, placeholder = { Text(if (editing == null) "https://" else "不更改") },
                    supportingText = addressError?.let { { Text(it) } },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next, autoCorrectEnabled = false))
                OutlinedTextField(name, { name = it; failure = null; local = null; vm.subscriptionError = null }, singleLine = true, shape = FieldShape,
                    label = { Text("名称") }, enabled = !busy, isError = nameError != null,
                    placeholder = if (editing == null) { { Text("自动命名") } } else null,
                    supportingText = nameError?.let { { Text(it) } },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done), keyboardActions = KeyboardActions(onDone = { save() }))
                Choice("更新间隔", intervals, interval, !busy) { interval = it }
            }
        },
        confirm = {
            TextButton(onClick = save, enabled = canSave) {
                if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text(if (editing == null) "添加" else "保存")
            }
        },
        cancel = { TextButton(onClick = dismiss, enabled = !busy) { Text("取消") } })
}

/** 粘贴链接…: share links typed or pasted, one per line. The clipboard is read only when 粘贴 is pressed; under the text each line's
 *  name as the core reads it, or why it will not be added (a line that is no node shows its start). */
@Composable
internal fun AddLinksDialog(vm: HomeViewModel, close: () -> Unit) {
    val context = LocalContext.current
    var text by rememberSaveable { mutableStateOf("") }
    var preview by remember { mutableStateOf<LinkPreview?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(text) {
        if (text.isBlank()) { preview = null; return@LaunchedEffect }
        delay(250)
        preview = vm.previewLinks(text)
    }
    val count = preview?.count ?: 0
    val add = {
        if (count > 0 && !vm.editing) vm.edit("addLinks", text) { code ->
            if (code == null) close() else failure = nodeEditText(code)
        }
    }
    Dialog("粘贴链接", { if (!vm.editing) close() },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(text, { text = it; failure = null }, Modifier.fillMaxWidth().heightIn(min = 120.dp), shape = FieldShape,
                    placeholder = { Text("每行一条分享链接") }, enabled = !vm.editing, maxLines = 8,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, capitalization = KeyboardCapitalization.None,
                        autoCorrectEnabled = false))
                FilledTonalButton(onClick = {
                    val clip = context.getSystemService(android.content.ClipboardManager::class.java).primaryClip
                    clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
                        ?.takeIf { it.isNotBlank() }?.let { text = it.trim(); failure = null }
                }, enabled = !vm.editing) { Text("粘贴") }
                preview?.rows?.forEach { row ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        val colors = MaterialTheme.colorScheme
                        if (row.name == null && row.line != null) Text(row.line, Modifier.weight(1f), maxLines = 1,
                            overflow = TextOverflow.MiddleEllipsis, color = colors.onSurfaceVariant,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
                        else Text(row.name ?: row.type?.let(::protocolLabel) ?: "", Modifier.weight(1f), maxLines = 1,
                            overflow = TextOverflow.Ellipsis, color = if (row.word == null) colors.onSurface else colors.onSurfaceVariant)
                        Text(row.word ?: row.type?.let(::protocolLabel) ?: "", Modifier.padding(start = 12.dp),
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                    }
                }
                failure?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            }
        },
        confirm = {
            TextButton(onClick = add, enabled = count > 0 && !vm.editing) {
                if (vm.editing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                else Text(if (count > 1) "添加 $count 个节点" else "添加")
            }
        },
        cancel = { TextButton(onClick = close, enabled = !vm.editing) { Text("取消") } })
}

/** A closed menu that shows only the chosen option, as the Mac's pickers do. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun <T> Choice(label: String, options: List<Pair<T, String>>, value: T, enabled: Boolean = true, choose: (T) -> Unit) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(open, { if (enabled) open = it }) {
        OutlinedTextField(options.firstOrNull { it.first == value }?.second ?: "", {}, readOnly = true, singleLine = true,
            label = { Text(label) }, shape = FieldShape, enabled = enabled,
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(open) },
            modifier = Modifier.fillMaxWidth().menuAnchor(MenuAnchorType.PrimaryNotEditable, enabled))
        ExposedDropdownMenu(open, { open = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill) {
            for ((key, text) in options) DropdownMenuItem(text = { Text(text) }, onClick = { open = false; choose(key) },
                contentPadding = ExposedDropdownMenuDefaults.ItemContentPadding)
        }
    }
}

/**
 * 添加节点… and 编辑… (the Mac's NodeFormSheet): one node as a form, full screen. [editing] is the node's name, null when adding.
 * A message under a field shows once the field was left or 添加 / 保存 was pressed; the core refuses what it cannot run.
 */
@Composable
internal fun NodeFormDialog(vm: HomeViewModel, editing: String?, close: () -> Unit) {
    var original by remember { mutableStateOf<String?>(null) }
    var loaded by remember { mutableStateOf(editing == null) }
    var draft by remember { mutableStateOf(Draft(Kind.VLESS)) }
    var initial by remember { mutableStateOf<Draft?>(null) }
    LaunchedEffect(editing) {
        if (editing == null) return@LaunchedEffect
        val link = vm.manualLink(editing)
        val parsed = link?.let(NodeLinkForm::parse)
        if (parsed == null) { vm.message = "无法编辑此节点"; close(); return@LaunchedEffect }
        // The name the core uses, which is what groups and rules refer to.
        val start = parsed.copy(name = editing)
        original = link
        draft = start
        initial = start
        loaded = true
    }
    val touched = remember { mutableStateListOf<FieldId>() }
    var attempted by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var previewing by remember { mutableStateOf(false) }
    val sources = vm.sources
    val problems = NodeLinkForm.problems(draft).toMutableMap().apply {
        if (draft.name.trim() != editing) NodeLinkForm.nameProblem(draft.name, sources.taken,
            sources.manual.map { it.name }.filter { it != editing })?.let { put(FieldId.NAME, it) }
    }
    fun message(f: FieldId) = if (attempted || f in touched) problems[f] else null
    val changed = initial == null || draft != initial
    val save = {
        attempted = true
        if (problems.isEmpty() && changed && !vm.editing && !previewing) {
            val link = NodeLinkForm.link(draft, original)
            val done: (String?) -> Unit = { code -> if (code == null) close() else failure = nodeEditText(code) }
            if (editing != null) vm.edit("replaceLink", link, editing, done)
            else {
                previewing = true
                val submitted = draft
                scope.launch {
                    try {
                        val row = vm.previewLinks(link)?.rows?.singleOrNull()
                        if (draft != submitted) return@launch
                        if (row == null || row.status != "new") failure = row?.word ?: "无法解析"
                        else vm.edit("addLinks", link, null, done)
                    } finally { previewing = false }
                }
            }
        }
    }
    androidx.compose.ui.window.Dialog({ if (!vm.editing) close() },
        DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(start = 4.dp, end = 12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = close, enabled = !vm.editing) { Icon(painterResource(R.drawable.close), "取消") }
                    Text(if (editing == null) "添加节点" else "编辑节点", Modifier.weight(1f).padding(start = 4.dp),
                        style = MaterialTheme.typography.titleLarge, maxLines = 1)
                    TextButton(onClick = save, enabled = loaded && changed && !vm.editing && !previewing) {
                        if (vm.editing || previewing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        else Text(if (editing == null) "添加" else "保存")
                    }
                }
                if (!loaded) return@Column
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).imePadding()
                    .padding(start = 16.dp, end = 16.dp, bottom = 24.dp)) {
                    failure?.let {
                        Text(it, Modifier.padding(start = 8.dp, top = 4.dp), color = MaterialTheme.colorScheme.error)
                    }
                    FormCard {
                        if (editing == null) Choice("类型", Kind.entries.map { it to it.label }, draft.kind) { kind ->
                            if (kind != draft.kind) {
                                // Another type starts from its defaults; what the types share stays.
                                draft = Draft(kind, name = draft.name, host = draft.host)
                                touched.clear()
                            }
                        } else ReadOnly("类型", draft.kind.label)
                        Field("名称", draft.name, message(FieldId.NAME), FieldId.NAME, touched, placeholder = "必填") { draft = draft.copy(name = it) }
                    }
                    FormCard {
                        Field("地址", draft.host, message(FieldId.HOST), FieldId.HOST, touched, placeholder = "域名或 IP",
                            keyboard = KeyboardType.Uri) { draft = draft.copy(host = it) }
                        Field("端口", draft.port, message(FieldId.PORT), FieldId.PORT, touched,
                            placeholder = if (draft.kind == Kind.HYSTERIA2) "443 或 443,20000-30000" else "443",
                            keyboard = if (draft.kind == Kind.HYSTERIA2) KeyboardType.Ascii else KeyboardType.Number) { draft = draft.copy(port = it) }
                        if (draft.kind == Kind.SHADOWSOCKS) Choice("加密方式", NodeLinkForm.ciphers.map { it to it }, draft.method) {
                            draft = draft.copy(method = it)
                        }
                        Secret(if (draft.kind in setOf(Kind.VLESS, Kind.VMESS, Kind.TUIC)) "UUID" else "密码", draft.secret,
                            message(FieldId.SECRET), FieldId.SECRET, touched, if (draft.secretIsOptional) "可选" else "必填") {
                            draft = draft.copy(secret = it)
                        }
                        if (draft.kind == Kind.TUIC) Secret("密码", draft.password, message(FieldId.PASSWORD), FieldId.PASSWORD, touched,
                            if (draft.passwordIsOptional) "可选" else "必填") { draft = draft.copy(password = it) }
                        if (draft.kind == Kind.VMESS) Choice("加密方式", NodeLinkForm.vmessCiphers.map { it to if (it == "auto") "自动" else it },
                            draft.cipher) { draft = draft.copy(cipher = it) }
                    }
                    when (draft.kind) {
                        Kind.VLESS -> VlessFields(draft, touched, ::message) { draft = it }
                        Kind.VMESS, Kind.TROJAN -> {
                            FormCard { TransportFields(draft, listOf(Transport.TCP, Transport.WS)) { draft = it } }
                            FormCard {
                                if (draft.kind == Kind.VMESS) Choice("安全", listOf(Security.NONE, Security.TLS).map { it to it.label }, draft.security) {
                                    draft = draft.copy(security = it)
                                }
                                if (draft.kind == Kind.TROJAN || draft.security == Security.TLS) {
                                    Plain("SNI", draft.sni, draft.host.ifEmpty { "同地址" }) { draft = draft.copy(sni = it) }
                                    Choice("指纹", NodeLinkForm.fingerprints.map { it to it }, draft.fingerprint) { draft = draft.copy(fingerprint = it) }
                                }
                            }
                        }
                        Kind.HYSTERIA2 -> {
                            FormCard {
                                Plain("SNI", draft.sni, draft.host.ifEmpty { "同地址" }) { draft = draft.copy(sni = it) }
                                Choice("混淆", listOf(false to "无", true to "Salamander"), draft.obfs) { draft = draft.copy(obfs = it) }
                                if (draft.obfs) Field("混淆密码", draft.obfsPassword, message(FieldId.OBFS_PASSWORD), FieldId.OBFS_PASSWORD,
                                    touched, placeholder = "必填") { draft = draft.copy(obfsPassword = it) }
                                Field("证书指纹", draft.pin, message(FieldId.PIN), FieldId.PIN, touched, placeholder = "可选") {
                                    draft = draft.copy(pin = it)
                                }
                            }
                            FormCard {
                                Field("上行", draft.up, message(FieldId.UP), FieldId.UP, touched, placeholder = "未设置",
                                    keyboard = KeyboardType.Number, suffix = "Mbps") { draft = draft.copy(up = it) }
                                Field("下行", draft.down, message(FieldId.DOWN), FieldId.DOWN, touched, placeholder = "未设置",
                                    keyboard = KeyboardType.Number, suffix = "Mbps") { draft = draft.copy(down = it) }
                            }
                        }
                        Kind.TUIC -> {
                            FormCard {
                                Choice("拥塞控制", NodeLinkForm.Congestion.entries.map { it to it.label }, draft.congestion) { draft = draft.copy(congestion = it) }
                                Choice("UDP 转发", NodeLinkForm.UdpRelay.entries.map { it to it.label }, draft.udpRelay) { draft = draft.copy(udpRelay = it) }
                                SwitchRow("0-RTT", draft.zeroRtt) { draft = draft.copy(zeroRtt = it) }
                            }
                            FormCard { Plain("SNI", draft.sni, draft.host.ifEmpty { "同地址" }) { draft = draft.copy(sni = it) } }
                        }
                        Kind.ANYTLS -> FormCard { Plain("SNI", draft.sni, draft.host.ifEmpty { "同地址" }) { draft = draft.copy(sni = it) } }
                        Kind.SHADOWSOCKS -> {}
                    }
                }
            }
        }
    }
}

@Composable
private fun VlessFields(draft: Draft, touched: MutableList<FieldId>, message: (FieldId) -> String?, set: (Draft) -> Unit) {
    FormCard {
        TransportFields(draft, Transport.entries) { d ->
            // Reality does not run over WebSocket; Vision only over TCP.
            set(d.copy(security = if (d.transport == Transport.WS && d.security == Security.REALITY) Security.TLS else d.security,
                vision = d.vision && d.transport == Transport.TCP))
        }
        if (draft.transport == Transport.XHTTP) Choice("模式", NodeLinkForm.XhttpMode.entries.map { it to it.label }, draft.mode) {
            set(draft.copy(mode = it))
        }
        if (draft.security != Security.NONE && draft.transport == Transport.TCP) Choice("流控",
            listOf(false to "无", true to NodeLinkForm.VISION), draft.vision) { set(draft.copy(vision = it)) }
    }
    FormCard {
        val options = Security.entries.filter { !(it == Security.REALITY && draft.transport == Transport.WS) }
        Choice("安全", options.map { it to it.label }, draft.security) { set(draft.copy(security = it, vision = draft.vision && it != Security.NONE)) }
        if (draft.security == Security.REALITY) Field("SNI", draft.sni, message(FieldId.SNI), FieldId.SNI, touched, placeholder = "必填",
            keyboard = KeyboardType.Uri) { set(draft.copy(sni = it)) }
        else if (draft.security != Security.NONE) Plain("SNI", draft.sni, draft.host.ifEmpty { "同地址" }) { set(draft.copy(sni = it)) }
        if (draft.security == Security.REALITY) {
            Field("公钥", draft.publicKey, message(FieldId.PUBLIC_KEY), FieldId.PUBLIC_KEY, touched, placeholder = "必填") {
                set(draft.copy(publicKey = it))
            }
            Field("Short ID", draft.shortId, message(FieldId.SHORT_ID), FieldId.SHORT_ID, touched, placeholder = "可选") {
                set(draft.copy(shortId = it))
            }
        }
        if (draft.security != Security.NONE) Choice("指纹", NodeLinkForm.fingerprints.map { it to it }, draft.fingerprint) {
            set(draft.copy(fingerprint = it))
        }
    }
}

@Composable
private fun TransportFields(draft: Draft, options: List<Transport>, set: (Draft) -> Unit) {
    Choice("传输", options.map { it to it.label }, draft.transport) { set(draft.copy(transport = it)) }
    if (draft.transport != Transport.TCP) {
        Plain("路径", draft.path, "/") { set(draft.copy(path = it)) }
        Plain("Host", draft.hostHeader, draft.host.ifEmpty { "同地址" }) { set(draft.copy(hostHeader = it)) }
    }
}

/** A Form section: the fields of one concern in one card. */
@Composable
private fun FormCard(content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.padding(top = CardGap).fillMaxWidth(), shape = RoundedCornerShape(CardRadius), color = cardFill) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
    }
}

@Composable
private fun ReadOnly(label: String, value: String) {
    OutlinedTextField(value, {}, Modifier.fillMaxWidth(), readOnly = true, enabled = false, singleLine = true, label = { Text(label) },
        shape = FieldShape, colors = OutlinedTextFieldDefaults.colors(disabledTextColor = MaterialTheme.colorScheme.onSurface))
}

@Composable
private fun Field(label: String, value: String, message: String?, id: FieldId, touched: MutableList<FieldId>, placeholder: String,
                  keyboard: KeyboardType = KeyboardType.Text, suffix: String? = null, change: (String) -> Unit) {
    var focused by remember { mutableStateOf(false) }
    OutlinedTextField(value, change, Modifier.fillMaxWidth().onFocusChanged {
        if (focused && !it.isFocused && id !in touched) touched.add(id)
        focused = it.isFocused
    }, singleLine = true, label = { Text(label) }, placeholder = { Text(placeholder) }, shape = FieldShape,
        suffix = suffix?.let { { Text(it) } }, isError = message != null, supportingText = message?.let { { Text(it) } },
        keyboardOptions = KeyboardOptions(keyboardType = keyboard, autoCorrectEnabled = false, imeAction = ImeAction.Next))
}

@Composable
private fun Plain(label: String, value: String, placeholder: String, change: (String) -> Unit) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), singleLine = true, label = { Text(label) },
        placeholder = { Text(placeholder) }, shape = FieldShape,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Next))
}

@Composable
private fun Secret(label: String, value: String, message: String?, id: FieldId, touched: MutableList<FieldId>, placeholder: String,
                   change: (String) -> Unit) {
    var shown by remember { mutableStateOf(false) }
    var focused by remember { mutableStateOf(false) }
    OutlinedTextField(value, change, Modifier.fillMaxWidth().onFocusChanged {
        if (focused && !it.isFocused && id !in touched) touched.add(id)
        focused = it.isFocused
    }, singleLine = true, label = { Text(label) }, placeholder = { Text(placeholder) }, shape = FieldShape,
        isError = message != null, supportingText = message?.let { { Text(it) } },
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = { shown = !shown }) {
                Icon(painterResource(if (shown) R.drawable.visibility_off else R.drawable.visibility), if (shown) "隐藏$label" else "显示$label")
            }
        },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false, imeAction = ImeAction.Next))
}

@Composable
private fun SwitchRow(label: String, on: Boolean, change: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(start = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        Toggle(on, change)
    }
}

/** Credentials stay in memory only for the lifetime of this dialog. */
@Composable
internal fun SourceNodeDialog(vm: HomeViewModel, action: NodeAction, close: () -> Unit) {
    var info by remember { mutableStateOf<org.json.JSONObject?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    val fields = remember { mutableStateMapOf<String, String>() }
    val details = action.action == "details"
    val deleting = action.action == "delete"
    val copying = action.action == "copy"
    val title = when (action.action) {
        "edit" -> "编辑节点"
        "rename" -> "重命名"
        "copy" -> "复制为手动节点"
        "delete" -> "删除节点？"
        else -> "节点详情"
    }
    LaunchedEffect(action) {
        val result = vm.sourceNode(action)
        val values = result?.optJSONObject("fields")
        if (values == null) failure = nodeEditText(result?.optString("error") ?: "missing")
        else {
            for (key in values.keys()) fields[key] = values.getString(key)
            if (copying) fields["name"] = fields["name"].orEmpty() + " 副本"
            info = result
        }
    }
    val editable = info?.optBoolean("editable") == true
    Dialog(title, { if (!vm.editing) close() }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (info == null && failure == null) CircularProgressIndicator()
            if (info != null) {
                if (deleting) Text("将从本机配置中删除「" + fields["name"] + "」。")
                else {
                    Text(protocolLabel(info!!.optString("kind")))
                    if (copying) Text("保存到「手动副本」，原节点保持不变。")
                    else if (action.remote) Text("订阅节点只读，可复制为手动节点后编辑。")
                    if (!editable && !details) Text("此协议暂不支持表单编辑。")
                    for ((key, label) in listOf("name" to "名称", "server" to "服务器", "port" to "端口", "username" to "用户名",
                        "password" to "密码", "uuid" to "UUID", "auth-str" to "认证密钥", "sni" to "SNI", "servername" to "服务器名称")) {
                        val value = fields[key] ?: continue
                        if (action.action == "rename" && key != "name") continue
                        val secret = key in listOf("password", "uuid", "auth-str")
                        if (details || !editable) ReadOnly(label, if (secret) "••••••" else value)
                        else OutlinedTextField(value, { fields[key] = it; failure = null }, Modifier.fillMaxWidth(),
                            enabled = !vm.editing, singleLine = true, shape = FieldShape, label = { Text(label) },
                            visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
                            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = when {
                                secret -> KeyboardType.Password
                                key == "port" -> KeyboardType.Number
                                else -> KeyboardType.Text
                            }))
                    }
                }
            }
            failure?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }
    }, confirm = {
        if (details) TextButton(onClick = close) { Text("完成") }
        else TextButton(enabled = info != null && (deleting || editable) && !vm.editing, onClick = {
            val original = info!!.getJSONObject("fields")
            val patch = org.json.JSONObject()
            for ((key, value) in fields) if (value != original.optString(key)) patch.put(key, value)
            if (action.action == "rename" && patch.length() == 0) { close(); return@TextButton }
            val request = action.request().put("revision", info!!.getString("revision")).put("fields", patch)
            vm.edit("changeSourceNode", request.toString(), action.target.takeIf { action.remote }) {
                if (it == null) close() else failure = nodeEditText(it)
            }
        }) { Text(if (deleting) "删除" else "保存") }
    }, cancel = { if (!details) TextButton(onClick = close, enabled = !vm.editing) { Text("取消") } })
}
