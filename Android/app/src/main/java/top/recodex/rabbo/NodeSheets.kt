package top.recodex.rabbo

import androidx.annotation.StringRes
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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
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
import top.recodex.rabbo.NodeLinkForm.Draft
import top.recodex.rabbo.NodeLinkForm.FieldId
import top.recodex.rabbo.NodeLinkForm.Kind
import top.recodex.rabbo.NodeLinkForm.Security
import top.recodex.rabbo.NodeLinkForm.Transport

internal val Confirming @Composable get() = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)

/** 重命名…: a manual node's name; the core moves the groups and rules that name it. */
@Composable
internal fun RenameNodeDialog(vm: HomeViewModel, name: String, sources: Sources, close: () -> Unit) {
    var draft by rememberSaveable { mutableStateOf(name) }
    var failure by remember { mutableStateOf<Int?>(null) }
    val trimmed = draft.trim()
    val problem = if (trimmed == name) null
    else NodeLinkForm.nameProblem(draft, sources.taken, sources.manual.map { it.name }.filter { it != name })
    val message = problem?.let(::problemText) ?: failure
    val save = {
        if (problem == null && trimmed != name && !vm.editing) vm.edit("renameNode", trimmed, name) { code ->
            if (code == null) close() else failure = nodeEditText(code)
        }
    }
    Dialog(stringResource(R.string.rename), { if (!vm.editing) close() },
        text = {
            OutlinedTextField(draft, { draft = it; failure = null }, singleLine = true, shape = FieldShape, label = { Text(stringResource(R.string.name)) },
                isError = message != null, enabled = !vm.editing, supportingText = message?.let { { Text(stringResource(it)) } },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done), keyboardActions = KeyboardActions(onDone = { save() }))
        },
        confirm = {
            TextButton(onClick = save, enabled = problem == null && trimmed != name && !vm.editing) {
                if (vm.editing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text(stringResource(R.string.rename))
            }
        },
        cancel = { TextButton(onClick = close, enabled = !vm.editing) { Text(stringResource(R.string.cancel)) } })
}

@Composable
internal fun RemoveSubscriptionDialog(vm: HomeViewModel, id: String, name: String, nodes: Int, close: () -> Unit) {
    Dialog(stringResource(R.string.delete_title, name), close,
        text = if (nodes > 0) { { Text(pluralStringResource(R.plurals.deletes_nodes, nodes, nodes)) } } else null,
        confirm = { TextButton(onClick = { close(); vm.removeSubscription(id) }, colors = Confirming) { Text(stringResource(R.string.delete)) } },
        cancel = { TextButton(onClick = close) { Text(stringResource(R.string.cancel)) } })
}

/** 添加订阅… and 编辑…: name, address and update interval. Editing, only the stored address's host shows (来源), and an empty
 *  新地址 keeps the stored one. */
@Composable
internal fun SubscriptionDialog(vm: HomeViewModel, editing: String?, close: () -> Unit) {
    val stored = editing?.let { vm.sources.subscriptions[it] }
    var name by rememberSaveable(editing, stored != null) { mutableStateOf(stored?.name ?: "") }
    var address by rememberSaveable(editing) { mutableStateOf("") }
    var interval by rememberSaveable(editing, stored != null) { mutableIntStateOf(stored?.interval ?: ProxyDefaults.SUBSCRIPTION_INTERVAL) }
    val texts = texts()
    val intervals = (if (interval in subscriptionIntervals) subscriptionIntervals else subscriptionIntervals + interval)
        .map { it to texts.interval(it) }
    var failure by remember { mutableStateOf<Int?>(null) }
    // What is wrong before the core is asked.
    var local by remember { mutableStateOf<Int?>(null) }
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
        val problem = subscriptionAddressProblem(address)?.let(::subscriptionText)
        if (canSave && problem != null) {
            local = problem
        } else if (canSave) {
            if (editing == null) { sent = true; vm.addSubscription(address, name, interval) }
            else {
                val change = org.json.JSONObject().put("name", name.trim()).put("interval", interval)
                if (address.isNotBlank()) change.put("url", address.trim())
                vm.edit("editSubscription", editing, change.toString()) { code ->
                    if (code == null) close() else failure = subscriptionText(code) ?: R.string.subscription_save_failed
                }
            }
        }
    }
    val dismiss = { if (!busy) { vm.subscriptionError = null; close() } }
    Dialog(stringResource(if (editing == null) R.string.add_subscription else R.string.edit_subscription), dismiss,
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                stored?.host?.takeIf { it.isNotEmpty() }?.let { host ->
                    Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.source), Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(host, Modifier.padding(start = 12.dp), color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1,
                            overflow = TextOverflow.MiddleEllipsis)
                    }
                }
                OutlinedTextField(address, { address = it; failure = null; local = null; vm.subscriptionError = null }, singleLine = true,
                    shape = FieldShape, label = { Text(stringResource(if (editing == null) R.string.address else R.string.new_address)) }, enabled = !busy,
                    isError = addressError != null, placeholder = { Text(if (editing == null) "https://" else stringResource(R.string.unchanged)) },
                    supportingText = addressError?.let { { Text(stringResource(it)) } },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next, autoCorrectEnabled = false))
                OutlinedTextField(name, { name = it; failure = null; local = null; vm.subscriptionError = null }, singleLine = true, shape = FieldShape,
                    label = { Text(stringResource(R.string.name)) }, enabled = !busy, isError = nameError != null,
                    placeholder = if (editing == null) { { Text(stringResource(R.string.named_automatically)) } } else null,
                    supportingText = nameError?.let { { Text(stringResource(it)) } },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done), keyboardActions = KeyboardActions(onDone = { save() }))
                Choice(stringResource(R.string.update_interval), intervals, interval, !busy) { interval = it }
            }
        },
        confirm = {
            TextButton(onClick = save, enabled = canSave) {
                if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text(stringResource(if (editing == null) R.string.add else R.string.save))
            }
        },
        cancel = { TextButton(onClick = dismiss, enabled = !busy) { Text(stringResource(R.string.cancel)) } })
}

/** 粘贴链接…: share links typed or pasted, one per line. The clipboard is read only when 粘贴 is pressed; under the text each line's
 *  name as the core reads it, or why it will not be added (a line that is no node shows its start). */
@Composable
internal fun AddLinksDialog(vm: HomeViewModel, close: () -> Unit) {
    val context = LocalContext.current
    var text by rememberSaveable { mutableStateOf("") }
    var preview by remember { mutableStateOf<LinkPreview?>(null) }
    var failure by remember { mutableStateOf<Int?>(null) }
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
    Dialog(stringResource(R.string.paste_links), { if (!vm.editing) close() },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(text, { text = it; failure = null }, Modifier.fillMaxWidth().heightIn(min = 120.dp), shape = FieldShape,
                    placeholder = { Text(stringResource(R.string.paste_links_hint)) }, enabled = !vm.editing, maxLines = 8,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, capitalization = KeyboardCapitalization.None,
                        autoCorrectEnabled = false))
                FilledTonalButton(onClick = {
                    val clip = context.getSystemService(android.content.ClipboardManager::class.java).primaryClip
                    clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
                        ?.takeIf { it.isNotBlank() }?.let { text = it.trim(); failure = null }
                }, enabled = !vm.editing) { Text(stringResource(R.string.paste)) }
                preview?.rows?.forEach { row ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        val colors = MaterialTheme.colorScheme
                        if (row.name == null && row.line != null) Text(row.line, Modifier.weight(1f), maxLines = 1,
                            overflow = TextOverflow.MiddleEllipsis, color = colors.onSurfaceVariant,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
                        else Text(row.name ?: row.type?.let(::protocolLabel) ?: "", Modifier.weight(1f), maxLines = 1,
                            overflow = TextOverflow.Ellipsis, color = if (row.word == null) colors.onSurface else colors.onSurfaceVariant)
                        Text(row.word?.let { stringResource(it) } ?: row.type?.let(::protocolLabel) ?: "", Modifier.padding(start = 12.dp),
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                    }
                }
                failure?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            }
        },
        confirm = {
            TextButton(onClick = add, enabled = count > 0 && !vm.editing) {
                if (vm.editing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                else Text(if (count > 1) pluralStringResource(R.plurals.add_nodes, count, count) else stringResource(R.string.add))
            }
        },
        cancel = { TextButton(onClick = close, enabled = !vm.editing) { Text(stringResource(R.string.cancel)) } })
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
        if (parsed == null) { vm.message = R.string.node_cannot_edit; close(); return@LaunchedEffect }
        // The name the core uses, which is what groups and rules refer to.
        val start = parsed.copy(name = editing)
        original = link
        draft = start
        initial = start
        loaded = true
    }
    val touched = remember { mutableStateListOf<FieldId>() }
    var attempted by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Int?>(null) }
    val scope = rememberCoroutineScope()
    var previewing by remember { mutableStateOf(false) }
    val sources = vm.sources
    val automatic = stringResource(R.string.automatic)
    val none = stringResource(R.string.none)
    val problems = NodeLinkForm.problems(draft).toMutableMap().apply {
        if (draft.name.trim() != editing) NodeLinkForm.nameProblem(draft.name, sources.taken,
            sources.manual.map { it.name }.filter { it != editing })?.let { put(FieldId.NAME, it) }
    }
    fun message(f: FieldId) = if (attempted || f in touched) problems[f]?.let(::problemText) else null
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
                        if (row == null || row.status != "new") failure = row?.word ?: R.string.row_unreadable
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
                    IconButton(onClick = close, enabled = !vm.editing) { Icon(painterResource(R.drawable.close), stringResource(R.string.cancel)) }
                    Text(stringResource(if (editing == null) R.string.add_node else R.string.edit_node), Modifier.weight(1f).padding(start = 4.dp),
                        style = MaterialTheme.typography.titleLarge, maxLines = 1)
                    TextButton(onClick = save, enabled = loaded && changed && !vm.editing && !previewing) {
                        if (vm.editing || previewing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        else Text(stringResource(if (editing == null) R.string.add else R.string.save))
                    }
                }
                if (!loaded) return@Column
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).imePadding()
                    .padding(start = 16.dp, end = 16.dp, bottom = 24.dp)) {
                    failure?.let {
                        Text(stringResource(it), Modifier.padding(start = 8.dp, top = 4.dp), color = MaterialTheme.colorScheme.error)
                    }
                    FormCard {
                        if (editing == null) Choice(stringResource(R.string.type), Kind.entries.map { it to it.label }, draft.kind) { kind ->
                            if (kind != draft.kind) {
                                // Another type starts from its defaults; what the types share stays.
                                draft = Draft(kind, name = draft.name, host = draft.host)
                                touched.clear()
                            }
                        } else ReadOnly(stringResource(R.string.type), draft.kind.label)
                        Field(stringResource(R.string.name), draft.name, message(FieldId.NAME), FieldId.NAME, touched, placeholder = stringResource(R.string.required)) { draft = draft.copy(name = it) }
                    }
                    FormCard {
                        Field(stringResource(R.string.address), draft.host, message(FieldId.HOST), FieldId.HOST, touched, placeholder = stringResource(R.string.domain_or_ip),
                            keyboard = KeyboardType.Uri) { draft = draft.copy(host = it) }
                        Field(stringResource(R.string.port), draft.port, message(FieldId.PORT), FieldId.PORT, touched,
                            placeholder = if (draft.kind == Kind.HYSTERIA2) stringResource(R.string.port_or_hops) else "443",
                            keyboard = if (draft.kind == Kind.HYSTERIA2) KeyboardType.Ascii else KeyboardType.Number) { draft = draft.copy(port = it) }
                        if (draft.kind == Kind.SHADOWSOCKS) Choice(stringResource(R.string.cipher), NodeLinkForm.ciphers.map { it to it }, draft.method) {
                            draft = draft.copy(method = it)
                        }
                        Secret(if (draft.kind in setOf(Kind.VLESS, Kind.VMESS, Kind.TUIC)) "UUID" else stringResource(R.string.password), draft.secret,
                            message(FieldId.SECRET), FieldId.SECRET, touched, if (draft.secretIsOptional) stringResource(R.string.optional) else stringResource(R.string.required)) {
                            draft = draft.copy(secret = it)
                        }
                        if (draft.kind == Kind.TUIC) Secret(stringResource(R.string.password), draft.password, message(FieldId.PASSWORD), FieldId.PASSWORD, touched,
                            if (draft.passwordIsOptional) stringResource(R.string.optional) else stringResource(R.string.required)) { draft = draft.copy(password = it) }
                        if (draft.kind == Kind.VMESS) Choice(stringResource(R.string.cipher), NodeLinkForm.vmessCiphers.map { it to if (it == "auto") automatic else it },
                            draft.cipher) { draft = draft.copy(cipher = it) }
                    }
                    when (draft.kind) {
                        Kind.VLESS -> VlessFields(draft, touched, ::message) { draft = it }
                        Kind.VMESS, Kind.TROJAN -> {
                            FormCard { TransportFields(draft, listOf(Transport.TCP, Transport.WS)) { draft = it } }
                            FormCard {
                                if (draft.kind == Kind.VMESS) Choice(stringResource(R.string.security), listOf(Security.NONE, Security.TLS).map { it to (it.label ?: none) }, draft.security) {
                                    draft = draft.copy(security = it)
                                }
                                if (draft.kind == Kind.TROJAN || draft.security == Security.TLS) {
                                    Plain("SNI", draft.sni, draft.host.ifEmpty { stringResource(R.string.same_as_address) }) { draft = draft.copy(sni = it) }
                                    Choice(stringResource(R.string.fingerprint), NodeLinkForm.fingerprints.map { it to it }, draft.fingerprint) { draft = draft.copy(fingerprint = it) }
                                }
                            }
                        }
                        Kind.HYSTERIA2 -> {
                            FormCard {
                                Plain("SNI", draft.sni, draft.host.ifEmpty { stringResource(R.string.same_as_address) }) { draft = draft.copy(sni = it) }
                                Choice(stringResource(R.string.obfuscation), listOf(false to stringResource(R.string.none), true to "Salamander"), draft.obfs) { draft = draft.copy(obfs = it) }
                                if (draft.obfs) Field(stringResource(R.string.obfuscation_password), draft.obfsPassword, message(FieldId.OBFS_PASSWORD), FieldId.OBFS_PASSWORD,
                                    touched, placeholder = stringResource(R.string.required)) { draft = draft.copy(obfsPassword = it) }
                                Field(stringResource(R.string.certificate_fingerprint), draft.pin, message(FieldId.PIN), FieldId.PIN, touched, placeholder = stringResource(R.string.optional)) {
                                    draft = draft.copy(pin = it)
                                }
                            }
                            FormCard {
                                Field(stringResource(R.string.upload), draft.up, message(FieldId.UP), FieldId.UP, touched, placeholder = stringResource(R.string.not_set),
                                    keyboard = KeyboardType.Number, suffix = "Mbps") { draft = draft.copy(up = it) }
                                Field(stringResource(R.string.download_speed), draft.down, message(FieldId.DOWN), FieldId.DOWN, touched, placeholder = stringResource(R.string.not_set),
                                    keyboard = KeyboardType.Number, suffix = "Mbps") { draft = draft.copy(down = it) }
                            }
                        }
                        Kind.TUIC -> {
                            val native = stringResource(R.string.udp_native)
                            FormCard {
                                Choice(stringResource(R.string.congestion_control), NodeLinkForm.Congestion.entries.map { it to it.label }, draft.congestion) { draft = draft.copy(congestion = it) }
                                Choice(stringResource(R.string.udp_relay), NodeLinkForm.UdpRelay.entries.map { it to (it.label ?: native) }, draft.udpRelay) { draft = draft.copy(udpRelay = it) }
                                SwitchRow("0-RTT", draft.zeroRtt) { draft = draft.copy(zeroRtt = it) }
                            }
                            FormCard { Plain("SNI", draft.sni, draft.host.ifEmpty { stringResource(R.string.same_as_address) }) { draft = draft.copy(sni = it) } }
                        }
                        Kind.ANYTLS -> FormCard { Plain("SNI", draft.sni, draft.host.ifEmpty { stringResource(R.string.same_as_address) }) { draft = draft.copy(sni = it) } }
                        Kind.SHADOWSOCKS -> {}
                    }
                }
            }
        }
    }
}

@Composable
private fun VlessFields(draft: Draft, touched: MutableList<FieldId>, message: (FieldId) -> Int?, set: (Draft) -> Unit) {
    val automatic = stringResource(R.string.automatic)
    val none = stringResource(R.string.none)
    FormCard {
        TransportFields(draft, Transport.entries) { d ->
            // Reality does not run over WebSocket; Vision only over TCP.
            set(d.copy(security = if (d.transport == Transport.WS && d.security == Security.REALITY) Security.TLS else d.security,
                vision = d.vision && d.transport == Transport.TCP))
        }
        if (draft.transport == Transport.XHTTP) Choice(stringResource(R.string.mode), NodeLinkForm.XhttpMode.entries.map { it to (it.label ?: automatic) }, draft.mode) {
            set(draft.copy(mode = it))
        }
        if (draft.security != Security.NONE && draft.transport == Transport.TCP) Choice(stringResource(R.string.flow_control),
            listOf(false to stringResource(R.string.none), true to NodeLinkForm.VISION), draft.vision) { set(draft.copy(vision = it)) }
    }
    FormCard {
        val options = Security.entries.filter { !(it == Security.REALITY && draft.transport == Transport.WS) }
        Choice(stringResource(R.string.security), options.map { it to (it.label ?: none) }, draft.security) { set(draft.copy(security = it, vision = draft.vision && it != Security.NONE)) }
        if (draft.security == Security.REALITY) Field("SNI", draft.sni, message(FieldId.SNI), FieldId.SNI, touched, placeholder = stringResource(R.string.required),
            keyboard = KeyboardType.Uri) { set(draft.copy(sni = it)) }
        else if (draft.security != Security.NONE) Plain("SNI", draft.sni, draft.host.ifEmpty { stringResource(R.string.same_as_address) }) { set(draft.copy(sni = it)) }
        if (draft.security == Security.REALITY) {
            Field(stringResource(R.string.public_key), draft.publicKey, message(FieldId.PUBLIC_KEY), FieldId.PUBLIC_KEY, touched, placeholder = stringResource(R.string.required)) {
                set(draft.copy(publicKey = it))
            }
            Field("Short ID", draft.shortId, message(FieldId.SHORT_ID), FieldId.SHORT_ID, touched, placeholder = stringResource(R.string.optional)) {
                set(draft.copy(shortId = it))
            }
        }
        if (draft.security != Security.NONE) Choice(stringResource(R.string.fingerprint), NodeLinkForm.fingerprints.map { it to it }, draft.fingerprint) {
            set(draft.copy(fingerprint = it))
        }
    }
}

@Composable
private fun TransportFields(draft: Draft, options: List<Transport>, set: (Draft) -> Unit) {
    Choice(stringResource(R.string.transport), options.map { it to it.label }, draft.transport) { set(draft.copy(transport = it)) }
    if (draft.transport != Transport.TCP) {
        Plain(stringResource(R.string.path), draft.path, "/") { set(draft.copy(path = it)) }
        Plain("Host", draft.hostHeader, draft.host.ifEmpty { stringResource(R.string.same_as_address) }) { set(draft.copy(hostHeader = it)) }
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
private fun Field(label: String, value: String, @StringRes message: Int?, id: FieldId, touched: MutableList<FieldId>, placeholder: String,
                  keyboard: KeyboardType = KeyboardType.Text, suffix: String? = null, change: (String) -> Unit) {
    var focused by remember { mutableStateOf(false) }
    OutlinedTextField(value, change, Modifier.fillMaxWidth().onFocusChanged {
        if (focused && !it.isFocused && id !in touched) touched.add(id)
        focused = it.isFocused
    }, singleLine = true, label = { Text(label) }, placeholder = { Text(placeholder) }, shape = FieldShape,
        suffix = suffix?.let { { Text(it) } }, isError = message != null, supportingText = message?.let { { Text(stringResource(it)) } },
        keyboardOptions = KeyboardOptions(keyboardType = keyboard, autoCorrectEnabled = false, imeAction = ImeAction.Next))
}

@Composable
private fun Plain(label: String, value: String, placeholder: String, change: (String) -> Unit) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), singleLine = true, label = { Text(label) },
        placeholder = { Text(placeholder) }, shape = FieldShape,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Next))
}

@Composable
private fun Secret(label: String, value: String, @StringRes message: Int?, id: FieldId, touched: MutableList<FieldId>, placeholder: String,
                   change: (String) -> Unit) {
    var shown by remember { mutableStateOf(false) }
    var focused by remember { mutableStateOf(false) }
    OutlinedTextField(value, change, Modifier.fillMaxWidth().onFocusChanged {
        if (focused && !it.isFocused && id !in touched) touched.add(id)
        focused = it.isFocused
    }, singleLine = true, label = { Text(label) }, placeholder = { Text(placeholder) }, shape = FieldShape,
        isError = message != null, supportingText = message?.let { { Text(stringResource(it)) } },
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = { shown = !shown }) {
                Icon(painterResource(if (shown) R.drawable.visibility_off else R.drawable.visibility), stringResource(if (shown) R.string.hide_field else R.string.show_field, label))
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
    var failure by remember { mutableStateOf<Int?>(null) }
    val fields = remember { mutableStateMapOf<String, String>() }
    val details = action.action == "details"
    val deleting = action.action == "delete"
    val copying = action.action == "copy"
    val title = stringResource(when (action.action) {
        "edit" -> R.string.edit_node
        "rename" -> R.string.rename
        "copy" -> R.string.copy_as_manual
        "delete" -> R.string.delete_node_title
        else -> R.string.node_details
    })
    val texts = texts()
    LaunchedEffect(action) {
        val result = vm.sourceNode(action)
        val values = result?.optJSONObject("fields")
        if (values == null) failure = nodeEditText(result?.optString("error") ?: "missing")
        else {
            for (key in values.keys()) fields[key] = values.getString(key)
            if (copying) fields["name"] = texts.getString(R.string.copy_name, fields["name"].orEmpty())
            info = result
        }
    }
    val editable = info?.optBoolean("editable") == true
    Dialog(title, { if (!vm.editing) close() }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (info == null && failure == null) CircularProgressIndicator()
            if (info != null) {
                if (deleting) Text(stringResource(R.string.delete_node_message, fields["name"].orEmpty()))
                else {
                    Text(protocolLabel(info!!.optString("kind")))
                    if (copying) Text(stringResource(R.string.copy_destination))
                    else if (action.remote) Text(stringResource(R.string.subscription_node_read_only))
                    if (!editable && !details) Text(stringResource(R.string.form_unsupported))
                    for ((key, label) in listOf("name" to stringResource(R.string.name), "server" to stringResource(R.string.server),
                        "port" to stringResource(R.string.port), "username" to stringResource(R.string.username),
                        "password" to stringResource(R.string.password), "uuid" to "UUID", "auth-str" to stringResource(R.string.auth_key),
                        "sni" to "SNI", "servername" to stringResource(R.string.server_name))) {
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
            failure?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
        }
    }, confirm = {
        if (details) TextButton(onClick = close) { Text(stringResource(R.string.done)) }
        else TextButton(enabled = info != null && (deleting || editable) && !vm.editing, onClick = {
            val original = info!!.getJSONObject("fields")
            val patch = org.json.JSONObject()
            for ((key, value) in fields) if (value != original.optString(key)) patch.put(key, value)
            if (action.action == "rename" && patch.length() == 0) { close(); return@TextButton }
            val request = action.request().put("revision", info!!.getString("revision")).put("fields", patch)
            vm.edit("changeSourceNode", request.toString(), action.target.takeIf { action.remote }) {
                if (it == null) close() else failure = nodeEditText(it)
            }
        }) { Text(stringResource(if (deleting) R.string.delete else R.string.save)) }
    }, cancel = { if (!details) TextButton(onClick = close, enabled = !vm.editing) { Text(stringResource(R.string.cancel)) } })
}
