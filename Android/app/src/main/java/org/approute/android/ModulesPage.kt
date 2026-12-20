package org.approute.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
internal fun ModulesPage(bottom: Dp, back: () -> Unit) {
    val context = LocalContext.current
    val settings = remember { Settings(context) }
    val state by TunnelService.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var config by remember { mutableStateOf(ModuleConfig()) }
    var groups by remember { mutableStateOf(emptyList<String>()) }
    var edit by remember { mutableStateOf<RouteModule?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var loaded by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var confirmation by remember { mutableStateOf<RouteModule?>(null) }
    var deleting by remember { mutableStateOf<RouteModule?>(null) }
    var panels by remember { mutableStateOf(emptyList<JSONObject>()) }
    var run by remember { mutableStateOf<Int?>(null) }
    val ready = loaded && !busy
    LaunchedEffect(Unit) {
        try {
            val result = withContext(Dispatchers.IO) { settings.readModules() to settings.moduleGroups() }
            config = result.first
            groups = result.second
            loaded = true
        } catch (_: Exception) { error = "无法读取模块，已保留原文件" }
    }
    val plans = remember(config) { config.items.map { ModulePlan(it.source) } }
    val browsers = remember(config) {
        config.items.indices.filter { config.items[it].enabled }.flatMap { i ->
            plans[i].jobs.map { BrowserJob(it,plans[i].networkHosts) }
        }
    }
    val outputs = remember(config) { mutableStateMapOf<Int,BrowserResult>() }
    val last = remember(config) { mutableMapOf<Int,Long>() }
    var runningWeb by remember { mutableStateOf<Int?>(null) }
    var visible by remember { mutableStateOf(false) }
    LifecycleResumeEffect(Unit) {
        visible = true
        onPauseOrDispose { visible = false; run = null }
    }
    LaunchedEffect(config, run, visible, edit != null) {
        if (!visible || edit != null) return@LaunchedEffect
        panels = emptyList()
        if (config.items.indices.none { config.items[it].enabled && plans[it].jobs.isNotEmpty() }) return@LaunchedEffect
        while (true) {
            val id = run
            try {
                val browser = id?.let { browsers.getOrNull(it)?.job?.optBoolean("webView") } == true
                panels = withContext(Dispatchers.IO) { RustTunnel.modulePanels(if (browser) null else id) }
                for (panel in panels) {
                    val index = panel.getInt("id")
                    val job = browsers.getOrNull(index) ?: continue
                    if (!job.job.optBoolean("webView") || job.key != panel.optString("webKey")) continue
                    val interval = job.job.optLong("interval")
                    val now = android.os.SystemClock.elapsedRealtime()
                    if (id == index || (id == null && interval > 0 && now - (last[index] ?: -100000000L) >= maxOf(30L,interval)*1000)) {
                        last[index] = now
                        runningWeb = index
                        try {
                            outputs[index] = job.run(context,index,outputs[index]?.stored ?: JSONObject(),if (id == null) "auto-interval" else "button")
                        } finally { runningWeb = null }
                    }
                }
            }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { error = "任务运行失败，请检查脚本及联网权限" }
            if (id != null) { run = null; break }
            delay(4000)
        }
    }
    fun commit(next: ModuleConfig) {
        if (!ready) return
        val old = config
        busy = true
        error = null
        scope.launch {
            try {
                withContext(Dispatchers.IO) { settings.saveModules(old, next) }
                config = next
                edit = null
            } catch (_: Exception) { error = "无法应用模块，请检查语法、端口、策略组和规则集" }
            finally { busy = false }
        }
    }
    fun update(item: RouteModule) {
        val list = config.items.toMutableList()
        val i = list.indexOfFirst { it.id == item.id }
        if (i < 0) list.add(item) else list[i] = item
        commit(config.copy(items = list))
    }
    fun approve(item: RouteModule) {
        val plan = ModulePlan(item.source)
        when {
            !item.enabled -> update(item)
            plan.error != null -> error = plan.error
            plan.actions.isNotEmpty() && config.port == 0 -> error = "请先断开 VPN 并开启本机混合代理"
            plan.web -> confirmation = item
            else -> update(item)
        }
    }
    fun move(index: Int, delta: Int) {
        val list = config.items.toMutableList()
        list.add(index + delta, list.removeAt(index))
        commit(config.copy(items = list))
    }
    confirmation?.let { item ->
        AlertDialog(onDismissRequest = { confirmation = null }, title = { Text("允许此版本的脚本与访问范围？") },
            text = { Text(ModulePlan(item.source).scope + "\n仅用于有权调试的服务。源码变更后需重新确认。") },
            confirmButton = { TextButton({ confirmation = null; update(item) }) { Text("允许并启用") } },
            dismissButton = { TextButton({ confirmation = null }) { Text("取消") } })
    }
    deleting?.let { item ->
        AlertDialog(onDismissRequest = { deleting = null }, title = { Text("删除此模块和历史版本？") },
            confirmButton = { TextButton({ deleting = null; commit(config.copy(items = config.items - item)) }) { Text("删除") } },
            dismissButton = { TextButton({ deleting = null }) { Text("取消") } })
    }
    val editing = edit
    if (editing != null) {
        ModuleEditor(bottom, editing, groups, busy, error, { if (!busy) { edit = null; error = null } }, ::approve)
        return
    }
    BackHandler(onBack = back)
    Screen("自定义模块", bottom, back = back) {
        item {
            Text("仅规则模式生效。模块从上到下匹配，优先于基础规则。源码和更新地址仅保存在本机。", style = MaterialTheme.typography.bodySmall)
            Button({ edit = RouteModule(); error = null }, enabled = ready) { Text("添加模块") }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        }
        itemsIndexed(config.items, key = { _, item -> item.id }) { index, item ->
            val plan = plans[index]
            Panel {
                Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(plan.name)
                        Text("${plan.rules.size} 条规则  ${plan.version}",style = MaterialTheme.typography.bodySmall)
                        if (plan.web) Text(plan.scope,style = MaterialTheme.typography.bodySmall)
                    }
                    Switch(item.enabled, { approve(item.copy(enabled = it)) }, enabled = ready)
                }
                Row {
                    TextButton({ edit = item; error = null }, enabled = ready) { Text("编辑") }
                    TextButton({ move(index, -1) }, enabled = ready && index > 0) { Text("上移") }
                    TextButton({ move(index, 1) }, enabled = ready && index < config.items.lastIndex) { Text("下移") }
                    TextButton({ deleting = item }, enabled = ready) { Text("删除") }
                }
            }
        }
        itemsIndexed(panels) { _, panel ->
            Panel {
                Column(Modifier.padding(16.dp)) {
                    val output = outputs[panel.getInt("id")]
                    if (!panel.isNull("webKey")) Text("WebView",style = MaterialTheme.typography.bodySmall)
                    Text((output?.title ?: panel.optString("title")).ifEmpty { panel.getString("name") }, style = MaterialTheme.typography.titleMedium)
                    SelectionContainer { Text(output?.content ?: panel.optString("content")) }
                    if (panel.optBoolean("failed")) Text("执行失败", color = MaterialTheme.colorScheme.error)
                    if (panel.optBoolean("scheduled")) Text("定时任务",style = MaterialTheme.typography.bodySmall)
                    TextButton({ run = panel.getInt("id") }, enabled = ready && runningWeb == null && run == null && !panel.optBoolean("running")) { Text("运行") }
                }
            }
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("本机混合代理  127.0.0.1:7890", Modifier.weight(1f))
                Switch(config.port != 0, { commit(config.copy(port = if (it) 7890 else 0)) },
                    enabled = ready && state.phase == Phase.OFF && config.items.indices.none { config.items[it].enabled && plans[it].actions.isNotEmpty() })
            }
            Text("断开 VPN 并停用 HTTP 模块后可修改。HTTP 操作需要客户端显式连接此端口。HTTPS 调试还需指定证书和调试标记。",style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun ModuleEditor(bottom: Dp, item: RouteModule, groups: List<String>, saving: Boolean, error: String?, back: () -> Unit,
                         save: (RouteModule) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var source by remember { mutableStateOf(item.source) }
    var address by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    val ready = !busy && !saving
    val plan = remember(source) { ModulePlan(source) }
    fun download(load: () -> ModuleSource) {
        busy = true
        failure = null
        scope.launch {
            try { source = withContext(Dispatchers.IO) { load() }; address = "" }
            catch (_: Exception) { failure = "读取失败，请检查 HTTPS 直链或 UTF-8 文件，最大 256 KB" }
            finally { busy = false }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) download { ModuleSource(readModule(checkNotNull(context.contentResolver.openInputStream(uri)))) }
    }
    BackHandler(onBack = back)
    Screen("编辑模块", bottom, back = back) {
        item {
            OutlinedTextField(address, { address = it.trim() }, Modifier.fillMaxWidth(), enabled = ready, singleLine = true,
                label = { Text(source.url.takeIf { it.isNotEmpty() }?.let { moduleUrl(it)?.host } ?: "HTTPS 模块直链") },
                visualTransformation = PasswordVisualTransformation())
            Row {
                TextButton({
                    val link = address.ifBlank { source.url }
                    download { source.copy(text = fetchModule(link),url = link) }
                }, enabled = ready && (address.isNotEmpty() || source.url.isNotEmpty())) { Text("下载或更新") }
                TextButton({ picker.launch(arrayOf("*/*")) }, enabled = ready) { Text("从文件导入") }
                item.previous?.let { old -> TextButton({ source = old; address = "" }, enabled = ready) { Text("恢复上一版") } }
            }
            OutlinedTextField(source.text, { source = source.copy(text = it) }, Modifier.fillMaxWidth(), enabled = ready,
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                label = { Text("粘贴或编辑源码") }, minLines = 9, maxLines = 18)
            Text(plan.name + "  " + plan.version, style = MaterialTheme.typography.titleMedium)
            Text("${plan.rules.size} 条分流规则  " + plan.detail)
            if (plan.web) Text(plan.scope)
            if (plan.argumentHelp.isNotEmpty()) Text(plan.argumentHelp)
            for ((name, fallback) in plan.defaults) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(source.overrides[name] ?: fallback, { value ->
                        source = source.copy(overrides = source.overrides + (name to value))
                    }, Modifier.weight(1f), enabled = ready, singleLine = true, label = { Text(name) })
                    TextButton({ source = source.copy(overrides = source.overrides - name) },
                        enabled = ready && name in source.overrides) { Text("重置") }
                }
            }
            for (host in plan.rules.filter { it.kind in setOf("RULE-SET","DOMAIN-SET") }.mapNotNull { moduleUrl(it.value)?.host }.distinct()) {
                Text("远程规则集  $host")
            }
            if (plan.addresses.isNotEmpty()) {
                Text(plan.addresses.joinToString { moduleUrl(it)?.host.orEmpty() })
                TextButton({ download {
                    var remaining = MODULE_LIMIT
                    source.copy(scripts = plan.addresses.associateWith { link ->
                        fetchModule(link).also { remaining -= it.toByteArray().size; require(remaining >= 0) }
                    })
                } }, enabled = ready && plan.addresses.size <= 8) { Text("下载或更新脚本并审阅") }
                for (url in plan.addresses) source.scripts[url]?.let { code ->
                    SelectionContainer { Text(code,style = MaterialTheme.typography.bodySmall) }
                }
            }
        }
        itemsIndexed(plan.targets) { _, target ->
            var open by remember { mutableStateOf(false) }
            Box {
                TextButton({ open = true }, enabled = ready) {
                    Text(target + " → " + (source.bindings[target] ?: target.takeIf { it in groups } ?: "选择策略组"))
                }
                DropdownMenu(open, { open = false }) {
                    for (g in groups) DropdownMenuItem(text = { Text(g) }, onClick = {
                        source = source.copy(bindings = source.bindings + (target to g))
                        open = false
                    })
                }
            }
        }
        item {
            (failure ?: error ?: plan.error)?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (!ready) LinearProgressIndicator(Modifier.fillMaxWidth())
            Button({
                val updated = source.copy(scripts = source.scripts.filterKeys { it in plan.addresses },
                    bindings = source.bindings.filterKeys { it in plan.targets },
                    overrides = source.overrides.filterKeys { it in plan.defaults })
                save(item.copy(source = updated, previous = if (updated != item.source && item.source.text.isNotEmpty()) item.source else item.previous))
            }, enabled = ready && plan.error == null && address.isBlank() && plan.targets.all { (source.bindings[it] ?: it) in groups }) {
                Text(if (item.enabled) "保存并应用" else "保存为停用状态")
            }
        }
    }
}
