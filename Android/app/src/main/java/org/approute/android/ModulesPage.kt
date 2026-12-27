package org.approute.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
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
internal fun ModulesPage(bottom: Dp, mode: Mode, demo: ModuleConfig?, back: () -> Unit) {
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
        if (demo != null) { config = demo; groups = listOf(SELECT, AUTO, "Claude", "流媒体"); loaded = true; return@LaunchedEffect }
        try {
            val result = withContext(Dispatchers.IO) { settings.readModules() to settings.moduleGroups() }
            config = result.first
            groups = result.second
            loaded = true
        } catch (_: Exception) { error = "无法读取模块" }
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
        if (demo != null) {
            panels = plans.filterIndexed { i, _ -> config.items[i].enabled }.flatMap { it.jobs }.mapIndexed { i, job -> JSONObject()
                .put("id", i).put("name", job.getString("name")).put("title", job.optString("title")).put("content", job.optString("content")) }
            return@LaunchedEffect
        }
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
            catch (_: Exception) { error = "任务无法运行" }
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
                if (demo == null) withContext(Dispatchers.IO) { settings.saveModules(old, next) }
                config = next
                edit = null
            } catch (_: Exception) { error = "无法应用模块，检查源码、策略组和规则集" }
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
            plan.actions.isNotEmpty() && config.port == 0 -> error = "先断开连接，再开启本地代理端口"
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
        Dialog("允许此版本的脚本与访问范围？", { confirmation = null },
            text = { Text(ModulePlan(item.source).scope + "\n\n仅用于有权调试的服务。源码变更后需重新确认。",
                Modifier.verticalScroll(rememberScrollState())) },
            confirm = { TextButton({ confirmation = null; update(item) }) { Text("允许并启用") } },
            cancel = { TextButton({ confirmation = null }) { Text("取消") } })
    }
    deleting?.let { item ->
        Dialog("删除 ${ModulePlan(item.source).name}？", { deleting = null },
            confirm = { TextButton({ deleting = null; commit(config.copy(items = config.items - item)) }, colors = Confirming) { Text("删除") } },
            cancel = { TextButton({ deleting = null }) { Text("取消") } })
    }
    val editing = edit
    if (editing != null) {
        ModuleEditor(bottom, editing, config.items.any { it.id == editing.id }, groups, busy, error, { if (!busy) { edit = null; error = null } }, ::approve)
        return
    }
    BackHandler(onBack = back)
    Screen("自定义模块", bottom, back = back) {
        itemsIndexed(config.items, key = { _, item -> item.id }) { index, item ->
            val plan = plans[index]
            PanelSlice(index == 0, index == config.items.lastIndex) {
                ModuleRow(plan.name, if (item.enabled && mode != Mode.RULE) "规则模式下生效" else plan.fact, item.enabled, ready,
                    toggle = { approve(item.copy(enabled = it)) }, open = { edit = item; error = null },
                    up = { move(index, -1) }.takeIf { index > 0 }, down = { move(index, 1) }.takeIf { index < config.items.lastIndex },
                    delete = { deleting = item })
            }
        }
        item("add") {
            Row(Modifier.padding(top = CardGap), verticalAlignment = Alignment.CenterVertically) {
                PillButton("添加模块…", ready) { edit = RouteModule(); error = null }
                if (busy) CircularProgressIndicator(Modifier.padding(start = 16.dp).size(18.dp), strokeWidth = 2.dp)
            }
            error?.let { Note(it) }
        }
        if (panels.isNotEmpty()) item("jobs") {
            Panel {
                CardTitle("任务")
                for (panel in panels) {
                    val id = panel.getInt("id")
                    val output = outputs[id]
                    val running = panel.optBoolean("running") || runningWeb == id || run == id
                    JobRow((output?.title ?: panel.optString("title")).ifEmpty { panel.getString("name") },
                        output?.content ?: panel.optString("content"), panel.optBoolean("failed"), running,
                        ready && runningWeb == null && run == null) { run = id }
                }
            }
        }
        item("port") {
            val off = state.phase == Phase.OFF
            Panel {
                Row(Modifier.heightIn(min = RowHeight).padding(start = CardInset, end = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f).padding(vertical = 6.dp)) {
                        Text("本地代理端口", style = MaterialTheme.typography.bodyLarge)
                        val fact = if (config.port != 0) "127.0.0.1:${config.port}" else "断开后可开启".takeIf { !off }
                        if (fact != null) Text(fact, style = MaterialTheme.typography.bodyMedium.merge(Numbers),
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Toggle(config.port != 0, { commit(config.copy(port = if (it) ProxyDefaults.MIXED_PORT else 0)) },
                        enabled = ready && off && config.items.indices.none { config.items[it].enabled && plans[it].actions.isNotEmpty() })
                }
            }
        }
    }
}

/** What a module does, in one count. */
private val ModulePlan.fact get() = when {
    rules.isNotEmpty() -> "${rules.size} 条规则"
    actions.isNotEmpty() -> "${actions.size} 条 HTTP 操作"
    else -> "${jobs.size} 个任务"
}

/** A touch on the row edits; the switch and the ⋮ keep their own. */
@Composable
private fun ModuleRow(name: String, fact: String, on: Boolean, ready: Boolean, toggle: (Boolean) -> Unit, open: () -> Unit,
                      up: (() -> Unit)?, down: (() -> Unit)?, delete: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    var menu by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().clickable(ready, onClick = open).heightIn(min = 64.dp).padding(start = CardInset, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
            Text(name, style = MaterialTheme.typography.bodyLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(fact, style = MaterialTheme.typography.bodyMedium.merge(Numbers), color = colors.onSurfaceVariant, maxLines = 1)
        }
        Toggle(on, toggle, enabled = ready)
        Box {
            IconButton({ menu = true }, enabled = ready) {
                Icon(painterResource(R.drawable.more), "更多", Modifier.size(20.dp), tint = colors.onSurfaceVariant)
            }
            DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
                if (up != null) DropdownMenuItem(text = { Text("上移") }, onClick = { menu = false; up() })
                if (down != null) DropdownMenuItem(text = { Text("下移") }, onClick = { menu = false; down() })
                DropdownMenuItem(text = { Text("删除…") }, onClick = { menu = false; delete() })
            }
        }
    }
}

/** A job and what its script last returned. */
@Composable
private fun JobRow(title: String, content: String, failed: Boolean, running: Boolean, ready: Boolean, run: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(start = CardInset, end = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            val text = if (failed) "失败" else content
            if (text.isNotEmpty()) SelectionContainer {
                Text(text, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
            }
        }
        TextButton(run, enabled = ready && !running) { Text(if (running) "运行中" else "运行") }
    }
}

/** A grey line under a card, on the cards' text edge. */
@Composable
internal fun Note(text: String) {
    Text(text, Modifier.padding(start = CardInset, end = CardInset, top = 10.dp), style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun ModuleEditor(bottom: Dp, item: RouteModule, exists: Boolean, groups: List<String>, saving: Boolean, error: String?,
                         back: () -> Unit, save: (RouteModule) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var source by remember { mutableStateOf(item.source) }
    var address by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    val ready = !busy && !saving
    val plan = remember(source) { ModulePlan(source) }
    val blank = source.text.isBlank()
    // Until its scripts are here a module cannot be read whole: the 脚本 card says so, not the source's error.
    val unread = plan.addresses.any { it !in source.scripts }
    fun download(message: String, load: () -> ModuleSource) {
        busy = true
        failure = null
        scope.launch {
            try { source = withContext(Dispatchers.IO) { load() }; address = "" }
            catch (_: Exception) { failure = message }
            finally { busy = false }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) download("无法读取文件，仅支持 256 KB 以内的文本") {
            ModuleSource(readModule(checkNotNull(context.contentResolver.openInputStream(uri))))
        }
    }
    val inset = Modifier.fillMaxWidth().padding(horizontal = CardInset)
    BackHandler(onBack = back)
    Screen(if (exists) "编辑模块" else "添加模块", bottom, back = back) {
        item("source") {
            Panel {
                CardTitle("来源")
                OutlinedTextField(address, { address = it.trim(); failure = null }, inset, enabled = ready, singleLine = true, shape = FieldShape,
                    label = { Text(if (source.url.isEmpty()) "链接" else "新链接") },
                    placeholder = { Text(moduleUrl(source.url)?.host ?: "https://") },
                    isError = failure != null, supportingText = failure?.let { { Text(it) } },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false))
                Row(Modifier.padding(horizontal = CardInset - 12.dp)) {
                    TextButton({
                        val link = address.ifBlank { source.url }
                        download("无法下载，检查链接") { source.copy(text = fetchModule(link), url = link) }
                    }, enabled = ready && (address.isNotEmpty() || source.url.isNotEmpty())) {
                        Text(if (address.isEmpty() && source.url.isNotEmpty()) "检查更新" else "下载")
                    }
                    TextButton({ picker.launch(arrayOf("*/*")) }, enabled = ready) { Text("从文件导入…") }
                    item.previous?.let { old -> TextButton({ source = old; address = "" }, enabled = ready) { Text("恢复上一版") } }
                }
            }
        }
        item("text") {
            val problem = plan.error?.takeIf { !blank && !unread }
            Panel {
                CardTitle("源码")
                Spacer(Modifier.height(4.dp))
                OutlinedTextField(source.text, { source = source.copy(text = it) }, inset, enabled = ready, shape = FieldShape,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    isError = problem != null, supportingText = problem?.let { { Text(it) } }, minLines = 8, maxLines = 16,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false))
                Spacer(Modifier.height(10.dp))
            }
        }
        if (plan.addresses.isNotEmpty()) item("scripts") {
            Panel {
                CardTitle("脚本")
                for (url in plan.addresses) Script(moduleUrl(url)?.host.orEmpty(), source.scripts[url])
                TextButton({ download("无法下载脚本") {
                    var remaining = MODULE_LIMIT
                    source.copy(scripts = plan.addresses.associateWith { link ->
                        fetchModule(link).also { remaining -= it.toByteArray().size; require(remaining >= 0) }
                    })
                } }, Modifier.padding(start = CardInset - 12.dp), enabled = ready && plan.addresses.size <= 8) {
                    Text(if (unread) "下载脚本" else "更新脚本")
                }
            }
        }
        if (!blank && plan.error == null) {
            if (plan.detail.isNotEmpty() || plan.version.isNotEmpty() || plan.rules.isNotEmpty()) item("facts") {
                Panel {
                    CardTitle(plan.name)
                    if (plan.detail.isNotEmpty()) Text(plan.detail, inset.padding(bottom = 6.dp), style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (plan.version.isNotEmpty()) CardRow("版本", plan.version)
                    if (plan.rules.isNotEmpty()) CardRow("规则", plan.rules.size.toString())
                    for (host in plan.rules.filter { it.kind in setOf("RULE-SET","DOMAIN-SET") }.mapNotNull { moduleUrl(it.value)?.host }.distinct())
                        CardRow("远程规则集", host)
                }
            }
            if (plan.web) item("scope") {
                Panel {
                    CardTitle("访问范围")
                    Text(plan.scope, inset.padding(bottom = 10.dp), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        if (plan.defaults.isNotEmpty()) item("arguments") {
            Panel {
                CardTitle("参数")
                if (plan.argumentHelp.isNotEmpty()) Text(plan.argumentHelp, inset, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                for ((name, fallback) in plan.defaults) OutlinedTextField(source.overrides[name] ?: fallback, { value ->
                    source = source.copy(overrides = source.overrides + (name to value))
                }, inset.padding(bottom = 10.dp), enabled = ready, singleLine = true, shape = FieldShape, label = { Text(name) },
                    trailingIcon = if (name !in source.overrides) null else { {
                        TextButton({ source = source.copy(overrides = source.overrides - name) }, enabled = ready) { Text("重置") }
                    } })
            }
        }
        if (plan.targets.isNotEmpty()) item("targets") {
            Panel {
                CardTitle("策略组")
                for (target in plan.targets) Target(target, source.bindings[target] ?: target.takeIf { it in groups }, groups, ready) {
                    source = source.copy(bindings = source.bindings + (target to it))
                }
            }
        }
        item("save") {
            error?.let { Note(it) }
            Button({
                val updated = source.copy(scripts = source.scripts.filterKeys { it in plan.addresses },
                    bindings = source.bindings.filterKeys { it in plan.targets },
                    overrides = source.overrides.filterKeys { it in plan.defaults })
                save(item.copy(source = updated, previous = if (updated != item.source && item.source.text.isNotEmpty()) item.source else item.previous))
            }, Modifier.padding(top = 20.dp).fillMaxWidth().heightIn(min = 52.dp),
                enabled = ready && plan.error == null && address.isBlank() && plan.targets.all { (source.bindings[it] ?: it) in groups }) {
                if (!ready) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                else Text(if (exists) "保存" else "添加", style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium))
            }
        }
    }
}

/** A script by its host; a touch opens the downloaded code. */
@Composable
private fun Script(host: String, code: String?) {
    var open by remember { mutableStateOf(false) }
    CardRow(host, if (code == null) "未下载" else if (open) "收起" else "查看", if (code == null) null else { { open = !open } })
    if (open && code != null) SelectionContainer {
        Text(code, Modifier.padding(start = CardInset, end = CardInset, bottom = 10.dp),
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
    }
}

/** A name the module routes to, and the group that stands for it here. */
@Composable
private fun Target(name: String, group: String?, groups: List<String>, ready: Boolean, choose: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        CardRow(name, group ?: "未选择") { if (ready) open = true }
        Box(Modifier.align(Alignment.BottomEnd)) {
            DropdownMenu(open, { open = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
                for (g in groups) DropdownMenuItem(text = { Text(g) }, onClick = { open = false; choose(g) })
            }
        }
    }
}
