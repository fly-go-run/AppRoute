package top.recodex.rabbo

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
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
    val texts = texts()
    val settings = remember { Settings(context) }
    val state by TunnelService.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var config by remember { mutableStateOf(ModuleConfig()) }
    var groups by remember { mutableStateOf(emptyList<String>()) }
    var edit by remember { mutableStateOf<RouteModule?>(null) }
    /** A string resource, or what is wrong with a module. */
    var error by remember { mutableStateOf<Any?>(null) }
    var loaded by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var confirmation by remember { mutableStateOf<RouteModule?>(null) }
    var deleting by remember { mutableStateOf<RouteModule?>(null) }
    var panels by remember { mutableStateOf(emptyList<JSONObject>()) }
    var run by remember { mutableStateOf<Int?>(null) }
    val ready = loaded && !busy
    LaunchedEffect(Unit) {
        if (demo != null) { config = demo; groups = demoGroups; loaded = true; return@LaunchedEffect }
        try {
            val result = withContext(Dispatchers.IO) { settings.readModules() to settings.moduleGroups() }
            config = result.first
            groups = result.second
            loaded = true
        } catch (_: Exception) { error = R.string.modules_read_failed }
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
            catch (_: Exception) { error = R.string.task_failed }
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
            } catch (_: Exception) { error = R.string.module_apply_failed }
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
            plan.actions.isNotEmpty() && config.port == 0 -> error = R.string.module_needs_port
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
        Dialog(stringResource(R.string.module_consent_title), { confirmation = null },
            text = { Text(texts.moduleScope(ModulePlan(item.source)) + "\n\n" + stringResource(R.string.module_consent_note),
                Modifier.verticalScroll(rememberScrollState())) },
            confirm = { TextButton({ confirmation = null; update(item) }) { Text(stringResource(R.string.module_consent_allow)) } },
            cancel = { TextButton({ confirmation = null }) { Text(stringResource(R.string.cancel)) } })
    }
    deleting?.let { item ->
        Dialog(stringResource(R.string.delete_title, texts.moduleName(ModulePlan(item.source))), { deleting = null },
            confirm = { TextButton({ deleting = null; commit(config.copy(items = config.items - item)) }, colors = Confirming) { Text(stringResource(R.string.delete)) } },
            cancel = { TextButton({ deleting = null }) { Text(stringResource(R.string.cancel)) } })
    }
    val shownError = when (val e = error) {
        is Int -> stringResource(e)
        is ModulePlan.Problem -> texts.moduleProblem(e)
        else -> null
    }
    val editing = edit
    if (editing != null) {
        ModuleEditor(bottom, editing, config.items.any { it.id == editing.id }, groups, busy, shownError, { if (!busy) { edit = null; error = null } }, ::approve)
        return
    }
    BackHandler(onBack = back)
    Screen(stringResource(R.string.custom_modules), bottom, back = back) {
        itemsIndexed(config.items, key = { _, item -> item.id }) { index, item ->
            val plan = plans[index]
            PanelSlice(index == 0, index == config.items.lastIndex) {
                ModuleRow(texts.moduleName(plan), if (item.enabled && mode != Mode.RULE) stringResource(R.string.module_rule_mode_only) else plan.fact, item.enabled, ready,
                    toggle = { approve(item.copy(enabled = it)) }, open = { edit = item; error = null },
                    up = { move(index, -1) }.takeIf { index > 0 }, down = { move(index, 1) }.takeIf { index < config.items.lastIndex },
                    delete = { deleting = item })
            }
        }
        item("add") {
            Row(Modifier.padding(top = CardGap), verticalAlignment = Alignment.CenterVertically) {
                PillButton(stringResource(R.string.add_module_more), ready) { edit = RouteModule(); error = null }
                if (busy) CircularProgressIndicator(Modifier.padding(start = 16.dp).size(18.dp), strokeWidth = 2.dp)
            }
            shownError?.let { Note(it) }
        }
        if (panels.isNotEmpty()) item("jobs") {
            Panel {
                CardTitle(stringResource(R.string.tasks))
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
                        Text(stringResource(R.string.local_proxy_port), style = MaterialTheme.typography.bodyLarge)
                        val fact = if (config.port != 0) "127.0.0.1:${config.port}" else if (off) null else stringResource(R.string.port_when_off)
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
private val ModulePlan.fact: String @Composable get() = when {
    rules.isNotEmpty() -> pluralStringResource(R.plurals.module_rules, rules.size, rules.size)
    actions.isNotEmpty() -> pluralStringResource(R.plurals.module_http_actions, actions.size, actions.size)
    else -> pluralStringResource(R.plurals.module_tasks, jobs.size, jobs.size)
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
                Icon(painterResource(R.drawable.more), stringResource(R.string.more), Modifier.size(20.dp), tint = colors.onSurfaceVariant)
            }
            DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
                if (up != null) DropdownMenuItem(text = { Text(stringResource(R.string.move_up)) }, onClick = { menu = false; up() })
                if (down != null) DropdownMenuItem(text = { Text(stringResource(R.string.move_down)) }, onClick = { menu = false; down() })
                DropdownMenuItem(text = { Text(stringResource(R.string.delete_more)) }, onClick = { menu = false; delete() })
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
            val text = if (failed) stringResource(R.string.failed) else content
            if (text.isNotEmpty()) SelectionContainer {
                Text(text, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
            }
        }
        TextButton(run, enabled = ready && !running) { Text(stringResource(if (running) R.string.running else R.string.run)) }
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
    val texts = texts()
    val scope = rememberCoroutineScope()
    var source by remember { mutableStateOf(item.source) }
    var address by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Int?>(null) }
    val ready = !busy && !saving
    val plan = remember(source) { ModulePlan(source) }
    val blank = source.text.isBlank()
    // Until its scripts are here a module cannot be read whole: the 脚本 card says so, not the source's error.
    val unread = plan.addresses.any { it !in source.scripts }
    fun download(@StringRes message: Int, load: () -> ModuleSource) {
        busy = true
        failure = null
        scope.launch {
            try { source = withContext(Dispatchers.IO) { load() }; address = "" }
            catch (_: Exception) { failure = message }
            finally { busy = false }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) download(R.string.module_file_failed) {
            ModuleSource(readModule(checkNotNull(context.contentResolver.openInputStream(uri))))
        }
    }
    val inset = Modifier.fillMaxWidth().padding(horizontal = CardInset)
    BackHandler(onBack = back)
    Screen(stringResource(if (exists) R.string.edit_module else R.string.add_module), bottom, back = back) {
        item("source") {
            Panel {
                CardTitle(stringResource(R.string.source))
                OutlinedTextField(address, { address = it.trim(); failure = null }, inset, enabled = ready, singleLine = true, shape = FieldShape,
                    label = { Text(stringResource(if (source.url.isEmpty()) R.string.link else R.string.new_link)) },
                    placeholder = { Text(moduleUrl(source.url)?.host ?: "https://") },
                    isError = failure != null, supportingText = failure?.let { { Text(stringResource(it)) } },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false))
                FlowRow(Modifier.padding(horizontal = CardInset - 12.dp)) {
                    TextButton({
                        val link = address.ifBlank { source.url }
                        download(R.string.module_download_failed) { source.copy(text = fetchModule(link), url = link) }
                    }, enabled = ready && (address.isNotEmpty() || source.url.isNotEmpty())) {
                        Text(stringResource(if (address.isEmpty() && source.url.isNotEmpty()) R.string.check_updates else R.string.download))
                    }
                    TextButton({ picker.launch(arrayOf("*/*")) }, enabled = ready) { Text(stringResource(R.string.import_file_more)) }
                    item.previous?.let { old -> TextButton({ source = old; address = "" }, enabled = ready) { Text(stringResource(R.string.restore_previous)) } }
                }
            }
        }
        item("text") {
            val problem = plan.error?.takeIf { !blank && !unread }
            Panel {
                CardTitle(stringResource(R.string.source_code))
                Spacer(Modifier.height(4.dp))
                OutlinedTextField(source.text, { source = source.copy(text = it) }, inset, enabled = ready, shape = FieldShape,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    isError = problem != null, supportingText = problem?.let { { Text(texts.moduleProblem(it)) } }, minLines = 8, maxLines = 16,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false))
                Spacer(Modifier.height(10.dp))
            }
        }
        if (plan.addresses.isNotEmpty()) item("scripts") {
            Panel {
                CardTitle(stringResource(R.string.scripts))
                for (url in plan.addresses) Script(moduleUrl(url)?.host.orEmpty(), source.scripts[url])
                TextButton({ download(R.string.scripts_download_failed) {
                    var remaining = MODULE_LIMIT
                    source.copy(scripts = plan.addresses.associateWith { link ->
                        fetchModule(link).also { remaining -= it.toByteArray().size; require(remaining >= 0) }
                    })
                } }, Modifier.padding(start = CardInset - 12.dp), enabled = ready && plan.addresses.size <= 8) {
                    Text(stringResource(if (unread) R.string.download_scripts else R.string.update_scripts))
                }
            }
        }
        if (!blank && plan.error == null) {
            if (plan.detail.isNotEmpty() || plan.version.isNotEmpty() || plan.rules.isNotEmpty()) item("facts") {
                Panel {
                    CardTitle(texts.moduleName(plan))
                    if (plan.detail.isNotEmpty()) Text(plan.detail, inset.padding(bottom = 6.dp), style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (plan.version.isNotEmpty()) CardRow(stringResource(R.string.version), plan.version)
                    if (plan.rules.isNotEmpty()) CardRow(stringResource(R.string.rules), plan.rules.size.toString())
                    for (host in plan.rules.filter { it.kind in setOf("RULE-SET","DOMAIN-SET") }.mapNotNull { moduleUrl(it.value)?.host }.distinct())
                        CardRow(stringResource(R.string.remote_rule_set), host)
                }
            }
            if (plan.web) item("scope") {
                Panel {
                    CardTitle(stringResource(R.string.access))
                    Text(texts.moduleScope(plan), inset.padding(bottom = 10.dp), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        if (plan.defaults.isNotEmpty()) item("arguments") {
            Panel {
                CardTitle(stringResource(R.string.parameters))
                if (plan.argumentHelp.isNotEmpty()) Text(plan.argumentHelp, inset, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                for ((name, fallback) in plan.defaults) OutlinedTextField(source.overrides[name] ?: fallback, { value ->
                    source = source.copy(overrides = source.overrides + (name to value))
                }, inset.padding(bottom = 10.dp), enabled = ready, singleLine = true, shape = FieldShape, label = { Text(name) },
                    trailingIcon = if (name !in source.overrides) null else { {
                        TextButton({ source = source.copy(overrides = source.overrides - name) }, enabled = ready) { Text(stringResource(R.string.reset)) }
                    } })
            }
        }
        if (plan.targets.isNotEmpty()) item("targets") {
            Panel {
                CardTitle(stringResource(R.string.groups))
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
                else Text(stringResource(if (exists) R.string.save else R.string.add), style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium))
            }
        }
    }
}

/** A script by its host; a touch opens the downloaded code. */
@Composable
private fun Script(host: String, code: String?) {
    var open by remember { mutableStateOf(false) }
    CardRow(host, stringResource(if (code == null) R.string.not_downloaded else if (open) R.string.collapse else R.string.view), if (code == null) null else { { open = !open } })
    if (open && code != null) SelectionContainer {
        Text(code, Modifier.padding(start = CardInset, end = CardInset, bottom = 10.dp),
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
    }
}

/** A name the module routes to, and the group that stands for it here. */
@Composable
private fun Target(name: String, group: String?, groups: List<String>, ready: Boolean, choose: (String) -> Unit) {
    val texts = texts()
    var open by remember { mutableStateOf(false) }
    Box {
        CardRow(name, group?.let(texts::builtInName) ?: stringResource(R.string.not_selected)) { if (ready) open = true }
        Box(Modifier.align(Alignment.BottomEnd)) {
            DropdownMenu(open, { open = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill, border = raisedBorder) {
                for (g in groups) DropdownMenuItem(text = { Text(texts.builtInName(g)) }, onClick = { open = false; choose(g) })
            }
        }
    }
}
