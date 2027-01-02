package top.recodex.rabbo

import android.app.Application
import android.net.ConnectivityManager
import android.net.Network
import android.net.Uri
import android.os.Handler
import android.os.Looper
import androidx.annotation.StringRes
import androidx.compose.runtime.*
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import org.json.JSONObject
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit

internal class HomeViewModel(app: Application) : AndroidViewModel(app) {
    private val settings = Settings(app)
    private val connectivity = app.getSystemService(ConnectivityManager::class.java)
    private val phase get() = TunnelService.state.value.phase
    /** Engine calls that change its state, in order. */
    @OptIn(ExperimentalCoroutinesApi::class)
    private val engine = Dispatchers.IO.limitedParallelism(1)
    var hasConfig by mutableStateOf(settings.hasConfig)
        private set
    private var engineSnapshot by mutableStateOf<Snapshot?>(null)
    val snapshot by derivedStateOf { engineSnapshot?.withSourceLabels(sources) }
    private var counted by mutableStateOf<Pair<java.time.LocalDate, Today>?>(null)
    /** Today's traffic, also while the VPN is off; null when nothing was counted today. */
    val today: Today? get() = counted?.takeIf { (day, value) -> day == java.time.LocalDate.now() && value.proxy + value.direct > 0 }?.second
    var mode by mutableStateOf(settings.mode)
        private set
    var preview by mutableStateOf<Preview?>(null)
        private set
    /** An encrypted file waiting for its password. */
    var locked by mutableStateOf<ByteArray?>(null)
        private set
    var wrongPassword by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    /** A string resource, like every message here: it is put into words where it is shown. */
    var message by mutableStateOf<Int?>(null)
    var testing by mutableStateOf(false)
        private set
    val delays = mutableStateMapOf<String, Int>()
    var policies by mutableStateOf(settings.policies)
        private set
    /** Launchable apps for the policy page; null until loaded. */
    var apps by mutableStateOf<List<App>?>(null)
        private set
    var subscribing by mutableStateOf(false)
        private set
    var subscriptionError by mutableStateOf<Int?>(null)
    /** What the document holds besides the core's view: the manual nodes, the imported sources, each subscription's settings. */
    var sources by mutableStateOf(Sources())
        private set
    /** An edit of the nodes or subscriptions waiting for the core. */
    var editing by mutableStateOf(false)
        private set
    /** A configuration with no node source left: the home page offers to add one. */
    var empty by mutableStateOf(false)
        private set
    /** A file made for 导出配置, held until the user picks where it goes. */
    var exported by mutableStateOf<ByteArray?>(null)
        private set
    var exporting by mutableStateOf(false)
        private set
    /** The 连接 page's list, read while the page is open. */
    var connections by mutableStateOf<List<Conn>>(emptyList())
        private set
    private var connectionsJob: Job? = null
    private var directAtOpen: Set<String>? = null
    private var demo = false
    private var task: Job? = null
    private var watcher: Job? = null
    private var network: Network? = null
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(value: Network) {
            if (network != null && network != value) cancelTests(clear = true)
            network = value
        }
        override fun onLost(value: Network) {
            if (network == value) {
                network = null
                cancelTests(clear = true)
            }
        }
    }

    init {
        connectivity.registerDefaultNetworkCallback(callback, Handler(Looper.getMainLooper()))
    }

    override fun onCleared() {
        connectivity.unregisterNetworkCallback(callback)
        watcher?.cancel()
        if (!demo) CoroutineScope(engine).launch { RustTunnel.release() }
        super.onCleared()
    }

    /** The engine runs while the page is on screen; it stops a minute after, unless the VPN is on. */
    fun visible(on: Boolean) {
        if (demo) return
        watcher?.cancel()
        watcher = null
        if (!on) {
            lastSnapshot = null
            cancelTests()
            viewModelScope.launch(engine) { RustTunnel.release() }
            return
        }
        watcher = viewModelScope.launch {
            try {
                val held = withContext(engine) { holdCurrent() }
                if (held == Held.FAILED) message = R.string.core_start_failed
                empty = held == Held.EMPTY
                hasConfig = settings.hasConfig
                reloadSources()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report("hold", e)
                message = if (e is javax.crypto.AEADBadTagException) R.string.config_decrypt_failed else R.string.config_read_failed
            }
            while (isActive) {
                refresh()
                delay(1500)
            }
        }
    }

    fun watchConnections(on: Boolean) {
        connectionsJob?.cancel()
        connectionsJob = if (!on || demo) null else viewModelScope.launch {
            while (isActive) {
                connections = withContext(Dispatchers.Default) {
                    val raw = RustTunnel.connections()
                    try { raw?.let(Conn::parse).orEmpty() } catch (e: Exception) { report("connections", e); emptyList() }
                }
                delay(1000)
            }
        }
    }

    /** null when there is no configuration. */
    private fun holdCurrent(): Held? {
        val doc = settings.read() ?: return null
        return try { Engine.hold(getApplication(), doc, settings.mode) } finally { doc.fill(0) }
    }

    private val refreshLock = Mutex()
    private var lastSnapshot: ByteArray? = null

    private suspend fun refresh() = refreshLock.withLock {
        if (demo) return@withLock
        val today = withContext(Dispatchers.Default) {
            try { RustTunnel.today() } catch (e: Exception) { report("today", e); null }
        }
        if (today != null) counted = java.time.LocalDate.now() to today
        // Serialize the periodic and post-action reads. Publish only a fully parsed,
        // current snapshot, and skip JSON parsing when the wire bytes are unchanged.
        val previous = lastSnapshot
        val (raw, parsed) = withContext(Dispatchers.Default) {
            val data = RustTunnel.snapshot()
            if (data != null && data.contentEquals(previous)) return@withContext null
            try {
                data to data?.let(Snapshot::parse)
            } catch (e: Exception) {
                report("snapshot", e)
                null
            }
        } ?: return@withLock
        lastSnapshot = raw
        engineSnapshot = parsed
    }

    private fun action(@StringRes failure: Int, work: suspend () -> Unit) {
        if (busy) return
        busy = true
        message = null
        viewModelScope.launch {
            try {
                work()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report(getApplication<Application>().resources.getResourceEntryName(failure), e)
                message = when (e) {
                    is NoNodes -> R.string.no_usable_nodes
                    is SaveFailed -> R.string.config_save_failed
                    is FileTooLarge -> R.string.file_too_large
                    is Unreadable -> if (e.newer) R.string.file_newer else R.string.file_unreadable
                    else -> failure
                }
            } finally { busy = false }
        }
    }

    fun inspect(uri: Uri) {
        if (testing) return
        action(R.string.file_read_failed) {
            offer(withContext(Dispatchers.IO) { settings.readFile(uri) })
        }
    }

    /** Takes ownership of raw: wiped once read, kept while its password is asked. */
    private suspend fun offer(raw: ByteArray) {
        try {
            preview = withContext(Dispatchers.IO) { settings.preview(raw) }
            raw.fill(0)
        } catch (e: Locked) {
            wrongPassword = false
            locked = raw
        } catch (e: Exception) {
            raw.fill(0)
            throw e
        }
    }

    fun unlock(password: String) {
        val raw = locked ?: return
        action(R.string.file_unreadable) {
            try {
                preview = withContext(Dispatchers.IO) { settings.preview(raw, password) }
                locked = null
                raw.fill(0)
            } catch (e: WrongPassword) {
                wrongPassword = true
            } catch (e: Exception) {
                locked = null
                raw.fill(0)
                throw e
            }
        }
    }

    fun typed() { wrongPassword = false }

    fun cancelUnlock() {
        locked?.fill(0)
        locked = null
    }

    fun dismiss() { preview = null }

    fun replace(item: Preview, changes: ImportChanges) {
        if (item !== preview || testing || busy) return
        dismiss()
        val next = changes.mode
        action(R.string.config_use_failed) {
            withContext(engine) {
                val doc = settings.unseal(item)
                // A file without nodes on a phone that has none is kept: its groups and rules wait for a subscription.
                empty = try { settings.install(doc, next, item.sealed, item.revision, item.summary.recovery).also { check(it != Held.FAILED) } == Held.EMPTY }
                finally { doc.fill(0) }
                settings.mode = next
            }
            if (empty) stopVpn()
            mode = next
            changes.policies?.let { replacePolicies(it) }
            cancelTests(clear = true)
            hasConfig = true
            refresh()
            reloadSources()
        }
    }

    fun addSubscription(address: String, name: String = "", interval: Int? = null) {
        if (subscribing) return
        subscribing = true
        subscriptionError = null
        viewModelScope.launch {
            subscriptionError = try {
                withContext(engine) { subscribe(address.trim(), name, interval) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report("subscribe", e)
                if (e is SaveFailed) R.string.config_save_failed else R.string.subscription_add_failed
            }
            subscribing = false
            if (subscriptionError == null) {
                hasConfig = true
                empty = false
                refresh()
                reloadSources()
            }
        }
    }

    /** null on success, else what the field says. The address never leaves this call except to the core. */
    private fun subscribe(address: String, name: String, interval: Int?): Int? {
        val revision = settings.revision
        val current = settings.read()
        val options = JSONObject().put("name", name.trim()).apply { if (interval != null) put("interval", interval) }
        val result = try {
            JSONObject((RustTunnel.manage("subscribe", current, address.encodeToByteArray(), extra = options.toString().encodeToByteArray())
                ?: return R.string.subscription_add_failed).decodeToString())
        } finally { current?.fill(0) }
        result.optString("error").takeIf { it.isNotEmpty() }?.let { return subscriptionText(it) ?: R.string.subscription_add_failed }
        val doc = result.getJSONObject("document").toString().encodeToByteArray()
        try {
            if (settings.install(doc, settings.mode, expected = revision) != Held.OK) return R.string.subscription_download_failed
        } finally { doc.fill(0) }
        return null
    }

    fun removeSubscription(id: String) {
        action(R.string.subscription_remove_failed) {
            withContext(engine) {
                val revision = settings.revision
                val current = checkNotNull(settings.read())
                val doc = try { checkNotNull(RustTunnel.manage("unsubscribe", current, id.encodeToByteArray())) } finally { current.fill(0) }
                try {
                    // The last source gone: the configuration stays, without nodes, and the VPN stops.
                    empty = settings.install(doc, settings.mode, expected = revision).also { check(it != Held.FAILED) } == Held.EMPTY
                } finally { doc.fill(0) }
            }
            if (empty) stopVpn()
            cancelTests(clear = true)
            refresh()
            reloadSources()
        }
    }

    fun refreshSubscription(id: String) {
        action(R.string.update_failed) {
            check(withContext(Dispatchers.IO) { RustTunnel.refresh(id) })
            cancelTests(clear = true)
            refresh()
        }
    }

    /** Reads what the 节点 page lists besides the core's groups. Never the links themselves: [manualLink] fetches one to edit. */
    private suspend fun reloadSources() {
        if (demo) return
        sources = try {
            withContext(engine) {
                val doc = settings.read() ?: return@withContext Sources()
                try {
                    val manual = RustTunnel.manage("manualNodes", doc)
                    try { Sources.parse(doc, manual) } finally { manual?.fill(0) }
                } finally { doc.fill(0) }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            report("sources", e)
            Sources()
        }
    }

    private suspend fun <T> readEditor(block: () -> T?): T? = try {
        withContext(engine) { block() }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        report("read editor", e)
        message = R.string.config_read_reimport
        null
    }

    suspend fun sourceNode(action: NodeAction): JSONObject? = readEditor {
        val doc = settings.read() ?: return@readEditor null
        val extra = if (action.remote) RustTunnel.cachedNode(action.target) else null
        val input = action.request().toString().encodeToByteArray()
        val result = try { RustTunnel.manage("sourceNode", doc, input, extra = extra) }
            finally { doc.fill(0); input.fill(0); extra?.fill(0) } ?: return@readEditor null
        try { JSONObject(result.decodeToString()) } finally { result.fill(0) }
    }

    /** The stored link of a manual node, for its edit form; null when it is gone. */
    suspend fun manualLink(name: String): String? = readEditor {
        val doc = settings.read() ?: return@readEditor null
        val raw = try { RustTunnel.manage("manualNodes", doc) } finally { doc.fill(0) } ?: return@readEditor null
        try {
            val nodes = JSONObject(raw.decodeToString()).getJSONArray("nodes")
            (0 until nodes.length()).map { nodes.getJSONObject(it) }.firstOrNull { it.getString("name") == name }?.getString("link")
        } finally { raw.fill(0) }
    }

    /** What adding the pasted text would do, row by row, without changing anything. */
    suspend fun previewLinks(text: String): LinkPreview? = readEditor {
        if (text.isBlank()) return@readEditor null
        val doc = settings.read()
        val input = text.encodeToByteArray()
        val raw = try { RustTunnel.manage("previewLinks", doc, input) } finally { doc?.fill(0); input.fill(0) }
            ?: return@readEditor null
        try { LinkPreview.parse(JSONObject(raw.decodeToString())) } finally { raw.fill(0) }
    }

    /** What deleting the manual node [name] breaks; nothing when the core cannot say. */
    suspend fun nodeReferences(name: String): NodeReferences {
        if (demo) return demoReferences.takeIf { name == snapshot?.nodes?.firstOrNull() } ?: NodeReferences(emptyList(), emptyList())
        return try {
            withContext(engine) {
                val doc = settings.read()
                val input = name.encodeToByteArray()
                val raw = try { RustTunnel.manage("nodeReferences", doc, input) } finally { doc?.fill(0); input.fill(0) }
                    ?: return@withContext null
                try { NodeReferences.parse(JSONObject(raw.decodeToString())) } finally { raw.fill(0) }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            report("nodeReferences", e)
            null
        } ?: NodeReferences(emptyList(), emptyList())
    }

    /**
     * One edit of the document through the core (`manualNodes` and the rest in rust-core/src/document/manual.rs), applied like a new
     * subscription: staged, taken by the engine (at once while connected), then committed. [done] gets null on success, else the
     * core's refusal code or "failed".
     */
    fun edit(op: String, raw: String, extra: String? = null, done: (String?) -> Unit = {}) {
        if (editing || demo) return
        editing = true
        message = null
        viewModelScope.launch {
            val outcome = try {
                withContext(engine) {
                    val revision = settings.revision
                    val current = settings.read()
                    val input = raw.encodeToByteArray()
                    val data = if (op == "changeSourceNode" && extra != null) RustTunnel.cachedNode(extra) else extra?.encodeToByteArray()
                    val result = try { RustTunnel.manage(op, current, input, extra = data) }
                        finally { current?.fill(0); input.fill(0); data?.fill(0) } ?: return@withContext "failed"
                    val json = try { JSONObject(result.decodeToString()) } finally { result.fill(0) }
                    json.optString("error").takeIf { it.isNotEmpty() }?.let { return@withContext it }
                    val doc = json.getJSONObject("document").toString().encodeToByteArray()
                    val held = try { settings.install(doc, settings.mode, expected = revision) } finally { doc.fill(0) }
                    if (held == Held.FAILED) return@withContext "apply"
                    empty = held == Held.EMPTY
                    null
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report(op, e)
                if (e is SaveFailed) "save" else "failed"
            }
            if (outcome == null) {
                cancelTests(clear = true)
                if (empty) stopVpn()
                hasConfig = true
                refresh()
                reloadSources()
            }
            editing = false
            done(outcome)
        }
    }

    private var appsLanguage: java.util.Locale? = null

    fun openApps() {
        if (directAtOpen == null) directAtOpen = settings.direct
        // The names and their order are the language's.
        val language = getApplication<Application>().resources.configuration.locales[0]
        if (apps == null || language != appsLanguage) viewModelScope.launch {
            appsLanguage = language
            apps = try {
                withContext(Dispatchers.IO) { installedApps(getApplication()) }
            } catch (e: Exception) {
                report("apps", e)
                emptyList()
            }
        }
    }

    fun setPolicy(name: String, policy: Policy) {
        policies = if (policy == Policy.FOLLOW) policies - name else policies + (name to policy)
        settings.policies = policies
        // 代理 and 拦截 apply at once; 直连 waits for the interface to be rebuilt.
        if (phase == Phase.ON) viewModelScope.launch(Dispatchers.IO) {
            // One update at a time, each sending the list as saved when it runs: a slow earlier
            // call can never overwrite a later choice. On failure the core keeps its previous list.
            val applied = policyUpdates.withLock { RustTunnel.policies(settings.corePolicies()) }
            if (!applied) withContext(Dispatchers.Main) { message = R.string.policies_not_applied }
        }
    }
    private val policyUpdates = kotlinx.coroutines.sync.Mutex()

    private fun stopVpn() {
        if (phase == Phase.OFF) return
        val app = getApplication<Application>()
        app.startService(android.content.Intent(app, TunnelService::class.java).setAction(TunnelService.STOP))
    }

    /** A file from another phone brings its app policies: the core takes 代理 and 拦截 at once, 直连 rebuilds the interface. */
    private suspend fun replacePolicies(next: Map<String, Policy>) {
        val direct = settings.direct
        policies = next
        settings.policies = next
        if (phase != Phase.ON) return
        val applied = withContext(Dispatchers.IO) { policyUpdates.withLock { RustTunnel.policies(settings.corePolicies()) } }
        if (!applied) message = R.string.policies_not_applied
        if (direct != settings.direct) {
            val app = getApplication<Application>()
            app.startService(android.content.Intent(app, TunnelService::class.java).setAction(TunnelService.RECONNECT))
        }
    }

    /** null: the file is ready in exported. Else what the password field says. */
    @StringRes
    fun export(password: String?, confirmation: String?, done: () -> Unit): Int? {
        if (password != null) {
            when {
                password.isEmpty() -> return R.string.password_needed
                password.codePointCount(0, password.length) < 8 -> return R.string.password_too_short
                password != confirmation -> return R.string.password_mismatch
            }
        }
        if (exporting) return null
        exporting = true
        viewModelScope.launch {
            try {
                // The key derivation takes about a second on a phone.
                exported = withContext(Dispatchers.IO) { settings.export(password) }
                done()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report("export", e)
                message = R.string.config_export_failed
            } finally { exporting = false }
        }
        return null
    }

    /** uri: where the user put it; null when they cancelled. The file is wiped from memory either way. */
    fun saveExport(uri: Uri?) {
        val data = exported ?: return
        exported = null
        if (uri == null) { data.fill(0); return }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { settings.writeFile(uri, data) }
                message = R.string.exported
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report("export write", e)
                message = R.string.file_save_failed
            } finally { data.fill(0) }
        }
    }

    /** A changed list takes effect by rebuilding the interface, only once the page is left. */
    fun closeApps() {
        val before = directAtOpen ?: return
        directAtOpen = null
        if (before != settings.direct && phase == Phase.ON) {
            val app = getApplication<Application>()
            app.startService(android.content.Intent(app, TunnelService::class.java).setAction(TunnelService.RECONNECT))
        }
    }

    /** 节点选择 or one of the profile's select groups. The engine keeps the choice. */
    fun choose(group: String, name: String) {
        if (demo) {
            val s = snapshot ?: return
            engineSnapshot = if (group == SELECT) s.copy(select = s.select.copy(now = name))
            else s.copy(groups = s.groups.map { if (it.name == group) it.copy(now = name) else it })
            return
        }
        action(R.string.switch_failed) {
            check(withContext(engine) { RustTunnel.select(group, name) })
            refresh()
        }
    }

    fun changeMode(next: Mode) {
        if (next == mode) return
        if (demo) { mode = next; return }
        action(R.string.switch_failed) {
            val applied = withContext(engine) { RustTunnel.mode(next) }
            // While off the engine takes the mode when it is next held or opened.
            if (phase == Phase.ON || (hasConfig && !empty)) check(applied)
            settings.mode = next
            mode = next
        }
    }

    /** Debug builds only: the modules page's sample, kept in memory. */
    var demoModules: ModuleConfig? = null
        private set

    /** Debug builds only: what the Tailscale page shows with `demo tailnet`, `tailnet-login` or `tailnet-lock`. */
    var demoTailnet: JSONObject? = null
        private set

    // region Demo: the user's own things in it are in the language of the screenshots.
    private fun sample(chinese: String, english: String) = if (getApplication<Application>().resources.chinese) chinese else english

    /** Debug builds only: sample nodes and traffic for screenshots, without the core or the VPN. */
    fun demo(kind: String) {
        val running = kind != "off"
        // Everyday data where everything works, for the website and the README.
        val showcase = kind == "showcase"
        demo = true
        demoTailnet = when (kind) {
            "tailnet" -> """{"state":"running","tailnet":"example.ts.net","suffix":"tail1234.ts.net","ips":["100.64.0.8","fd7a:115c:a1e0::8"],
                "peers":[{"name":"macbook-pro","ips":["100.64.0.2","fd7a:115c:a1e0::2"],"online":true},
                {"name":"nas","ips":["100.64.0.5"],"online":true},{"name":"home-router","ips":["100.64.0.9"],"online":false}]}"""
            "tailnet-login" -> """{"state":"needs-login"}"""
            "tailnet-lock" -> """{"state":"stopped","problem":"tailnet-lock"}"""
            else -> null
        }?.let(::JSONObject)
        demoModules = ModuleConfig(listOf(
            RouteModule(enabled = true, source = ModuleSource("#!name=${sample("测试环境分流", "Staging routes")}\n" +
                "#!desc=${sample("用保留域名验证模块顺序和策略组绑定", "Checks module order and group bindings with reserved domains")}\n#!version=1.0\n\n" +
                "[Rule]\nDOMAIN,dev.example.test,DIRECT\nDOMAIN,metrics.example.test,REJECT\nDOMAIN-SUFFIX,example.test,PROXY",
                bindings = mapOf("PROXY" to SELECT))),
            RouteModule(enabled = true, source = ModuleSource("#!name=${sample("本机任务与面板", "Local task and panel")}\n#!version=1.0\n#!arguments=label:${sample("已执行", "Done")}\n\n" +
                "[Script]\nreport = type=generic, argument=\"{{{label}}}\", script-path=inline:show\n\n" +
                "[Panel]\nstats = script-name=report, title=\"${sample("本机计数", "Local counter")}\", content=\"${sample("已执行 12 次", "Ran 12 times")}\", update-interval=60\n\n" +
                "[Script Source]\nshow = \$done({content:\$argument})")),
            RouteModule(source = ModuleSource("#!name=${sample("本机调试", "Local debugging")}\n\n[Rabbo]\nhttp-hosts = demo.example.test\n\n" +
                "[Map Local]\n^http://demo\\.example\\.test/hello\$ data-type=text data=\"Hello\" status-code=200"))),
            ProxyDefaults.MIXED_PORT)
        watcher?.cancel()
        // The first six are 手动添加; with "nosub" there is no subscription, otherwise the rest are the first subscription's.
        val subscribed = kind != "nosub"
        val own = sample("香港 AnyTLS,日本 AnyTLS,香港 Reality,新加坡 Reality,日本 Hysteria 2,美国 Hysteria 2",
            "Hong Kong AnyTLS,Japan AnyTLS,Hong Kong Reality,Singapore Reality,Japan Hysteria 2,US Hysteria 2").split(",")
        val fromSub = sample("香港 01,香港 02,日本 01,日本 02,美国 01,新加坡 01",
            "Hong Kong 01,Hong Kong 02,Japan 01,Japan 02,US 01,Singapore 01").split(",")
        val names = own + if (subscribed) fromSub.map { "$it · a1" } else emptyList()
        val labels = if (subscribed) fromSub.associateBy { "$it · a1" } else emptyMap()
        sources = Sources(own.mapIndexed { i, n -> ManualNode(n, listOf("anytls", "vless", "hysteria2")[i / 2], true) },
            listOf(SELECT, AUTO, "Claude", "流媒体", "香港节点", "日本节点", "美国节点"), emptyList(),
            if (showcase) mapOf("a1" to SubscriptionSettings(sample("我的订阅", "My subscription"), 43200, "sub.example.com"))
            else if (subscribed) mapOf("a1" to SubscriptionSettings("android", 43200, "sub.example.com"), "a2" to SubscriptionSettings("backup", 86400, "backup.example.net"))
            else emptyMap())
        val members = listOf(AUTO) + names + DIRECT
        val regions = listOf("香港节点", "日本节点", "美国节点")
        hasConfig = true
        engineSnapshot = Snapshot(Choice(SELECT, "select", if (kind == "auto") AUTO else names[0], members), names[0],
            listOf(Choice("Claude", "select", "美国节点", listOf(SELECT) + regions + DIRECT),
                Choice("流媒体", "select", SELECT, listOf(SELECT) + regions + DIRECT)) +
                regions.mapIndexed { i, r -> Choice(r, "url-test", names[i], names) },
            labels, if (!subscribed) emptyList() else listOf(
                Subscription("a1", if (showcase) sample("我的订阅", "My subscription") else "android", 6, System.currentTimeMillis() - 10_800_000, null,
                    92_556_000_000, 214_748_364_800, System.currentTimeMillis() / 1000 + 75 * 86_400),
                Subscription("a2", "backup", 0, System.currentTimeMillis() - 90_000_000, "download", 0, 0, 0)).take(if (showcase) 1 else 2),
            )
        counted = java.time.LocalDate.now() to Today(1_395_864_371, 3_650_722_201)
        val now = System.currentTimeMillis()
        fun conn(ago: Long, took: Long, host: String, target: String, rule: String, payload: String, chain: List<String>,
                 up: Long, down: Long, failure: String = "") =
            Conn(now - ago, if (took < 0) 0 else now - ago + took, target, host, rule, payload, chain, up, down, failure, "")
        connections = if (!running) emptyList() else listOf(
            conn(42_000, -1, "android.googleapis.com", "198.18.0.12:443", "Match", "", listOf(SELECT, names[0]), 3_200, 18_400),
            conn(30_000, -1, "wetype.weixin.qq.com", "198.18.0.31:443", "RuleSet", "geosite-cn", listOf(DIRECT), 1_100, 2_400),
            conn(12_000, -1, "www.gstatic.com", "198.18.0.7:443", "Match", "", listOf(SELECT, names[0]), 900, 12_000),
            conn(95_000, 87_000, "geller-pa.googleapis.com", "142.250.196.106:443", "Match", "", listOf(SELECT, names[0]),
                25_190, 1_468_000),
            conn(120_000, 3_000, "very-long-subdomain-for-testing.analytics.example-cdn-provider.com", "198.18.0.40:443",
                "Match", "", listOf(SELECT, names[0]), 4_000, 319_000),
            conn(150_000, 1_000, "ads.example.com", "198.18.0.41:443", "DomainSuffix", "example.com", listOf("REJECT"), 0, 0, "rejected"),
            conn(200_000, 10_000, "", "203.0.113.9:8443", "Match", "", listOf(SELECT, names[0]), 0, 0, "timeout")).take(if (showcase) 4 else 7)
        delays.clear()
        delays.putAll(names.zip(if (showcase) listOf(72, 104, 86, 118, 97, 174, 64, 71, 98, 102, 152, 163) else listOf(449, 463, 683, 1793, -1, 0, 86, 132, 214, 640, 1180, 377)).toMap())
        TunnelService.state.value = if (!running) VpnState() else VpnState(Phase.ON,
            since = android.os.SystemClock.elapsedRealtime() - 1_938_000,
            traffic = Traffic(12_800, 2_150_000, 1_395_864_371, 3_650_722_201, names[0], mode))
    }

    /** Debug builds only: what the demo's first node is referenced by, for the delete confirmation's screenshot. */
    private val demoReferences get() = NodeReferences(listOf("DOMAIN-SUFFIX" to "corp.example.com", "MATCH" to ""), listOf(sample("家宽 VLESS", "Home VLESS")))
    // endregion

    private val singleTests = mutableMapOf<String, Job>()

    fun cancelTests(clear: Boolean = false) {
        task?.cancel()
        singleTests.values.toList().forEach { it.cancel() }
        singleTests.clear()
        if (clear) delays.clear()
    }

    /** 测速 of one node, from its tile's long press. */
    fun measure(name: String) {
        if (testing || busy || demo || name in singleTests) return
        delays.remove(name)
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            try {
                val ms = withContext(Dispatchers.IO) { RustTunnel.delay(name) }
                ensureActive()
                delays[name] = ms
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report("probe", e)
                message = R.string.test_failed
            } finally {
                singleTests.remove(name, coroutineContext.job)
            }
        }
        singleTests[name] = job
        job.start()
    }

    fun measure() {
        val names = snapshot?.nodes ?: return
        if (testing || busy || demo) return
        cancelTests(clear = true)
        testing = true
        message = null
        task = viewModelScope.launch {
            try {
                val slots = Semaphore(4)
                coroutineScope {
                    for (name in names) launch {
                        slots.withPermit {
                            val ms = withContext(Dispatchers.IO) { RustTunnel.delay(name) }
                            ensureActive()
                            delays[name] = ms
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                report("probe", e)
                message = R.string.test_failed
            } finally {
                testing = false
            }
        }
    }
}

// region Demo
internal val demoGroups = listOf(SELECT, AUTO, "Claude", "流媒体")
// endregion
