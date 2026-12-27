package org.approute.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import org.json.JSONArray
import org.json.JSONObject

/** The Android VPN owns the optional Tailscale node while the UI can also hold the Rust core. */
internal object RustTunnel {
    init { System.loadLibrary("approute_rust_jni") }
    private external fun documentCall(operation: ByteArray, current: ByteArray?, input: ByteArray?,
                                      password: ByteArray?, extra: ByteArray?, version: ByteArray?): ByteArray?
    fun manage(operation: String, current: ByteArray?, input: ByteArray? = null, password: ByteArray? = null,
               extra: ByteArray? = null, version: ByteArray? = null): ByteArray? =
        documentCall(operation.encodeToByteArray(), current, input, password, extra, version)
    private external fun subscriptionNode(core: Long, name: ByteArray): ByteArray?
    @Synchronized fun cachedNode(name: String): ByteArray? =
        if (core == 0L) null else subscriptionNode(core, name.encodeToByteArray())

    private external fun control(core: Long, request: ByteArray): ByteArray?
    private external fun webBegin(core: Long, request: ByteArray): Long
    private external fun webFinish(reply: Long): ByteArray?
    fun moduleWeb(id: Int, key: String, request: JSONObject): String {
        val req = JSONObject().put("id",id).put("key",key).put("request",request).toString().encodeToByteArray()
        val reply = synchronized(this) { check(core != 0L); webBegin(core,req) }
        check(reply != 0L)
        return checkNotNull(webFinish(reply)).decodeToString()
    }

    @Synchronized fun modulePanels(run: Int? = null): List<JSONObject> {
        if (core == 0L) return emptyList()
        val req = JSONObject().put("op","modulePanels").put("run",run).toString().encodeToByteArray()
        val bytes = checkNotNull(control(core,req))
        val array = JSONArray(bytes.decodeToString())
        return List(array.length()) { array.getJSONObject(it) }
    }

    @Synchronized fun preparePortChange() {
        check(session == 0L)
        dispose()
    }

    @Synchronized fun connections(): ByteArray? =
        if (core == 0L) null else control(core, """{"op":"history"}""".encodeToByteArray())
    @Synchronized fun performance(): ByteArray? = if (core == 0L) null else status(core)
    private external fun pressure(core: Long, level: Int)
    @Synchronized fun memoryPressure(level: Int) {
        if (core != 0L) pressure(core, level)
    }
    private external fun networkChanged(core: Long)
    private var upstream: String? = null
    private var online = true
    // What the running core was last told. A new core starts online, whatever the host saw before it existed.
    private var coreOnline = true
    private var lastLink: String? = null
    private fun link(properties: LinkProperties?): String? {
        val name = properties?.interfaceName ?: return null
        val addresses = properties.linkAddresses.mapNotNull { item ->
            item.address.hostAddress?.substringBefore('%')?.let { "$it/${item.prefixLength}" }
        }
        return JSONObject().put("name", name).put("mtu", properties.mtu)
            .put("addresses", JSONArray(addresses)).toString()
    }

    // The last online default network, kept across an outage to tell the same network from another one.
    private var lastPath: TunnelNetwork.Path? = null

    // The device's addresses now: the core closes what ran on any other. CLAT's IPv4 is on a stacked link that
    // LinkProperties does not list publicly, so every interface counts, as on the Mac.
    private fun localAddresses(path: TunnelNetwork.Path): List<String> = (path.addresses + runCatching {
        java.net.NetworkInterface.getNetworkInterfaces().toList().flatMap { it.inetAddresses.toList() }
            .mapNotNull { it.hostAddress?.substringBefore('%') }
    }.getOrDefault(emptyList())).distinct()

    // PL2 M4: offline is level 1; online, the level compares the default network with the last online one. A change
    // of DNS servers alone sends only the upstream.
    @Synchronized fun network(connected: Boolean, properties: LinkProperties? = null, switched: Boolean = false) {
        val next = properties?.let {
            TunnelNetwork.upstream(it.dnsServers, it.isPrivateDnsActive || it.privateDnsServerName != null)
        }
        if (node != 0L) {
            val physical = link(properties)
            if (switched || lastLink != physical) {
                lastLink = physical
                nodeRebind(node, physical?.encodeToByteArray())
            }
        }
        val path = properties?.let { p ->
            TunnelNetwork.Path(p.interfaceName ?: "",
                p.linkAddresses.mapNotNull { it.address.hostAddress?.substringBefore('%') }.sorted())
        }
        val change = when {
            !connected -> if (online || (core != 0L && coreOnline)) 1 else null
            path == null -> if (!online || !coreOnline) 0 else null
            else -> TunnelNetwork.change(lastPath, path, switched, !online)
        }
        if (change == null && (!connected || upstream == next)) {
            if (path != null) lastPath = path
            return
        }
        if (core != 0L) {
            val event = JSONObject().put("op", "network")
            if (change != null) event.put("online", connected).put("change", change)
            event.put("timeZone", timeZone())
            if (connected) event.put("upstream", next ?: JSONObject.NULL)
            if (change == 2 && path != null) event.put("addresses", JSONArray(localAddresses(path)))
            if (control(core, event.toString().encodeToByteArray()) == null) {
                networkChanged(core)
                return
            }
            if (change != null) coreOnline = connected
        }
        online = connected
        upstream = next
        if (connected && path != null) lastPath = path
    }

    private external fun probe(core: Long, name: ByteArray): Long
    private external fun measure(snapshot: Long): Int

    fun delay(name: String): Int {
        // Snapshot the adapter under the lock. The blocking check can then
        // safely finish after a reload or a VPN stop.
        val node = synchronized(this) {
            if (core == 0L) return 0
            probe(core, name.encodeToByteArray())
        }
        if (node == 0L) return -2
        // Translate the Rust probe ABI to the delay labels shared with Go.
        return when (val result = measure(node)) {
            -2 -> -1
            in 1..Int.MAX_VALUE -> result
            else -> 0
        }
    }

    private external fun start(raw: ByteArray): Long
    private external fun sourcesOpen(home: ByteArray, key: ByteArray, temporary: Boolean): Long
    private external fun sourcesFree(sources: Long)
    private external fun sourcesImport(sources: Long, raw: ByteArray): Int
    // Shutdown must never wait for the lifecycle monitor to cancel a download.
    // The short lock protects only handle publication and cancellation, including free.
    private val startLock = Any()
    private var opening = 0L
    private var applying = 0L
    private external fun sourceCacheOnly(core: Long, enabled: Boolean)
    private var closingVpn = false
    private external fun cancelStart(sources: Long)

    fun stopOpening() = synchronized(startLock) {
        closingVpn = true
        if (opening != 0L) cancelStart(opening)
        if (applying != 0L) sourceCacheOnly(applying, true)
    }

    fun finishedStopping() = synchronized(startLock) { closingVpn = false }

    private external fun sourcesStart(sources: Long, raw: ByteArray, node: Long): Long
    private external fun sourcesClear(home: ByteArray): Boolean
    private external fun apply(core: Long, raw: ByteArray): Boolean
    private external fun cancelInspections(core: Long)
    private external fun stop(core: Long)
    private external fun attach(core: Long, fd: Int): Long
    private external fun detach(session: Long)
    private external fun active(session: Long): Boolean
    private external fun hook(core: Long, enabled: Boolean): Boolean
    private external fun status(core: Long): ByteArray?
    private external fun choose(core: Long, group: ByteArray, name: ByteArray): Boolean

    private external fun nodeStart(id: Long, home: ByteArray, config: ByteArray, link: ByteArray?): Boolean
    private external fun nodeStop(id: Long)
    private external fun nodeRebind(id: Long, link: ByteArray?)
    private external fun nodeRequest(id: Long, action: Int): ByteArray?
    private external fun withNode(core: Long, raw: ByteArray, id: Long): Boolean

    // The foreground UI can keep a Rust core alive for node tests without
    // a VPN. Only the active VPN owns a tsnet instance.
    private var nextNode = 0L
    private var node = 0L
    private var configuredNode = 0L
    @Volatile private var onlineNode = 0L

    fun tailnetRequest(action: Int): JSONObject? {
        val id = onlineNode
        if (id == 0L) return null
        val bytes = nodeRequest(id, action) ?: return null
        return try {
            if (id == onlineNode) JSONObject(bytes.decodeToString()) else null
        } finally { bytes.fill(0) }
    }

    private fun stopNode() {
        onlineNode = 0
        if (node != 0L) nodeStop(node)
        node = 0
        lastLink = null
    }

    private fun updateCore(raw: ByteArray): Boolean {
        synchronized(startLock) {
            applying = core
            if (closingVpn) sourceCacheOnly(core, true)
        }
        return try {
            if (node == 0L) apply(core, raw) else withNode(core, raw, node)
        } finally {
            synchronized(startLock) {
                if (closingVpn) sourceCacheOnly(core, false)
                applying = 0L
            }
        }
    }

    private var core = 0L
    private var session = 0L
    private var held = false
    private var document: ByteArray? = null
    private var mode = Mode.RULE
    private var choiceStore: Settings? = null
    @Volatile private var policies: Map<String, String> = emptyMap()

    // Called on a Rust worker. Never acquire the management lock here.
    @JvmStatic fun ownerPolicy(proto: Int, src: ByteArray, sport: Int, dst: ByteArray, dport: Int): Int {
        val snapshot = policies
        if (snapshot.isEmpty()) return 0
        val app = Owners.owner(proto,src,sport,dst,dport)?.decodeToString()
        return TunnelNetwork.decision(snapshot, app, proto, dst, dport)
    }

    fun hasSources(doc: ByteArray): Boolean = manage("hasSources", doc)?.decodeToString() == "true"

    // The host JNI test (rust-core/tests/AndroidSources.java) replaces the directory, key and 0.x cache.
    private var sourceHome: () -> SourceHome = { checkNotNull(choiceStore).sourceHome() }

    // PL2-M3: the core reads its cache, downloads what has none, leaves out a subscription without
    // usable nodes and refreshes each one on its own interval while it runs. Its key stays in memory.
    private fun coldStart(raw: ByteArray): Long {
        val home = sourceHome()
        // Nothing else may have made it yet (local nodes only, nothing cached): the Fake-IP journal is written at attach.
        if (!privateDir(home.dir)) return 0L
        val dir = home.dir.path.encodeToByteArray()
        // A key that is not saved still starts the core: the network matters more than its caches, which download
        // again. What it seals is lost with this run, so no older copy is deleted for it (keySaved).
        val key = try { home.key() } catch (e: Exception) {
            report("source key", e)
            return 0L
        }
        keySaved = key.saved
        if (!keySaved) report("source key", IllegalStateException("not saved: older data kept"))
        val sources = try { sourcesOpen(dir, key.bytes, !keySaved) } finally { key.bytes.fill(0) }
        if (sources == 0L) return 0L
        try {
            legacyImported = false
            if (home.hasLegacy) {
                // Every start until the 0.x cache is deleted, whatever an earlier build recorded: importing again
                // changes nothing. An entry that cannot be read now (Keystore, storage) leaves the whole cache for the
                // next start. It goes only once this document is committed (dropLegacySources).
                val legacy = try { LegacySources.collect(raw, home) } catch (e: Exception) {
                    report("read cached sources", e)
                    null
                }
                if (legacy != null) try { legacyImported = sourcesImport(sources, legacy) >= 0 } finally { legacy.fill(0) }
            }
            // The core keeps the Fake-IP journal and today's traffic beside the cache. Without the journal it still runs.
            synchronized(startLock) {
                if (closingVpn) return 0L
                opening = sources
            }
            val started = try { sourcesStart(sources, raw, node) }
                finally { synchronized(startLock) { opening = 0L } }
            if (started != 0L) {
                // As on iOS: reported, and the core runs on with mappings that do not survive a restart.
                if (!persisted(started)) report("persist", IllegalStateException("Fake-IP journal unavailable"))
                importToday(started)
            }
            return started
        } finally { sourcesFree(sources) }
    }

    private fun persisted(core: Long): Boolean =
        control(core, """{"op":"persistError"}""".encodeToByteArray())?.decodeToString() == "false"

    // The core's directory, private to the app (0700). Without it the start fails, as on iOS.
    private fun privateDir(dir: java.io.File): Boolean {
        try {
            java.nio.file.Files.createDirectories(dir.toPath())
            java.nio.file.Files.setPosixFilePermissions(dir.toPath(),
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))
        } catch (e: Exception) {
            report("create ${dir.name}", e)
            return dir.isDirectory
        }
        return true
    }

    // PL2-M2: the core counts 今日代理 per local day and keeps it (rust-core/src/traffic.rs).
    // Android has no zoneinfo files for the core to read, so the offset it sees now goes along.
    private fun zoneNow(): Pair<String, Int> = java.util.TimeZone.getDefault().let {
        it.id to it.getOffset(System.currentTimeMillis()) / 1000
    }
    private fun timeZone(zone: Pair<String, Int> = zoneNow()): JSONObject =
        JSONObject().put("name", zone.first).put("offset", zone.second)

    // That offset is fixed in the core: a summer-time switch or a new zone goes again, alone, when the host next
    // reads today's traffic (every 30 s at most while the VPN runs).
    private var sentZone: Pair<String, Int>? = null
    private fun followZone() {
        val zone = zoneNow()
        if (core == 0L || zone == sentZone) return
        val request = JSONObject().put("op", "network").put("timeZone", timeZone(zone))
        if (control(core, request.toString().encodeToByteArray()) != null) sentZone = zone
    }

    // The day the app counted before the core kept it, deleted once the core has written it (importTraffic fails
    // otherwise, and the next start tries again) under a saved key. Importing twice changes nothing.
    private fun importToday(core: Long) {
        val home = sourceHome()
        val today = home.legacyToday()
        if (today != null) {
            val row = JSONObject().put("date", today.first.toString()).put("proxy", today.second)
            val request = JSONObject().put("op", "importTraffic").put("days", JSONArray().put(row))
            if (control(core, request.toString().encodeToByteArray()) == null) return
        }
        if (keySaved) home.dropLegacyToday()
    }

    private fun config(doc: ByteArray, mode: Mode): ByteArray {
        val d = JSONObject(doc.decodeToString())
        require(d.getInt("version") == 1)
        val profile = d.getJSONObject("profile")
        val secrets = d.optJSONObject("secrets")
        val bodies = JSONObject()
        val local = profile.optJSONArray("localSources")
        for (i in 0 until (local?.length() ?: 0)) {
            val id = local!!.getJSONObject(i).getString("id")
            bodies.put(id, checkNotNull(secrets).getString(id))
        }
        // The secret URLs reach the core here only; it never writes one to a file name or a log (PL2-M3).
        val urls = JSONObject()
        val subs = profile.optJSONArray("subscriptions")
        for (i in 0 until (subs?.length() ?: 0)) {
            val id = subs!!.getJSONObject(i).getString("id")
            require(!bodies.has(id) && id.isNotBlank() && !urls.has(id))
            urls.put(id, checkNotNull(secrets).getString(id))
        }
        val ruleSources = JSONObject()
        val sets = profile.optJSONArray("ruleSets")
        for (i in 0 until (sets?.length() ?: 0)) {
            val item = sets!!.getJSONObject(i)
            val ref = item.getString("url")
            if (!ref.startsWith("secret:")) continue
            val url = checkNotNull(secrets).getString(ref.removePrefix("secret:"))
            ruleSources.put(item.getString("name"), JSONArray().put(url).put(item.getString("format")))
        }
        val rules = when (mode) {
            Mode.RULE -> d.getString("rules")
            Mode.GLOBAL -> ProxyDefaults.MATCH_GLOBAL
            Mode.DIRECT -> ProxyDefaults.MATCH_DIRECT
        }
        // The core puts the local-network block in front of every mode's rules (rust-core/src/builtin.rs).
        return JSONObject().put("version",1).put("rules",rules).put("builtinRules",JSONObject().put("platform","android"))
            .put("appProfile",profile)
            .apply { if (mode == Mode.RULE && d.has("httpModules")) put("httpModules",d.getJSONArray("httpModules")) }
            .put("shareLinks",d.optString("shareLinks")).put("allowPartialSources",true).put("sourceBodies",bodies).put("sourceUrls",urls).put("ruleSources",ruleSources)
            .put("timeZone",timeZone())
            .put("dns",JSONObject().put("tunServers",JSONArray().put(TunnelNetwork.DNS)).put("upstream", upstream)
                .put("fakeIpRange",ProxyDefaults.FAKE_IP_RANGE).put("filterAAAA",true))
            .toString().encodeToByteArray()
    }

    // Entry may be through either the foreground UI or the quick settings tile.
    // Both paths are serialized by this object's monitor, before attaching TUN.
    private fun loadChoices(context: Context) {
        if (choiceStore == null) choiceStore = Settings(context.applicationContext)
    }

    // PL2-M1: the core keeps the manual choices in its sealed store beside the sources, follows renamed nodes and keeps a
    // choice whose member is missing (D2). The choices saved before (Keystore-sealed manual-selections.v1, or a 0.2
    // choice carried in the document) are read into it once; the old file is deleted once the core has saved them.
    private fun migrateChoices(doc: ByteArray) {
        val home = sourceHome()
        if (!home.selectionsMigrated) {
            // A table that cannot be read now (Keystore, storage) stays pending for the next start; none is an absent table.
            val saved = try { home.legacySelections() } catch (e: Exception) {
                report("read selections", e)
                return
            }
            val choices = saved ?: JSONObject(doc.decodeToString()).optString("legacyChoice")
                .takeIf { it.isNotBlank() }?.let { mapOf(SELECT to it) } ?: emptyMap()
            if (choices.isNotEmpty()) {
                // Fails unless the core saved every choice it keeps.
                val request = JSONObject().put("op", "restoreSelections").put("selections", JSONObject(choices))
                if (control(core, request.toString().encodeToByteArray()) == null) return
            }
            // Saved under a key held in memory only: the next start restores them again.
            if (!keySaved) return
            // The flag on disk first, then the older table goes (Settings.selectionsMigrated).
            try { home.selectionsMigrated = true } catch (e: Exception) {
                report("save selections", e)
                return
            }
        }
        if (keySaved) home.dropLegacySelections()
    }

    // The host JNI test replaces the encrypted document store: it is given how to move the stored document's names.
    private var saveDocument: ((ByteArray) -> ByteArray?) -> Unit = { checkNotNull(choiceStore).saveRenamed(it) }

    // PL2-M1: a subscription update renamed nodes the profile names (chains, group members, initial choices). The core
    // follows them (also at the next start, by what it remembers), and the stored document is saved with the new names.
    // `document` is only the runtime copy (ModuleConfig.project adds module rules, their secrets and the mixed port), so
    // the moves are applied to the stored document and only that is saved; the runtime copy follows. Under this object's
    // monitor, where a staged document is committed too, so a newer document is never replaced.
    private fun keepRenames() {
        val doc = document ?: return
        val moves = control(core, """{"op":"nodeRenames"}""".encodeToByteArray()) ?: return
        if (JSONObject(moves.decodeToString()).length() == 0) return
        val next = renamed(doc, moves) ?: return
        try {
            saveDocument { stored -> renamed(stored, moves) }
        } catch (e: Exception) {
            next.fill(0)
            report("save renames", e)
            return
        }
        document?.fill(0)
        document = next
    }

    // The document with its profile's references moved, or null when none moves.
    private fun renamed(doc: ByteArray, moves: ByteArray): ByteArray? {
        val d = JSONObject(doc.decodeToString())
        val profile = d.getJSONObject("profile").toString().encodeToByteArray()
        val result = manage("applyRenames", profile, moves)?.let { JSONObject(it.decodeToString()) } ?: return null
        if (result.getInt("count") == 0) return null
        return d.put("profile", result.getJSONObject("profile")).toString().encodeToByteArray()
    }

    private fun configure(doc: ByteArray, next: Mode): Boolean {
        if (core != 0L && configuredNode == node && document?.contentEquals(doc) == true && next == mode) return true
        val raw = config(doc,next)
        try {
            if (core == 0L) {
                core = coldStart(raw)
                if (core == 0L) return false
                if (!hook(core,policies.isNotEmpty())) {
                    stop(core)
                    core = 0L
                    return false
                }
                coreOnline = true
                if (!online) network(false, switched = true)
                migrateChoices(doc)
            } else if (!updateCore(raw)) return false
            configuredNode = node
            return true
        } finally { raw.fill(0) }
    }

    // PL2-M3: the document in effect is committed, so the core removes the cache of the sources it no longer names.
    // Until then a rollback to the previous document still finds that cache.
    private fun cleanSources() {
        if (core != 0L) control(core, """{"op":"cleanSources"}""".encodeToByteArray())
    }

    // The core's cold start read the 0.x entries of the document it started into its cache, each one written and read
    // back. Only the committed document's import lets the 0.x cache go: a candidate's names only its own sources, and
    // a rollback to the document on disk would find neither copy of the others.
    private var legacyImported = false
    // Whether the running core's key is saved (SourceKey): without it no older copy goes.
    private var keySaved = true
    private fun dropLegacySources() {
        if (!legacyImported || !keySaved) return
        legacyImported = false
        sourceHome().dropLegacy()
    }

    // A committed document without any source runs no core: its caches go too, never the choices or today's traffic.
    private fun clearSources() {
        sourcesClear(sourceHome().dir.path.encodeToByteArray())
    }

    private fun remember(doc: ByteArray, next: Mode) {
        val copy = doc.copyOf()
        document?.fill(0)
        document = copy
        mode = next
        keepRenames()
    }

    @Synchronized fun hold(ctx: Context, doc: ByteArray, next: Mode, staged: Boolean): Held {
        loadChoices(ctx)
        fun commit() = !staged || ctx.noBackupFilesDir.resolve("config.v1.pending")
            .renameTo(ctx.noBackupFilesDir.resolve("config.v1"))
        if (!hasSources(doc)) {
            if (!commit()) throw SaveFailed()
            held = false
            dispose()
            clearSources()
            return Held.EMPTY
        }
        if (!configure(doc,next)) {
            legacyImported = false
            return Held.FAILED
        }
        if (!commit()) {
            legacyImported = false
            // The core puts the saved choices back with the old document.
            val old = document
            if (old == null) dispose() else {
                val raw = config(old,mode)
                try {
                    if (!updateCore(raw)) dispose()
                } finally { raw.fill(0) }
            }
            throw SaveFailed()
        }
        remember(doc,next)
        cleanSources()
        dropLegacySources()
        held = true
        return Held.OK
    }

    @Synchronized fun open(ctx: Context, fd: Int, doc: ByteArray, next: Mode): Boolean {
        loadChoices(ctx)
        val connectivity = ctx.getSystemService(ConnectivityManager::class.java)
        val activeNetwork = connectivity.activeNetwork
        val physical = activeNetwork?.let { connectivity.getLinkProperties(it) }
        network(activeNetwork != null, physical)
        if (!hasSources(doc)) return false
        val store = checkNotNull(choiceStore)
        if (session == 0L && store.tailnet) {
            val id = ++nextNode
            val config = JSONObject().put("hostname", store.tailnetName).toString()
            lastLink = link(physical)
            if (!nodeStart(id, ctx.noBackupFilesDir.path.encodeToByteArray(), config.encodeToByteArray(),
                    lastLink?.encodeToByteArray())) return false
            node = id
        }
        try {
            // The document the VPN opens is the committed one.
            if (!configure(doc,next)) return false
            dropLegacySources()
            val newSession = attach(core,fd)
            if (newSession == 0L) return false
            if (session != 0L) detach(session)
            session = newSession
            onlineNode = node
            remember(doc,next)
            return true
        } finally {
            if (session == 0L) {
                if (!held) dispose() else detachNode()
            }
        }
    }

    // Never free a borrowed JNI pointer. The refresh releases this lock before it
    // re-enters the lifecycle monitor, so disposal can cancel and join it here.
    private val refreshLock = java.util.concurrent.locks.ReentrantLock()
    private var generation = 0L

    private fun dispose() {
        generation++
        legacyImported = false
        if (session != 0L) detach(session)
        session = 0L
        stopNode()
        if (core != 0L) {
            cancelInspections(core)
            refreshLock.lock()
            try { stop(core) } finally { refreshLock.unlock() }
        }
        core = 0L
        online = true
        coreOnline = true
        upstream = null
        lastPath = null
        document?.fill(0)
        document = null
    }

    @Synchronized fun release() {
        held = false
        if (session == 0L) dispose()
    }

    // A held core serves the app after VPN teardown. Remove its dial and
    // DNS callbacks too. Never leave a stopped generation in a live policy.
    private fun detachNode() {
        stopNode()
        if (configuredNode == 0L || core == 0L) return
        val doc = document
        if (doc == null || !configure(doc, mode)) dispose()
    }

    @Synchronized fun close() {
        if (session != 0L) detach(session)
        session = 0L
        if (!held) dispose() else {
            detachNode()
            network(true)
        }
    }

    @Synchronized fun policies(raw: ByteArray): Boolean {
        val json = JSONObject(raw.decodeToString())
        val next = json.keys().asSequence().associateWith { json.getString(it) }
        val old = policies
        policies = next
        if (core != 0L && !hook(core,next.isNotEmpty())) {
            policies = old
            return false
        }
        return true
    }

    // Downloads now, whatever the subscription's age and backoff. The core applies it only if usable.
    fun refresh(id: String): Boolean {
        val request = JSONObject().put("op", "refreshSources").put("ids", JSONArray().put(id))
            .toString().encodeToByteArray()
        val borrowed: Long
        val serial: Long
        synchronized(this) {
            if (core == 0L || !refreshLock.tryLock()) return false
            borrowed = core
            serial = generation
        }
        val reply = try { control(borrowed, request) } finally { refreshLock.unlock() }
        if (reply == null) return false
        val refreshed = JSONObject(reply.decodeToString()).getJSONArray("refreshed")
        if ((0 until refreshed.length()).none { refreshed.getString(it) == id }) return false
        return synchronized(this) {
            if (generation != serial || core != borrowed) return false
            keepRenames()
            true
        }
    }

    @Synchronized fun select(group: String, name: String): Boolean {
        val groups = state()?.getJSONArray("groups") ?: return false
        val entry = (0 until groups.length()).asSequence().map { groups.getJSONObject(it) }
            .firstOrNull { it.getString("name") == group } ?: return false
        // The core saves the choice before it makes it (PL2-M1).
        if (choose(core, group.encodeToByteArray(), name.encodeToByteArray())) return true
        // It refuses only an automatic group, an unknown member or a choice it cannot save.
        val members = entry.getJSONArray("members")
        if (entry.getString("type") == "select" && (0 until members.length()).any { members.getJSONObject(it).getString("name") == name })
            throw SaveFailed()
        return false
    }

    @Synchronized fun mode(next: Mode): Boolean {
        val doc = document ?: return false
        if (!configure(doc,next)) return false
        mode = next
        keepRenames()
        return true
    }

    private fun state(): JSONObject? = if (core == 0L) null else status(core)?.let { JSONObject(it.decodeToString()) }

    @Synchronized fun snapshot(): ByteArray? {
        val raw = state() ?: return null
        val result = JSONObject()
        val other = JSONArray()
        val groups = raw.getJSONArray("groups")
        for (i in 0 until groups.length()) {
            val g = groups.getJSONObject(i)
            val members = g.getJSONArray("members")
            val all = JSONArray()
            for (j in 0 until members.length()) all.put(members.getJSONObject(j).getString("name"))
            val item = JSONObject().put("name",g.getString("name")).put("type",g.getString("type"))
                .put("now",g.getString("selected")).put("all",all)
            when (g.getString("name")) {
                SELECT -> result.put("select",item)
                AUTO -> result.put("auto",g.getString("selected"))
                else -> other.put(item)
            }
        }
        val subscriptions = JSONArray()
        val members = result.optJSONObject("select")?.optJSONArray("all")
        // Each subscription's state as the core keeps it: error "download" or "parse" until it updates.
        val sources = control(core, """{"op":"sources"}""".encodeToByteArray())
            ?.let { JSONObject(it.decodeToString()).optJSONArray("subscriptions") }
        for (i in 0 until (sources?.length() ?: 0)) {
            val src = sources!!.getJSONObject(i)
            val id = src.getString("id")
            val count = (0 until (members?.length() ?: 0)).count { members!!.getString(it).endsWith(" · $id") }
            val usage = src.optJSONObject("usage")
            subscriptions.put(JSONObject().put("id", id).put("name", src.optString("name"))
                .put("nodes", count).put("updatedAt", src.optLong("updatedAt")).apply {
                    if (!src.isNull("error")) put("error", src.getString("error"))
                    if (usage != null) for (k in listOf("used", "total", "expire")) if (!usage.isNull(k)) put(k, usage.getLong(k))
                })
        }
        result.put("subscriptions", subscriptions)
        return result.put("groups",other).toString().encodeToByteArray()
    }

    @Synchronized fun sessionActive(): Boolean {
        if (session == 0L || !active(session)) return false
        followZone()
        return true
    }

    private val sampleRequest = """{"op":"trafficSample","group":"$SELECT","auto":"$AUTO"}""".encodeToByteArray()

    // The core counts by local day whether or not the VPN is on: the overview asks it while off too.
    @Synchronized fun today(): Today? {
        if (core == 0L) return null
        followZone()
        val raw = JSONObject((control(core, sampleRequest) ?: return null).decodeToString())
        return Today(raw.getLong("today"), raw.getLong("todayDirect"))
    }

    // The notification does not need node lists, subscription status or past days.
    @Synchronized fun stats(): Traffic {
        val raw = JSONObject(checkNotNull(control(core, sampleRequest)).decodeToString())
        val exit = if (mode == Mode.DIRECT) DIRECT else raw.getString("selected")
        val label = when (exit) {
            DIRECT -> "直连"
            AUTO -> raw.getString("auto")
            else -> exit
        }
        return Traffic(raw.getLong("up"), raw.getLong("down"), raw.getLong("today"), raw.getLong("todayDirect"), label, mode)
    }
}
