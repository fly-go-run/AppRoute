package top.recodex.rabbo

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import java.util.Locale
import java.util.concurrent.Executors
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import org.json.JSONArray

internal enum class Phase { OFF, STARTING, ON, STOPPING }
/** exit: a node's name, DIRECT, or "" while 自动选择 has not picked one. */
internal data class Traffic(val up: Long, val down: Long, val today: Long, val direct: Long, val exit: String, val mode: Mode)
internal data class VpnState(
    val phase: Phase = Phase.OFF, /** A string resource. */ val error: Int? = null,
    val since: Long = 0, val traffic: Traffic? = null
)

// Exception messages can include the original URI or proxy parameters.
internal fun report(operation: String, error: Exception) {
    Log.w("Rabbo", "$operation ${error.javaClass.simpleName}")
}

class TunnelService : VpnService() {
    companion object {
        internal val state = MutableStateFlow(VpnState())
        internal const val STOP = "top.recodex.rabbo.STOP"
        internal const val RECONNECT = "top.recodex.rabbo.RECONNECT"
        private const val CHANNEL = "vpn_status"
        private const val ID = 1
        // Also serializes a replacement service with the previous instance's teardown.
        private val worker = Executors.newSingleThreadExecutor()
        private val dispatcher = worker.asCoroutineDispatcher()
    }

    private val polling = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val main = Handler(Looper.getMainLooper())
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    @Volatile private var stopping = false
    private var started = false
    private var destroyed = false
    private var drained = false
    private var stopReason: Int? = null

    // Do not advertise OFF while a foreground start could still reach
    // this stopping instance. Both callbacks arrive on the main thread.
    private fun publishStopped() {
        if (destroyed && drained && state.value.phase == Phase.STOPPING) {
            state.value = VpnState(error = stopReason)
        }
    }
    private var watching = false
    private val interactive = MutableStateFlow(true)
    private val screenChanges = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            interactive.value = getSystemService(android.os.PowerManager::class.java).isInteractive
        }
    }
    private var watchingScreen = false
    private var underlying: Network? = null
    private var openingNetwork: Network? = null
    private var switched = false
    @Volatile private var lastText: String? = null
    private var language: Locale? = null
    private var lastTime = 0L
    private var lastUp = 0L
    private var lastDown = 0L

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val previous = underlying
            underlying = network
            // Registration itself reports the current network. Avoid tearing
            // down the fresh tunnel and restarting all its startup checks.
            val initial = network == openingNetwork
            openingNetwork = null
            if (previous != network) switched = !initial
        }
        // Android 10+ delivers the new link properties immediately after
        // onAvailable, then again when DNS changes on the same network.
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            if (network != underlying) return
            val changed = switched
            switched = false
            worker.execute { if (!stopping) RustTunnel.network(true, properties, changed) }
        }
        override fun onLost(network: Network) {
            if (underlying != network) return
            underlying = null
            worker.execute { if (!stopping) offline() }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP || intent == null) {
            shutdown()
            return START_NOT_STICKY
        }
        if (intent.action == RECONNECT) {
            if (started && !stopping && state.value.phase == Phase.ON) reconnect()
            return START_NOT_STICKY
        }
        if (started || stopping) return START_NOT_STICKY
        started = true
        language = resources.configuration.locales[0]
        state.value = VpnState(Phase.STARTING)
        try {
            startForeground(ID, notification(getString(R.string.connecting), ""))
        } catch (e: Exception) {
            report("foreground", e)
            shutdown(R.string.start_failed)
            return START_NOT_STICKY
        }
        worker.execute {
            try {
                val initial = connectivity.activeNetwork
                val settings = Settings(this)
                val doc = checkNotNull(settings.read())
                try {
                    if (stopping) return@execute
                    open(settings, doc)
                } finally { doc.fill(0) }
                main.post {
                    if (stopping) return@post
                    try {
                        openingNetwork = initial
                        if (connectivity.activeNetwork == null) {
                            openingNetwork = null
                            worker.execute { if (!stopping) offline() }
                        }
                        connectivity.registerDefaultNetworkCallback(callback, main)
                        watching = true
                        state.value = VpnState(Phase.ON, since = SystemClock.elapsedRealtime())
                        observeTraffic()
                    } catch (e: Exception) {
                        report("network", e)
                        shutdown(R.string.network_watch_failed)
                    }
                }
            } catch (e: Exception) {
                report("start", e)
                main.post { shutdown(if (e is SecurityException) R.string.vpn_not_allowed else R.string.start_failed) }
            }
        }
        return START_NOT_STICKY
    }

    private fun establish(settings: Settings): android.os.ParcelFileDescriptor {
        val builder = Builder().setSession("Rabbo").setMtu(1500).setBlocking(false)
            .addAddress("10.73.0.1", 32).addAddress("fd73:6170:7072::1", 128)
            .addRoute("0.0.0.0", 0).addRoute("::", 0)
            .addDnsServer(TunnelNetwork.DNS)
            // All engine dialers (including DNS and QUIC) share this UID.
            .addDisallowedApplication(packageName)
            .setMetered(false)
        for (name in settings.direct) {
            try { builder.addDisallowedApplication(name) } catch (_: android.content.pm.PackageManager.NameNotFoundException) {}
        }
        return builder.establish() ?: throw SecurityException()
    }

    private fun open(settings: Settings, doc: ByteArray, tunnel: android.os.ParcelFileDescriptor = establish(settings)) {
        tunnel.use {
            Owners.attach(applicationContext)
            check(RustTunnel.policies(settings.corePolicies()))
            check(Engine.open(this, it.fd, doc, settings.mode))
        }
    }

    /**
     * The direct-app list is fixed when the interface is built. Build the new one first, so
     * the system swaps routes without a gap, then move the engine onto it.
     */
    private fun reconnect() {
        worker.execute {
            if (stopping) return@execute
            try {
                val settings = Settings(this)
                val doc = checkNotNull(settings.read())
                try {
                    open(settings, doc, establish(settings))
                } finally { doc.fill(0) }
            } catch (e: Exception) {
                report("reconnect", e)
                main.post { shutdown(if (e is SecurityException) R.string.vpn_not_allowed else R.string.start_failed) }
            }
        }
    }

    private fun offline() = RustTunnel.network(false)

    private fun sample(): Traffic {
        val data = RustTunnel.stats()
        val now = SystemClock.elapsedRealtime()
        fun rate(total: Long, previous: Long) =
            if (lastTime == 0L || now <= lastTime || total < previous) 0L
            else (total - previous) * 1000 / (now - lastTime)
        val result = data.copy(up = rate(data.up, lastUp), down = rate(data.down, lastDown))
        lastUp = data.up
        lastDown = data.down
        lastTime = now
        return result
    }

    private fun observeTraffic() {
        // These two protected system broadcasts avoid polling PowerManager while asleep.
        registerReceiver(screenChanges, IntentFilter(Intent.ACTION_SCREEN_ON).apply {
            addAction(Intent.ACTION_SCREEN_OFF)
        })
        watchingScreen = true
        interactive.value = getSystemService(android.os.PowerManager::class.java).isInteractive
        polling.launch {
            val cadence = TrafficPolling()
            val observed = state.subscriptionCount.map { it > 0 }.distinctUntilChanged()
            observed.combine(interactive) { visible, awake -> visible to awake }.collectLatest { (visible, awake) ->
                while (!stopping) {
                    val result = withContext(dispatcher) {
                        cadence.poll(visible, awake, RustTunnel::sessionActive, ::sample)
                    }
                    if (stopping) return@collectLatest
                    if (result.inactive) {
                        Log.w("Rabbo", "native tunnel stopped while monitoring")
                        shutdown(R.string.disconnected)
                        return@collectLatest
                    }
                    result.warning?.let { report("traffic sample", it) }
                    val traffic = result.traffic
                    if (traffic == null) {
                        // A screen-off start should not leave "connecting" in the shade.
                        if (lastText == null) updateNotification(getString(R.string.connected), "")
                        delay(result.delayMs)
                        continue
                    }
                    state.value = state.value.copy(traffic = traffic)
                    // The system header names the app and the key icon says a VPN is on: the title is the exit.
                    val exit = resources.exit(traffic) ?: getString(R.string.connected)
                    val text = "↑\u00A0${rate(traffic.up)}   ↓\u00A0${rate(traffic.down)}"
                    updateNotification(exit, text)
                    delay(result.delayMs)
                }
            }
        }
    }

    private fun updateNotification(exit: String, text: String) {
        if (exit + text == lastText) return
        try {
            startForeground(ID, notification(exit, text))
            lastText = exit + text
        } catch (e: Exception) { report("notification", e) }
    }

    // Badge behavior is fixed when a channel is first registered. Keep the
    // existing channel if the user blocked it, and register once per service.
    private val statusChannel by lazy {
        val manager = getSystemService(NotificationManager::class.java)
        val previous = manager.getNotificationChannel("vpn")
        if (previous?.importance == NotificationManager.IMPORTANCE_NONE) {
            previous.id
        } else {
            val importance = minOf(previous?.importance ?: NotificationManager.IMPORTANCE_LOW,
                NotificationManager.IMPORTANCE_LOW)
            createChannel(importance)
            CHANNEL
        }
    }

    private fun createChannel(importance: Int) {
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.notification_channel), importance).apply {
                setShowBadge(false)
            })
    }

    /** A new language renames the channel, and the next sample writes the notification again. */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val before = language
        language = newConfig.locales[0]
        if (!started || stopping || before == language) return
        lastText = null
        if (statusChannel == CHANNEL) createChannel(NotificationManager.IMPORTANCE_LOW)
    }

    private fun notification(title: String, text: String): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, TunnelService::class.java).setAction(STOP), flags)
        return Notification.Builder(this, statusChannel)
            .setSmallIcon(R.drawable.route).setContentTitle(title).setContentText(text)
            .setVisibility(Notification.VISIBILITY_PRIVATE).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.stop), stop).build()).build()
    }

    // UI_HIDDEN simply means the activity left the foreground. It must
    // never reduce the background VPN's capacity.
    private var recovery: Job? = null
    @Suppress("DEPRECATION")
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (stopping) return
        val severity = when (level) {
            android.content.ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL,
            android.content.ComponentCallbacks2.TRIM_MEMORY_COMPLETE -> 2
            android.content.ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW,
            android.content.ComponentCallbacks2.TRIM_MEMORY_MODERATE -> 1
            else -> return
        }
        recovery?.cancel()
        recovery = polling.launch(dispatcher) {
            RustTunnel.memoryPressure(severity)
            val info = android.app.ActivityManager.MemoryInfo()
            val manager = getSystemService(android.app.ActivityManager::class.java)
            do {
                delay(30_000)
                manager.getMemoryInfo(info)
            } while (info.lowMemory)
            RustTunnel.memoryPressure(0)
        }
    }

    private fun shutdown(reason: Int? = null) {
        if (stopping) return
        stopping = true
        polling.cancel()
        if (watchingScreen) unregisterReceiver(screenChanges)
        if (watching) connectivity.unregisterNetworkCallback(callback)
        stopReason = reason
        state.value = VpnState(Phase.STOPPING)
        RustTunnel.stopOpening()
        worker.execute {
            try {
                RustTunnel.memoryPressure(0)
                RustTunnel.close()
            } finally {
                RustTunnel.finishedStopping()
                main.post {
                    drained = true
                    if (!destroyed) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                    publishStopped()
                }
            }
        }
    }

    // `adb shell dumpsys activity service top.recodex.rabbo/.TunnelService`: the last finished connections, newest
    // first, with the rule and chain that decided each. Destinations stay out of logcat; this is read on demand only.
    override fun dump(fd: java.io.FileDescriptor?, out: java.io.PrintWriter, args: Array<out String>?) {
        // Explicit arguments never fall through to the destination history.
        if (!args.isNullOrEmpty()) {
            if (BuildConfig.MODULE_DEVICE_TEST && args.contains("module-check")) {
                if (args.contains("start")) ModuleDeviceCheck.start(this)
                out.println("RabboCheck " + ModuleDeviceCheck.status)
                return
            }
            if (args.contains("perf")) out.println(RustTunnel.performance()?.decodeToString() ?: "unavailable")
            else out.println("Use perf for counters or omit arguments for recent connections.")
            return
        }
        val list = RustTunnel.connections()?.let { JSONArray(String(it)) } ?: JSONArray()
        val clock = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.ROOT)
        out.println("recent connections ${list.length()}")
        for (i in 0 until list.length()) {
            val c = list.getJSONObject(i)
            val chain = c.optJSONArray("chain")?.let { a -> (0 until a.length()).joinToString(" > ") { a.getString(it) } } ?: "-"
            val target = c.optString("target").ifEmpty { "-" } + c.optString("host").let { if (it.isEmpty()) "" else " [$it]" }
            val rule = c.optString("rule") + c.optString("payload").let { if (it.isEmpty()) "" else ",$it" }
            val end = c.optString("failure").let { if (it.isEmpty()) "↑${c.optLong("up")} ↓${c.optLong("down")}" else "failed $it" }
            val dns = c.optString("dns").let { if (it.isEmpty()) "" else " dns=$it" }
            val time = clock.format(java.util.Date(c.optLong("end").takeIf { it != 0L } ?: c.optLong("start")))
            val result = if (c.optLong("end") == 0L) "open" else end
            out.println("$time  $target  $rule  $chain  $result$dns")
        }
    }

    // Another VPN started (or the user turned this one off in system settings): the system took the interface back.
    override fun onRevoke() { main.post { shutdown(R.string.other_vpn) } }
    override fun onDestroy() {
        destroyed = true
        shutdown()
        publishStopped()
        super.onDestroy()
    }
}
