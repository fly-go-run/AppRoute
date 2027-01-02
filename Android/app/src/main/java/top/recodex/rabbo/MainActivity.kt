package top.recodex.rabbo

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import android.content.Context
import androidx.annotation.StringRes
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle

internal enum class Section(@param:StringRes val title: Int, val icon: Int) {
    OVERVIEW(R.string.overview, R.drawable.nav_overview), NODES(R.string.nodes, R.drawable.nav_nodes),
    APPS(R.string.apps, R.drawable.nav_apps), CONNECTIONS(R.string.connections, R.drawable.nav_connections)
}

internal enum class Detail { SUBSCRIPTIONS, SETTINGS, MODULES, TAILNET }

internal val NavHeight = 68.dp
/** Between the navigation and the system's own bar. */
private val NavGap = 10.dp

class MainActivity : ComponentActivity() {
    private val model by lazy { ViewModelProvider(this)[HomeViewModel::class.java] }

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base)
        englishFallback(base)?.let(::applyOverrideConfiguration)
    }

    override fun onStart() {
        super.onStart()
        model.visible(true)
    }

    override fun onStop() {
        model.visible(false)
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.isNavigationBarContrastEnforced = false
        // adb shell am start -n top.recodex.rabbo/.MainActivity --es demo on|off|showcase|auto|nosub|tailnet|tailnet-login|tailnet-lock
        if (BuildConfig.DEBUG) intent.getStringExtra("demo")?.let { model.demo(it) }
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkPalette else lightPalette, typography = typography) {
                Surface(color = MaterialTheme.colorScheme.background) { Shell(model) }
            }
        }
    }

    /** Four sections under a floating navigation; the dialogs and the snackbar sit above all of them. */
    @Composable
    private fun Shell(vm: HomeViewModel) {
        val state by TunnelService.state.collectAsStateWithLifecycle()
        var section by rememberSaveable { mutableStateOf(Section.OVERVIEW) }
        var detail by rememberSaveable { mutableStateOf<Detail?>(null) }
        // "" adds, an id or name edits; null is closed.
        var subscription by rememberSaveable { mutableStateOf<String?>(null) }
        var nodeForm by rememberSaveable { mutableStateOf<String?>(null) }
        var links by rememberSaveable { mutableStateOf(false) }
        var exporting by rememberSaveable { mutableStateOf(false) }
        val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) {
            vm.saveExport(it)
        }
        LaunchedEffect(vm.exported) {
            if (vm.exported != null) saver.launch(getString(R.string.export_file_name, java.time.LocalDate.now().toString()))
        }
        val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
            if (it != null) vm.inspect(it)
        }
        fun start() {
            if (TunnelService.state.value.phase != Phase.OFF) return
            try {
                startForegroundService(Intent(this, TunnelService::class.java))
            } catch (e: Exception) {
                report("startService", e)
                vm.message = R.string.start_failed
            }
        }
        val vpn = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == Activity.RESULT_OK) start() else vm.message = R.string.vpn_not_allowed
        }
        fun prepare() {
            val consent = VpnService.prepare(this)
            if (consent == null) start() else vpn.launch(consent)
        }
        val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { prepare() }
        fun toggle() {
            when {
                state.phase == Phase.ON -> startService(Intent(this, TunnelService::class.java).setAction(TunnelService.STOP))
                Build.VERSION.SDK_INT >= 33 &&
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED ->
                    notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                else -> prepare()
            }
        }
        val imports = remember {
            Imports({ picker.launch(arrayOf("*/*")) }, { subscription = "" }, { exporting = true },
                { links = true }, { nodeForm = "" }, { nodeForm = it }, { subscription = it })
        }

        val snack = remember { SnackbarHostState() }
        LaunchedEffect(state.phase) {
            if (state.phase == Phase.STOPPING || state.phase == Phase.STARTING) vm.cancelTests()
            state.error?.let { vm.message = it }
        }
        LaunchedEffect(vm.message) {
            vm.message?.let { snack.showSnackbar(getString(it)); vm.message = null }
        }

        // Without a configuration there is only the overview, with its import buttons.
        val setup = !vm.hasConfig || vm.empty
        val shown = if (setup) Section.OVERVIEW else section
        val nav = !setup && detail == null
        BackHandler(enabled = detail == null && shown != Section.OVERVIEW) { section = Section.OVERVIEW }
        val density = LocalDensity.current
        val system = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
        // Measured, so a larger font that grows the navigation still leaves the lists room.
        var navHeight by remember { mutableStateOf(NavHeight) }
        val bottom = if (nav) system + NavGap + navHeight else system
        val pages = rememberSaveableStateHolder()
        // The section last shown: coming back to it from a detail page does not fade.
        val seen = remember { mutableStateOf(shown) }
        // In landscape the system's bars sit at the sides: nothing goes under them.
        Box(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))) {
            when (detail) {
                Detail.SUBSCRIPTIONS -> SubscriptionsPage(vm, bottom, imports) { detail = null }
                Detail.SETTINGS -> SettingsPage(vm, state, bottom, { detail = it }) { detail = null }
                Detail.TAILNET -> TailnetPage(bottom, vm.demoTailnet) { detail = Detail.SETTINGS }
                Detail.MODULES -> ModulesPage(bottom, vm.mode, vm.demoModules) { detail = Detail.SETTINGS }
                null -> pages.SaveableStateProvider(shown.name) {
                    // Fresh nodes per section: the provider would reuse the last page's, and a reused graphics layer stops
                    // drawing (the screen keeps showing the page before).
                    key(shown) {
                        val fade = remember { Animatable(if (seen.value == shown) 1f else 0f) }
                        LaunchedEffect(Unit) {
                            seen.value = shown
                            fade.animateTo(1f, tween(180))
                        }
                        Box(Modifier.fillMaxSize().graphicsLayer { alpha = fade.value }) {
                            when (shown) {
                                Section.OVERVIEW -> OverviewPage(vm, state, bottom, ::toggle, imports, { section = it }) { detail = it }
                                Section.NODES -> NodesPage(vm, state, bottom, imports)
                                Section.APPS -> AppsPage(vm, bottom)
                                Section.CONNECTIONS -> ConnectionsPage(vm, state, bottom)
                            }
                        }
                    }
                }
            }
            if (nav) {
                // The page fades out under the navigation's lower half, down to the screen's edge.
                val page = MaterialTheme.colorScheme.background
                val fade = system + NavGap + navHeight / 2
                Box(Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(fade).background(Brush.verticalGradient(
                    0f to page.copy(alpha = 0f), (navHeight / 2 / fade).coerceIn(0f, 1f) to page, 1f to page)))
                Navigation(shown, Modifier.align(Alignment.BottomCenter).padding(start = 16.dp, end = 16.dp, bottom = system + NavGap)
                    .onSizeChanged { navHeight = with(density) { it.height.toDp() } }) { section = it }
            }
            SnackbarHost(snack, Modifier.align(Alignment.BottomCenter).padding(bottom = bottom + 8.dp))
        }
        vm.preview?.let { item ->
            val changes = ImportChanges(vm.mode, vm.policies, item.summary.mode, item.policies)
            ImportDialog(item.summary, changes, vm.hasConfig, { vm.replace(item, changes) }, vm::dismiss)
        }
        if (exporting) ExportDialog(vm) { exporting = false }
        if (vm.locked != null) PasswordDialog(vm.wrongPassword, vm.busy, vm::unlock, vm::typed, vm::cancelUnlock)
        subscription?.let { id -> SubscriptionDialog(vm, id.ifEmpty { null }) { subscription = null } }
        nodeForm?.let { name -> NodeFormDialog(vm, name.ifEmpty { null }) { nodeForm = null } }
        if (links) AddLinksDialog(vm) { links = false }
    }
}
