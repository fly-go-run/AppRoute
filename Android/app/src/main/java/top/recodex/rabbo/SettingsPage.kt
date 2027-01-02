package top.recodex.rabbo

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** What is set once, behind the overview's ⋮: the same names and values as the iPhone's 设置. */
@Composable
internal fun SettingsPage(vm: HomeViewModel, state: VpnState, bottom: Dp, open: (Detail) -> Unit, back: () -> Unit) {
    BackHandler(onBack = back)
    val context = LocalContext.current
    val modules by produceState(vm.demoModules, context) {
        if (value == null) value = withContext(Dispatchers.IO) { runCatching { Settings(context).readModules() }.getOrNull() }
    }
    val tailnet = remember(context) { Settings(context).tailnet }
    val ready = (state.phase == Phase.ON || state.phase == Phase.OFF) && !vm.busy && !vm.testing
    Screen(stringResource(R.string.settings), bottom, back = back) {
        item("tools") {
            Panel {
                CardRow(stringResource(R.string.custom_modules), modules?.items?.count { it.enabled }?.takeIf { it > 0 }?.toString()) {
                    if (ready) open(Detail.MODULES)
                }
                CardRow("Tailscale", if (tailnet) stringResource(R.string.on) else stringResource(R.string.off)) { open(Detail.TAILNET) }
            }
        }
    }
}
