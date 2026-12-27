package org.approute.android

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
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
    Screen("设置", bottom, back = back) {
        item("tools") {
            Panel {
                CardRow("自定义模块", modules?.items?.count { it.enabled }?.takeIf { it > 0 }?.toString()) {
                    if (ready) open(Detail.MODULES)
                }
                CardRow("Tailscale", if (tailnet) "开启" else "关闭") { open(Detail.TAILNET) }
            }
        }
    }
}
