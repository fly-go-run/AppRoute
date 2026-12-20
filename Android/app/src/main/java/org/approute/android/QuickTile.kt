package org.approute.android

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The switch in the quick settings panel: same state and the same start path as the app. */
class QuickTile : TileService() {
    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        val listening = CoroutineScope(Job() + Dispatchers.Main.immediate)
        scope = listening
        listening.launch { TunnelService.state.collectLatest { show(it) } }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
    }

    private fun show(state: VpnState) {
        val tile = qsTile ?: return
        tile.label = "AppRoute"
        tile.state = when (state.phase) {
            Phase.ON, Phase.STARTING -> Tile.STATE_ACTIVE
            Phase.OFF, Phase.STOPPING -> Tile.STATE_INACTIVE
        }
        // Only the exit is ours to say; otherwise the system writes on/off in its own language.
        tile.subtitle = state.traffic?.takeIf { state.phase == Phase.ON }
            ?.let { if (it.mode == Mode.DIRECT) "直连" else it.exit }?.takeIf { it.isNotBlank() }
        tile.updateTile()
    }

    override fun onClick() {
        when (TunnelService.state.value.phase) {
            Phase.ON -> startService(Intent(this, TunnelService::class.java).setAction(TunnelService.STOP))
            Phase.OFF -> {
                // Nodes and the VPN consent live in the app; without them the tile opens it.
                val listening = scope
                if (listening == null || VpnService.prepare(this) != null) {
                    openApp()
                    return
                }
                listening.launch {
                    val ready = withContext(Dispatchers.IO) {
                        try { Settings(this@QuickTile).canStart() }
                        catch (e: Exception) { report("tile", e); false }
                    }
                    if (TunnelService.state.value.phase != Phase.OFF) return@launch
                    if (ready) startForegroundService(Intent(this@QuickTile, TunnelService::class.java))
                    else openApp()
                }
            }
            else -> {}
        }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
