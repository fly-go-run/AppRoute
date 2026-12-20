package org.approute.android

import android.content.Context
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

// Only called from the system DUMP path of an explicit local device-test build.
// The temporary configuration is applied in memory. Do not print connection history or profile data.
internal object ModuleDeviceCheck {
    private val active = AtomicBoolean(false)
    @Volatile var status = "idle"
    private const val host = "www.apple.com"
    fun start(context:Context) {
        check(BuildConfig.MODULE_DEVICE_TEST)
        if (!active.compareAndSet(false,true)) return
        status = "starting"
        CoroutineScope(Dispatchers.IO).launch {
            try { verify(context) }
            catch (e:Exception) { status += " failure=" + e.javaClass.simpleName }
            finally { active.set(false) }
        }
    }

    private suspend fun verify(context:Context) {
        val settings = Settings(context)
        val stored = settings.readModules()
        val mode = settings.mode
        val doc = checkNotNull(settings.read())
        val text = """
            [Rule]
            DOMAIN,www.apple.com,DIRECT
            [AppRoute]
            network-hosts = www.apple.com
            [Script]
            check = type=generic,script-path=inline:client
            dom = type=generic,engine=webview,script-path=inline:dom
            [Script Source]
            client = ${'$'}httpClient.get('https://www.apple.com/library/test/success.html',(e,r,b)=>${'$'}done({content:e || String(r.status)+':'+b.includes('Success')}))
            dom = (async()=>{let d=new DOMParser().parseFromString('<b>DOM</b>','text/html');let r=await fetch('https://www.apple.com/library/test/success.html');${'$'}done({content:d.body.textContent+':'+r.status})})()
        """.trimIndent()
        val item = RouteModule(enabled=true, source=ModuleSource(text))
        val plan = ModulePlan(item.source)
        val before = System.currentTimeMillis()
        var applied = false
        try {
            check(mode == Mode.RULE && plan.error == null && TunnelService.state.value.phase == Phase.ON)
            val next = stored.copy(items=listOf(item)+stored.items)
            check(Engine.hold(context,doc,mode,config=next)==Held.OK)
            applied = true
            status = "active"
            RustTunnel.modulePanels(0)
            withTimeout(14000) {
                while(true) {
                    val panel = RustTunnel.modulePanels().first()
                    if (panel.optLong("updated") > 0) {
                        status += " callback=" + (panel.optString("content")=="200:true")
                        break
                    }
                    delay(150)
                }
            }
            val dom = BrowserJob(plan.jobs[1],plan.networkHosts)
            check(dom.key == RustTunnel.modulePanels()[1].getString("webKey"))
            val output = dom.run(context,1,JSONObject(),"button")
            status += " WebView=" + (output.content=="DOM:200")
            for (i in 0..60) {
                val rows=JSONArray(checkNotNull(RustTunnel.connections()).decodeToString())
                val match=(0 until rows.length()).any {
                    val row=rows.getJSONObject(it)
                    row.optLong("start") >= before && row.optString("rule")=="DOMAIN" &&
                        row.optString("payload")==host && row.optString("inbound")=="tun" &&
                        row.optString("user")!="module" && row.optLong("down")>0
                }
                if (match) {status += " TUN=true"; break}
                delay(300)
            }
        } finally {
            try {
                if (applied) {
                    check(Engine.hold(context,doc,mode,config=stored)==Held.OK)
                    status += " restored=" + (settings.readModules()==stored && TunnelService.state.value.phase==Phase.ON)
                }
            } finally { doc.fill(0) }
        }
    }
}
