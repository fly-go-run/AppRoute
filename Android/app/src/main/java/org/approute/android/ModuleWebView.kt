package org.approute.android

import android.annotation.SuppressLint
import android.content.Context
import android.webkit.*
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal data class BrowserResult(val title:String, val content:String, val stored:JSONObject)
internal data class BrowserJob(val job: JSONObject, val hosts: Set<String>) {
    val key: String by lazy {
        val input = listOf(job.getString("name"),job.optString("argument"),job.getString("script"),hosts.joinToString(",")).joinToString("\u0000")
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    private suspend fun WebView.evaluate(source: String): String = suspendCancellableCoroutine { c ->
        evaluateJavascript(source) { raw ->
            if (c.isActive) try { c.resume(JSONArray("[" + raw + "]").getString(0)) }
            catch (e:Exception) { c.resumeWithException(e) }
        }
    }

    // Only a local opaque document, no JavascriptInterface, navigation or WebView network stack.
    @SuppressLint("SetJavaScriptEnabled")
    suspend fun run(context: Context, id: Int, stored: JSONObject, trigger: String): BrowserResult = withContext(Dispatchers.Main) {
        val view = WebView(context)
        try {
            view.settings.apply {
                blockNetworkLoads = true
                allowFileAccess = false
                allowContentAccess = false
                domStorageEnabled = false
                javaScriptCanOpenWindowsAutomatically = false
                javaScriptEnabled = true
            }
            withTimeout(12000) {
                val ready = CompletableDeferred<Unit>()
                view.webViewClient = object: WebViewClient() {
                    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true
                    override fun onPageFinished(view:WebView, url:String) { ready.complete(Unit) }
                    override fun onRenderProcessGone(view:WebView, detail:RenderProcessGoneDetail):Boolean {
                        ready.completeExceptionally(IllegalStateException())
                        return true
                    }
                }
                view.loadDataWithBaseURL(null,"""<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-eval'; base-uri 'none'; form-action 'none'"><body></body>""","text/html","UTF-8",null)
                ready.await()
                val runtime = context.assets.open("runtime.js").bufferedReader().use { it.readText() }
                val data = JSONObject().put("name",job.getString("name")).put("job",true).put("stored",stored)
                    .put("trigger",trigger).put("argument",job.optString("argument"))
                view.evaluate("globalThis.__input="+JSONObject.quote(data.toString())+";globalThis.__source="+JSONObject.quote(job.getString("script"))+";globalThis.__step="+runtime+";'ready'")
                var reply = ""
                var requests = 0
                repeat(250) {
                    val raw = view.evaluate("globalThis.__step("+JSONObject.quote(reply)+")")
                    require(raw.toByteArray().size <= 49152)
                    val step = JSONObject(raw)
                    val values = step.optJSONObject("values")
                    if (values != null) {
                        require(values.length() <= 64 && values.toString().toByteArray().size <= 32768)
                        val result = step.optJSONObject("result")
                        val title = result?.optString("title")?.ifEmpty { null } ?: job.optString("title")
                        val content = (step.opt("result") as? String) ?: result?.optString("content",step.optString("notice")) ?: step.optString("notice")
                        return@withTimeout BrowserResult(title.take(128),content.take(1024),values)
                    }
                    val op = step.optJSONObject("op")
                    when {
                        op?.has("delay") == true -> { delay(op.getLong("delay").coerceIn(0,2000)); reply = "{}" }
                        op != null -> {
                            require(++requests <= 4)
                            reply = withContext(Dispatchers.IO) { RustTunnel.moduleWeb(id,key,op) }
                        }
                        step.optBoolean("waiting") -> delay(40)
                        else -> require(step.optBoolean("again"))
                    }
                }
                error("Script did not finish")
            }
        } finally {
            view.stopLoading()
            view.destroy()
        }
    }
}
