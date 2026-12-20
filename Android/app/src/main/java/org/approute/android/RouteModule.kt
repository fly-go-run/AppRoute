package org.approute.android

import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.net.URI
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

internal const val MODULE_LIMIT = 256 * 1024

internal fun moduleUrl(value: String): URI? = runCatching { URI(value) }.getOrNull()?.takeIf {
    it.scheme.equals("https", true) && !it.host.isNullOrEmpty() && it.userInfo == null && it.fragment == null
}

internal fun readModule(input: InputStream): String = input.use {
    val bytes = ByteArray(MODULE_LIMIT + 1)
    var count = 0
    while (count < bytes.size) {
        val n = it.read(bytes, count, bytes.size - count)
        if (n < 0) break
        count += n
    }
    require(count in 1..MODULE_LIMIT && (0 until count).none { bytes[it] == 0.toByte() })
    bytes.decodeToString(endIndex = count, throwOnInvalidSequence = true)
}

internal fun fetchModule(address: String): String {
    val c = checkNotNull(moduleUrl(address)).toURL().openConnection() as HttpsURLConnection
    try {
        c.instanceFollowRedirects = false
        c.useCaches = false
        c.connectTimeout = 10000
        c.readTimeout = 15000
        require(c.responseCode == 200)
        return readModule(c.inputStream)
    } finally { c.disconnect() }
}

private fun JSONObject.strings(key: String): Map<String, String> =
    optJSONObject(key)?.let { o -> o.keys().asSequence().associateWith { o.getString(it) } }.orEmpty()

internal data class ModuleSource(val text: String = "", val url: String = "",
    val scripts: Map<String, String> = emptyMap(), val bindings: Map<String, String> = emptyMap(),
    val overrides: Map<String,String> = emptyMap()) {
    fun json() = JSONObject().put("text", text).put("url", url)
        .put("scripts", JSONObject(scripts)).put("bindings", JSONObject(bindings)).put("overrides",JSONObject(overrides))
    companion object {
        fun read(o: JSONObject) = ModuleSource(o.getString("text"), o.optString("url"), o.strings("scripts"), o.strings("bindings"), o.strings("overrides"))
    }
}

internal data class RouteModule(val id: String = UUID.randomUUID().toString(), val enabled: Boolean = false,
    val source: ModuleSource = ModuleSource(), val previous: ModuleSource? = null) {
    fun json() = JSONObject().put("id", id).put("enabled", enabled)
        .put("source", source.json()).put("previous", previous?.json())
    companion object {
        fun read(o: JSONObject) = RouteModule(UUID.fromString(o.getString("id")).toString(), o.getBoolean("enabled"),
            ModuleSource.read(o.getJSONObject("source")), o.optJSONObject("previous")?.let { ModuleSource.read(it) })
    }
}

internal data class ModuleRule(val line: Int, val kind: String, val value: String, val target: String, val noResolve: Boolean)

private fun pair(s: String): Pair<String, String> {
    val split = s.split('=', limit = 2)
    require(split.size == 2 && split.all { it.isNotBlank() })
    return split[0].trim() to split[1].trim()
}

// Split only outside quotes, preserving regex escapes.
private fun tokens(s: String, comma: Boolean = false): List<String> {
    val out = mutableListOf<String>()
    val word = StringBuilder()
    var quote = false
    var started = false
    var i = 0
    while (i < s.length) {
        val c = s[i++]
        when {
            c == '"' -> { quote = !quote; started = true }
            quote && c == '\\' && i < s.length && s[i] in listOf('"', '\\') -> word.append(s[i++])
            !quote && (if (comma) c == ',' else c.isWhitespace()) -> {
                if (started) out.add(word.toString())
                word.clear()
                started = false
            }
            else -> { word.append(c); started = true }
        }
    }
    require(!quote)
    if (started) out.add(word.toString())
    return out
}

private fun fields(words: List<String>, allowed: Set<String>): Map<String, String> =
    words.map(::pair).toMap().also { require(it.size == words.size && allowed.containsAll(it.keys)) }

internal class ModulePlan(private val source: ModuleSource) {
    var name = "未命名模块"
    var version = ""
    var detail = ""
    var error: String? = null
    val rules = mutableListOf<ModuleRule>()
    val addresses = linkedSetOf<String>()
    val networkHosts = linkedSetOf<String>()
    val http = linkedSetOf<String>()
    val https = linkedSetOf<String>()
    val actions = mutableListOf<JSONObject>()
    val jobs = mutableListOf<JSONObject>()
    val web get() = actions.isNotEmpty() || jobs.isNotEmpty()
    val targets get() = rules.map { it.target }.distinct().filterNot { it in listOf("DIRECT", "REJECT") }
    val scope get() = listOfNotNull(
        if (networkHosts.isEmpty()) null else "允许任务收发 HTTPS 数据  " + networkHosts.joinToString(),
        if (jobs.any { it.optBoolean("webView") }) "前台运行 WebView 脚本" else null,
        if (http.isEmpty()) null else "HTTP  " + http.joinToString(),
        if (https.isEmpty()) null else "HTTPS 调试  " + https.joinToString(),
        if (jobs.isEmpty()) null else "任务与面板  " + jobs.joinToString { it.getString("name") },
        if (actions.isEmpty()) null else "${actions.size} 条 HTTP 操作"
    ).joinToString("\n")
    private val scripts = mutableMapOf<String, String>()
    private val panels = mutableListOf<Pair<String, Map<String, String>>>()
    val defaults = linkedMapOf<String,String>()
    var argumentHelp = ""
    private val arguments = mutableMapOf<String, String>()

    init {
        var number = 0
        try {
            require(source.text.toByteArray().size <= MODULE_LIMIT)
            var section = ""
            var empty = false
            for (raw in source.text.removePrefix("\uFEFF").lineSequence()) {
                number++
                var line = raw.trim()
                require('\u0000' !in line)
                if (line.startsWith("#!")) { metadata(line.drop(2)); continue }
                if (line.isEmpty() || line.startsWith("#") || line.startsWith(";") || line.startsWith("//")) continue
                for ((key, value) in arguments) {
                    require(line.length <= 32768)
                    line = line.replace("{{{" + key + "}}}", value)
                }
                require("{{{" !in line && line.toByteArray().size <= 32768)
                if (line.startsWith("[") && line.endsWith("]")) {
                    require(!empty)
                    section = line.lowercase()
                    empty = true
                    continue
                }
                empty = false
                when (section) {
                    "[rule]" -> rule(line, number)
                    "[approute]", "[mitm]" -> hosts(line, section == "[mitm]")
                    "[script source]" -> { val (key, code) = pair(line); require(scripts.put(key, code) == null) }
                    "[script]" -> script(line)
                    "[panel]" -> {
                        val (name, options) = pair(line)
                        panels.add(name to fields(tokens(options, true), setOf("script-name","title","content","style","icon","icon-color","update-interval")))
                    }
                    else -> action(section, line)
                }
            }
            require(!empty)
            finish()
        } catch (_: Exception) { error = "第 $number 行附近的区段、格式、依赖或访问范围无效" }
    }

    private fun metadata(line: String) {
        val (key, value) = pair(line)
        when (key.lowercase()) {
            "name" -> name = value.take(80)
            "version" -> version = value.take(60)
            "desc" -> detail = value.take(300)
            "system" -> require(value.equals("android", true))
            "arguments" -> for (part in value.split(",")) {
                val kv = part.split(":", limit = 2)
                val key = kv[0].trim()
                val fallback = kv.getOrNull(1)?.trim() ?: ""
                val chosen = source.overrides[key] ?: fallback
                require(key.length in 1..64 && key !in arguments && arguments.size < 32 && chosen.toByteArray().size <= 1024)
                require("{{{" !in chosen && chosen.none(Char::isISOControl))
                defaults[key] = fallback
                arguments[key] = chosen
            }
            "author","date","icon","category","homepage","tag","update-url","author-url","icon-url" -> Unit
            "arguments-desc" -> argumentHelp = value.take(500).replace("\\n","\n")
            else -> error("metadata")
        }
    }

    private fun rule(line: String, number: Int) {
        val f = line.split(',').map { it.trim() }
        require(f.size in 3..4 && f.all { it.isNotBlank() && it.none(Char::isISOControl) } && line.length <= 4096)
        val type = f[0].uppercase()
        val v = f[1]
        when (type) {
            "DOMAIN","DOMAIN-SUFFIX" -> require(validHost(v) && v.any { it.isLetter() })
            "DOMAIN-KEYWORD" -> require(v.matches(Regex("[A-Za-z0-9_.-]{1,63}")))
            "IP-CIDR","IP-CIDR6" -> {
                val ip = v.substringBefore("/")
                val six = type == "IP-CIDR6"
                require(six == (':' in ip) && ip.matches(Regex("[a-fA-F0-9.:]+")))
                require(if (six) URI("http://[$ip]/").host != null else ip.split('.').let { parts ->
                    parts.size == 4 && parts.all { it.toInt() in 0..255 }
                })
                val max = if (six) 128 else 32
                require(v.substringAfter("/", max.toString()).toInt() in 0..max)
            }
            "DOMAIN-SET" -> require(moduleUrl(v) != null)
            "RULE-SET" -> require(moduleUrl(v) != null || v.matches(Regex("[^\\s/:]{1,64}")))
            else -> error("rule")
        }
        if (f.size == 4) require(type in setOf("IP-CIDR","IP-CIDR6","RULE-SET") && f[3].equals("no-resolve", true))
        rules.add(ModuleRule(number, type, v, f[2], f.size == 4))
    }

    private fun validHost(name: String) = name.length <= 253 && name.split(".").all { it.matches(Regex("[a-zA-Z0-9_-]{1,63}")) }

    private fun hosts(line: String, tls: Boolean) {
        val (key, raw) = pair(line)
        if (!tls && key.equals("network-hosts",true)) {
            for (value in raw.split(",")) {
                val host = value.trim().lowercase()
                require(validHost(host) && "." in host && "_" !in host && host.substringAfterLast('.').any(Char::isLetter))
                require(listOf(".internal",".local",".localhost").none { host.endsWith(it) })
                networkHosts.add(host)
                require(networkHosts.size <= 8)
            }
            return
        }
        require(key.lowercase() == if (tls) "hostname" else "http-hosts")
        for (s in raw.removePrefix("%APPEND%").split(",")) {
            val name = s.trim().lowercase()
            require(validHost(name) && '_' !in name && (!tls || name.any { it.isLetter() }))
            (if (tls) https else http).add(name)
        }
    }

    private fun script(line: String) {
        val (name, options) = pair(line)
        val f = fields(tokens(options, true), setOf("type","script-path","argument","pattern","requires-body",
            "cronexp","timeout","script-update-interval","max-size","engine"))
        require((f["engine"] ?: "auto") in setOf("auto","jsc","webview"))
        val type = f.getValue("type")
        val webView = f["engine"] == "webview"
        require(!webView || type == "generic")
        val path = f.getValue("script-path")
        val item = JSONObject().put("name", name).put("argument", f["argument"] ?: "")
        when (type) {
            "generic","cron" -> {
                require((type == "cron") == ("cronexp" in f) && "pattern" !in f && jobs.none { it.getString("name") == name })
                jobs.add(item.put("webView",webView).put("script", path).put("cron", f["cronexp"] ?: ""))
            }
            "http-request","http-response" -> {
                val body = f["requires-body"] ?: "0"
                require(body in setOf("0","1","true","false") && "cronexp" !in f)
                actions.add(item.put("action","script").put("pattern",f.getValue("pattern")).put("value",path)
                    .put("response",type == "http-response").put("body", body == "true" || body == "1"))
            }
            else -> error("script")
        }
        if (moduleUrl(path) != null) addresses.add(path) else require(path.startsWith("inline:"))
    }

    private fun action(section: String, line: String) {
        val w = tokens(line).toMutableList()
        val item = JSONObject()
        if (section in setOf("[header rewrite]", "[body rewrite]")) {
            if (w.first() in setOf("http-request","http-response")) item.put("response",w.removeAt(0) == "http-response")
            else require(section == "[header rewrite]")
        }
        item.put("pattern",w.removeAt(0))
        when (section) {
            "[url rewrite]" -> {
                require(w.size in 1..2)
                val op = w.getOrElse(1) { if (w[0].startsWith("reject")) w[0] else "header" }.lowercase()
                when (op) {
                    "reject-200","reject-dict","reject-array" -> item.put("action","local").put("argument","200")
                        .put("value", when (op) { "reject-dict" -> "{}"; "reject-array" -> "[]"; else -> "" })
                    "301","302","307","308","header","reject" -> item.put("action",op).put("value",w[0])
                    else -> error("rewrite")
                }
            }
            "[header rewrite]" -> {
                require(w[0] in setOf("header-del","header-add","header-replace") && w.size == if (w[0]=="header-del") 2 else 3)
                item.put("action",w[0]).put("argument",w[1]).put("value",w.getOrElse(2) { "" })
            }
            "[body rewrite]" -> {
                require(w.size == 2)
                item.put("action","replace").put("body",true).put("argument",w[0]).put("value",w[1])
            }
            "[map local]" -> {
                val f = fields(w, setOf("data-type","status-code","data"))
                require(f["data-type"] == "text")
                item.put("action","local").put("argument", f["status-code"] ?: "200").put("value",f.getValue("data"))
            }
            else -> error("section")
        }
        actions.add(item)
    }

    private fun finish() {
        val linked = mutableSetOf<String>()
        for ((name, f) in panels) {
            val ref = f["script-name"]
            val job = if (ref == null) {
                require("title" in f || "content" in f)
                JSONObject().put("name",name).put("script","").also { jobs.add(it) }
            } else {
                require(linked.add(ref))
                jobs.first { it.getString("name") == ref && it.optString("cron").isEmpty() }
                    .put("interval", (f["update-interval"] ?: "0").toInt().also { require(it in 0..86400) })
            }
            job.put("title", f["title"] ?: name).put("content", f["content"] ?: "")
        }
        require(web || rules.isNotEmpty())
        require(networkHosts.isEmpty() || jobs.isNotEmpty())
        require(actions.size <= 128 && jobs.size <= 32 && addresses.size <= 8 && targets.size <= 32)
        if (http.isEmpty()) {
            for (a in actions) {
                val pattern = a.getString("pattern")
                if (!pattern.startsWith("^http://")) continue
                val raw = pattern.drop(8).substringBefore('/', "")
                val host = raw.replace("\\.",".").lowercase()
                if (validHost(host) && '_' !in host && raw.lowercase() == host.replace(".","\\.")) http.add(host)
            }
        }
        require(if (actions.isEmpty()) http.isEmpty() && https.isEmpty() else http.size + https.size in 1..32)
        var bytes = 0
        val used = mutableSetOf<String>()
        fun resolve(path: String): String {
            if (path.isEmpty()) return "\$done({})"
            val code = if (path.startsWith("inline:")) {
                val key = path.drop(7)
                used.add(key)
                scripts.getValue(key)
            } else source.scripts[path] ?: run { error = "请下载并审阅脚本"; return "" }
            bytes += code.toByteArray().size
            require(bytes <= MODULE_LIMIT)
            return code
        }
        for (a in actions) if (a.getString("action") == "script") a.put("value",resolve(a.getString("value")))
        for (j in jobs) j.put("script",resolve(j.getString("script")))
        require(used == scripts.keys)
    }

    fun payload(): JSONObject = JSONObject().put("http", JSONArray(http)).put("https", JSONArray(https))
        .put("networkHosts",JSONArray(networkHosts)).put("rules", JSONArray(actions)).put("jobs", JSONArray(jobs))
}
