package top.recodex.rabbo

import android.content.Context
import android.content.res.Resources
import org.json.JSONArray
import org.json.JSONObject

internal const val SELECT = ProxyDefaults.SELECT
internal const val AUTO = ProxyDefaults.AUTO
internal const val DIRECT = "DIRECT"

internal data class Choice(val name: String, val type: String, val now: String, val all: List<String>)
internal data class Subscription(
    val id: String, val name: String, val nodes: Int, val updatedAt: Long, val error: String?,
    val used: Long, val total: Long, val expire: Long
)

/** What the engine shows: 节点选择 and its members, the profile's groups, the subscriptions. */
internal data class Snapshot(
    val select: Choice, val auto: String, val groups: List<Choice>, val labels: Map<String, String>,
    val subscriptions: List<Subscription>
) {
    /** The nodes under 自动选择 on the home page. */
    val nodes: List<String> get() = select.all.filter { it != AUTO && it != DIRECT }
    /** Keep qualified keys for selections and edits, including same-named nodes in different files. */
    fun withSourceLabels(sources: Sources): Snapshot {
        val ids = sources.locals.mapTo(mutableSetOf()) { it.id } + sources.subscriptions.keys
        if (ids.isEmpty()) return this
        val manual = sources.manual.mapTo(mutableSetOf()) { it.name }
        val names = labels.toMutableMap()
        for (group in groups + select) for (name in group.all) {
            if (name !in manual && name.substringAfterLast(" · ", "") in ids) {
                names[name] = name.substringBeforeLast(" · ")
            }
        }
        return copy(labels = names)
    }

    /** A group or node as it is shown: 直连, a built-in group in the phone's language, a node by its source's name for it. */
    fun label(name: String, texts: Resources) = when {
        name == DIRECT -> texts.getString(R.string.direct)
        name in labels -> labels.getValue(name)
        name in nodes -> name
        else -> texts.builtInName(name)
    }

    companion object {
        private fun strings(a: JSONArray?) = List(a?.length() ?: 0) { a!!.getString(it) }
        private fun choice(o: JSONObject) =
            Choice(o.getString("name"), o.optString("type"), o.optString("now"), strings(o.optJSONArray("all")))

        fun parse(raw: ByteArray): Snapshot {
            val o = JSONObject(raw.decodeToString())
            val labels = o.optJSONObject("labels")
            val groups = o.optJSONArray("groups")
            val subs = o.optJSONArray("subscriptions")
            return Snapshot(choice(o.getJSONObject("select")), o.optString("auto"),
                List(groups?.length() ?: 0) { choice(groups!!.getJSONObject(it)) },
                labels?.keys()?.asSequence()?.associateWith { labels.getString(it) }.orEmpty(),
                List(subs?.length() ?: 0) {
                    val s = subs!!.getJSONObject(it)
                    Subscription(s.getString("id"), s.optString("name"), s.optInt("nodes"), s.optLong("updatedAt"),
                        s.optString("error").ifEmpty { null }, s.optLong("used"), s.optLong("total"), s.optLong("expire"))
                })
        }
    }
}

/** Today's bytes as the core counts them, past connections included. */
internal data class Today(val proxy: Long, val direct: Long)

internal enum class Held { OK, EMPTY, FAILED }

internal object Engine {
    /** Starts the engine on the document, or applies it. Blocking. EMPTY: no node source left, the engine stopped. */
    fun hold(context: Context, doc: ByteArray, mode: Mode, staged: Boolean = false,
             config: ModuleConfig = Settings(context).readModules()): Held {
        val runtime = config.project(doc)
        return try { RustTunnel.hold(context,runtime,mode,staged) } finally { runtime.fill(0) }
    }

    fun open(context: Context, fd: Int, doc: ByteArray, mode: Mode): Boolean {
        val runtime = Settings(context).readModules().project(doc)
        return try { RustTunnel.open(context,fd,runtime,mode) } finally { runtime.fill(0) }
    }
}
