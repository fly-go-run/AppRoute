package top.recodex.rabbo

import org.json.JSONObject

/** A manual node as the core runs it: its name, protocol, and whether the form can show its link. */
internal data class ManualNode(val name: String, val type: String, val editable: Boolean)

/** An imported file's nodes (a local source of the document). */
internal data class LocalSource(val id: String, val name: String)

/** A subscription's settings as stored; of its address only the host leaves the document. */
internal data class SubscriptionSettings(val name: String, val interval: Int, val host: String = "")

/** What the 节点 page lists from the document: the manual nodes, the imported sources, each subscription's settings. */
internal data class Sources(
    val manual: List<ManualNode> = emptyList(),
    /** Names a node cannot take: the built-in targets and the groups. */
    val taken: List<String> = emptyList(),
    val locals: List<LocalSource> = emptyList(),
    val subscriptions: Map<String, SubscriptionSettings> = emptyMap(),
) {
    companion object {
        /** doc: the stored document; manual: what `manualNodes` answered for it. */
        fun parse(doc: ByteArray, manual: ByteArray?): Sources {
            val profile = JSONObject(doc.decodeToString()).getJSONObject("profile")
            val m = manual?.let { JSONObject(it.decodeToString()) }
            val nodes = m?.optJSONArray("nodes")
            val taken = m?.optJSONArray("taken")
            val locals = profile.optJSONArray("localSources")
            val subs = profile.optJSONArray("subscriptions")
            val secrets = JSONObject(doc.decodeToString()).optJSONObject("secrets")
            return Sources(
                List(nodes?.length() ?: 0) {
                    nodes!!.getJSONObject(it).let { n ->
                        ManualNode(n.getString("name"), n.optString("type"), NodeLinkForm.parse(n.optString("link")) != null)
                    }
                },
                List(taken?.length() ?: 0) { taken!!.getString(it) },
                List(locals?.length() ?: 0) { locals!!.getJSONObject(it).let { l -> LocalSource(l.getString("id"), l.optString("name")) } },
                (0 until (subs?.length() ?: 0)).associate {
                    val s = subs!!.getJSONObject(it)
                    val id = s.getString("id")
                    id to SubscriptionSettings(s.optString("name"), s.optInt("interval", ProxyDefaults.SUBSCRIPTION_INTERVAL), host(secrets?.optString(id)))
                })
        }
    }
}

/** A subscription address's host, the one part of it shown. */
private fun host(url: String?): String =
    url?.takeIf { it.isNotEmpty() }?.let { runCatching { java.net.URI(it.trim()).host }.getOrNull() }?.trim('[', ']').orEmpty()

/** One pasted line and what adding it would do; [line] is the pasted line of a row that is no node. */
internal data class PreviewRow(val name: String?, val type: String?, val status: String, val line: String? = null)

internal data class LinkPreview(val rows: List<PreviewRow>, val count: Int) {
    companion object {
        fun parse(o: JSONObject): LinkPreview? {
            if (o.has("error")) return null
            val rows = o.getJSONArray("rows")
            return LinkPreview(List(rows.length()) {
                val r = rows.getJSONObject(it)
                PreviewRow(r.optString("name").ifEmpty { null }, r.optString("type").ifEmpty { null }, r.getString("status"),
                    r.optString("line").ifEmpty { null })
            }, o.optInt("count"))
        }
    }
}

/** A protocol as the Mac labels it (`ProxyTypeLabel`). */
internal fun protocolLabel(type: String): String = when (type.lowercase()) {
    "vless" -> "VLESS"
    "vmess" -> "VMess"
    "hysteria2" -> "Hysteria 2"
    "tuic" -> "TUIC"
    "trojan" -> "Trojan"
    "ss", "shadowsocks" -> "Shadowsocks"
    "anytls" -> "AnyTLS"
    "socks5" -> "SOCKS5"
    "http" -> "HTTP"
    else -> type
}

/** The update intervals the Mac offers (`SubscriptionEdit.intervals`); -1 updates only by hand. */
internal val subscriptionIntervals = ProxyDefaults.subscriptionChoices.map { it.first }

/** What is wrong with an address before the core is asked, as a refusal code: the schemes the core accepts (`check_url` in
 *  rust-core/src/document/manual.rs), http or https. */
internal fun subscriptionAddressProblem(address: String): String? {
    val typed = address.trim()
    return if (typed.isEmpty() || typed.startsWith("https://", true) || typed.startsWith("http://", true)) null else "scheme"
}

/** One card of the 节点 page: 手动添加, a subscription or an imported file (导入的配置), with the members of 节点选择 it holds.
 *  [name] is the stored one, empty for 手动添加; `Resources.title` is what shows. */
internal data class NodeSection(val kind: Kind, val id: String, val name: String, val members: List<String>) {
    enum class Kind { MANUAL, SUBSCRIPTION, LOCAL }

    companion object {
        /** As iOS sorts them (IOSNodeSections): 手动添加, the subscriptions, the imported files; a member is a source's when its
         *  name ends in ` · <id>`, else manual. A subscription or file keeps its card with no nodes (its ⋯ has 更新 and 删除);
         *  a manual node that 节点选择 does not list still shows, so it can be edited. */
        fun make(members: List<String>, manual: List<String>, subscriptions: List<Pair<String, String>>,
                 locals: List<Pair<String, String>>): List<NodeSection> {
            val ids = (subscriptions + locals).map { it.first }.toSet()
            val bySource = HashMap<String, MutableList<String>>()
            val mine = ArrayList<String>()
            for (name in members) {
                val id = name.substringAfterLast(" · ", "").takeIf { " · " in name && it in ids && name !in manual }
                if (id != null) bySource.getOrPut(id) { ArrayList() }.add(name) else mine.add(name)
            }
            for (name in manual) if (name !in mine) mine.add(name)
            return buildList {
                if (mine.isNotEmpty()) add(NodeSection(Kind.MANUAL, "", "", mine))
                for ((id, name) in subscriptions) add(NodeSection(Kind.SUBSCRIPTION, id, name, bySource[id].orEmpty()))
                for ((id, name) in locals) add(NodeSection(Kind.LOCAL, id, name, bySource[id].orEmpty()))
            }
        }
    }
}

/** What deleting a manual node breaks, from the core's `nodeReferences`: the rules that target it and the nodes that use it as
 *  their entry. */
internal data class NodeReferences(val rules: List<Pair<String, String>>, val entries: List<String>) {
    companion object {
        fun parse(o: JSONObject): NodeReferences {
            val rules = o.optJSONArray("rules")
            val entries = o.optJSONArray("entries")
            return NodeReferences(List(rules?.length() ?: 0) { rules!!.getJSONObject(it).let { r -> r.optString("type") to r.optString("payload") } },
                List(entries?.length() ?: 0) { entries!!.getString(it) })
        }
    }
}

internal data class NodeAction(val target: String, val id: String, val action: String, val remote: Boolean) {
    fun request(): JSONObject = JSONObject().put("target", target).put("id", id).put("action", action)
}
