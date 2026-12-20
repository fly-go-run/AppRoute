package org.approute.android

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
                    id to SubscriptionSettings(s.optString("name"), s.optInt("interval", 43200), host(secrets?.optString(id)))
                })
        }
    }
}

/** A subscription address's host, the one part of it shown. */
private fun host(url: String?): String =
    url?.takeIf { it.isNotEmpty() }?.let { runCatching { java.net.URI(it.trim()).host }.getOrNull() }?.trim('[', ']').orEmpty()

/** One pasted line and what adding it would do; [line] is the pasted line of a row that is no node. */
internal data class PreviewRow(val name: String?, val type: String?, val status: String, val line: String? = null) {
    /** The grey word beside a row that will not be added; null for one that will. */
    val word: String? get() = when (status) {
        "new" -> null
        "duplicate" -> "已存在"
        "unsupported" -> "不支持"
        "subscription" -> "订阅地址"
        else -> "无法解析"
    }
}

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
internal val subscriptionIntervals = listOf(21600 to "6 小时", 43200 to "12 小时", 86400 to "24 小时", -1 to "不自动更新")

/** What the address field says before the core is asked: the schemes the core accepts (`check_url` in
 *  rust-core/src/document/manual.rs), http or https, in the Mac's and iPhone's words (`SubscriptionEdit.Problem.invalidURL`). */
internal fun subscriptionAddressProblem(address: String): String? {
    val typed = address.trim()
    return if (typed.isEmpty() || typed.startsWith("https://", true) || typed.startsWith("http://", true)) null
    else "须以 http:// 或 https:// 开头"
}

/** A subscription edit's refusal, as the field under the address or name says it. */
internal fun subscriptionText(code: String): String? = when (code) {
    "url" -> "地址无效"
    "duplicate" -> "已添加此订阅"
    "name-empty" -> "不能为空"
    "name-taken" -> "已有同名订阅"
    "name-control" -> "名称不能包含换行"
    "missing" -> "找不到这个订阅"
    else -> null
}

/** A node edit's refusal that is not about its name. */
internal fun nodeEditText(code: String): String = NodeLinkForm.nameText(code) ?: when (code) {
    "duplicate" -> "已存在"
    "invalid" -> "无法解析"
    "unsupported" -> "内核不支持这个节点"
    "missing" -> "找不到这个节点"
    "nodes" -> "没有可添加的节点"
    "port" -> "端口须为 1 到 65535"
    "server" -> "请输入有效的服务器地址"
    "name" -> "名称不能为空或包含逗号、换行"
    "referenced" -> "策略组、规则或链路正在使用此节点，请先移除引用"
    "lastSource" -> "请保留至少一个节点，或在配置菜单中管理整个来源"
    "offline" -> "订阅缓存不可用，请连接后更新订阅再试"
    "upstream" -> "此节点依赖同一配置中的入口，无法单独复制"
    "stale" -> "节点已发生变化，请重新打开"
    "save" -> "无法保存配置"
    else -> "操作未完成"
}

/** One card of the 节点 page: 手动添加, a subscription or an imported file (导入的配置), with the members of 节点选择 it holds. */
internal data class NodeSection(val kind: Kind, val id: String, val title: String, val members: List<String>) {
    enum class Kind { MANUAL, SUBSCRIPTION, LOCAL }

    companion object {
        const val MANUAL_TITLE = "手动添加"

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
                if (mine.isNotEmpty()) add(NodeSection(Kind.MANUAL, "", MANUAL_TITLE, mine))
                for ((id, name) in subscriptions) add(NodeSection(Kind.SUBSCRIPTION, id, name, bySource[id].orEmpty()))
                for ((id, name) in locals) add(NodeSection(Kind.LOCAL, id, if (id == "android") "导入的配置" else name, bySource[id].orEmpty()))
            }
        }
    }
}

/** What deleting a manual node breaks, from the core's `nodeReferences`: the rules that target it and the nodes that use it as
 *  their entry. */
internal data class NodeReferences(val rules: List<Pair<String, String>>, val entries: List<String>) {
    /** The delete confirmation's message, as the Mac and iPhone say it (`NodeReferences.deletionSentences`): one sentence per kind
     *  of reference; empty when nothing breaks. Android's app policies never name a node, so no app is listed. */
    fun sentences(): List<String> = buildList {
        if (rules.isNotEmpty()) add("规则 ${listed(rules.map { (type, payload) -> ruleLabel(type, payload) })} 指向此节点，删除后配置无法生效。")
        if (entries.isNotEmpty()) add("${listed(entries)} 以此节点为入口，删除后链式代理失效。")
    }

    companion object {
        fun parse(o: JSONObject): NodeReferences {
            val rules = o.optJSONArray("rules")
            val entries = o.optJSONArray("entries")
            return NodeReferences(List(rules?.length() ?: 0) { rules!!.getJSONObject(it).let { r -> r.optString("type") to r.optString("payload") } },
                List(entries?.length() ?: 0) { entries!!.getString(it) })
        }

        /** A rule as the Mac's confirmation names it (`RulesDocument.Rule.matchText`). */
        private fun ruleLabel(type: String, payload: String): String = when (type) {
            "MATCH", "FINAL" -> "其他流量"
            "RULE-SET" -> ruleSetTitles[payload] ?: payload
            "DOMAIN-SUFFIX" -> "*.$payload"
            "DOMAIN-KEYWORD" -> "包含 $payload"
            "IP-CIDR", "IP-CIDR6" -> "IP $payload"
            "PROCESS-NAME" -> "进程 $payload"
            "PROCESS-PATH", "PROCESS-PATH-WILDCARD" -> "路径 $payload"
            "AND", "OR", "NOT" -> "$type,$payload"
            else -> payload
        }

        /** `A、B、C、D 等 6 项`: a long list stays a sentence. */
        private fun listed(names: List<String>): String {
            val shown = names.take(4).joinToString("、")
            return if (names.size > 4) "$shown 等 ${names.size} 项" else shown
        }

        /** The default profile's rule sets by the Mac's names (`DefaultProfile.ruleSetTitles`). */
        private val ruleSetTitles = mapOf(
            "geosite-private" to "局域网域名", "geosite-ai-cn" to "国内 AI", "geosite-anthropic" to "Claude", "geosite-openai" to "OpenAI",
            "geosite-gemini" to "Gemini", "geosite-ai" to "其他国外 AI", "geosite-youtube" to "YouTube", "geosite-netflix" to "Netflix",
            "geosite-disney" to "Disney+", "geosite-hbo" to "HBO", "geosite-spotify" to "Spotify", "geosite-telegram" to "Telegram 域名",
            "geosite-google" to "谷歌服务", "geosite-github" to "GitHub", "geosite-microsoft" to "微软服务", "geosite-apple" to "苹果服务",
            "geosite-global" to "国外网站", "geosite-cn" to "中国大陆域名", "geoip-private" to "局域网 IP", "geoip-telegram" to "Telegram IP",
            "geoip-google" to "谷歌 IP", "geoip-cn" to "中国大陆 IP")
    }
}

internal data class NodeAction(val target: String, val id: String, val action: String, val remote: Boolean) {
    fun request(): JSONObject = JSONObject().put("target", target).put("id", id).put("action", action)
}
