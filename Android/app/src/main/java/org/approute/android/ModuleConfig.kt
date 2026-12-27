package org.approute.android

import org.json.JSONArray
import org.json.JSONObject

internal data class ModuleConfig(val items: List<RouteModule> = emptyList(), val port: Int = 0) {
    fun encode(): ByteArray = JSONObject().put("items", JSONArray(items.map { it.json() })).put("port", port)
        .toString().encodeToByteArray().also { require(it.size <= 2 * 1024 * 1024 && items.size <= 128) }

    companion object {
        fun decode(bytes: ByteArray): ModuleConfig {
            val o = JSONObject(bytes.decodeToString())
            val a = o.getJSONArray("items")
            return ModuleConfig(List(a.length()) { RouteModule.read(a.getJSONObject(it)) }, o.getInt("port"))
        }
        private fun names(array: JSONArray?): List<String> =
            List(array?.length() ?: 0) { array!!.getJSONObject(it).getString("name") }
        fun groups(profile: JSONObject) = (listOf(SELECT, AUTO) + names(profile.optJSONArray("groups"))).distinct()
            .filter { it.isNotBlank() && ',' !in it && it.none(Char::isISOControl) && it !in setOf(DIRECT, "REJECT") }
    }

    // Only the runtime copy receives modules. Never take executable code or a port from an import.
    fun project(doc: ByteArray): ByteArray {
        val d = JSONObject(doc.decodeToString())
        d.remove("httpModules")
        val profile = d.getJSONObject("profile")
        profile.remove("mixedPort")
        if (port != 0) {
            require(port in 1024..65535)
            profile.put("mixedPort",port)
        }
        val sets = profile.optJSONArray("ruleSets") ?: JSONArray().also { profile.put("ruleSets",it) }
        val local = names(sets).toSet()
        val groups = groups(profile)
        val secrets = d.optJSONObject("secrets") ?: JSONObject().also { d.put("secrets",it) }
        val lines = mutableListOf<String>()
        val modules = JSONArray()
        var count = 0
        for (item in items.filter { it.enabled }) {
            val plan = ModulePlan(item.source)
            require(plan.error == null)
            if (plan.web) {
                require(plan.actions.isEmpty() || port != 0)
                modules.put(plan.payload())
            }
            val remote = mutableMapOf<String,String>()
            for (r in plan.rules) {
                val target = if (r.target in listOf(DIRECT, "REJECT")) r.target else {
                    (item.source.bindings[r.target] ?: r.target).also { require(it in groups) }
                }
                val kind = if (r.kind == "DOMAIN-SET") "RULE-SET" else r.kind
                val value = if (kind != "RULE-SET") r.value else if (moduleUrl(r.value) == null) {
                    r.value.also { require(it in local) }
                } else remote.getOrPut(r.kind + "," + r.value) {
                    val name = "mod-${item.id}-${r.line}"
                    require(++count <= 12 && !secrets.has(name) && name !in local)
                    secrets.put(name,r.value)
                    sets.put(JSONObject().put("name",name).put("url","secret:$name")
                        .put("format","text").put("behavior", if (r.kind == "DOMAIN-SET") "domain" else "classical").put("interval",ProxyDefaults.RULE_INTERVAL))
                    name
                }
                lines.add("$kind,$value,$target" + if (r.noResolve) ",no-resolve" else "")
            }
        }
        if (modules.length() != 0) d.put("httpModules",modules)
        if (lines.isNotEmpty()) d.put("rules", lines.joinToString("\n") + "\n" + d.getString("rules"))
        return d.toString().encodeToByteArray()
    }
}
