package top.recodex.rabbo

import android.content.Context
import android.content.res.Configuration
import android.content.res.Resources
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import top.recodex.rabbo.NodeLinkForm.Problem
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

// What is shown, in the phone's language (docs/specs/EN1-english-interface.md). Stored names, codes and what the core gets stay
// as they are; a message waits as its resource id and becomes text only where it is shown.

/** The texts for code in a composable that is not one itself. */
@Composable
internal fun texts(): Resources {
    LocalConfiguration.current
    return LocalContext.current.resources
}

internal val Resources.chinese: Boolean get() = getString(R.string.language) == "zh"

/** English for a phone in a third language: its own plural and date rules would not fit the English texts. */
internal fun englishFallback(base: Context): Configuration? {
    val resources = base.resources
    val language = resources.getString(R.string.language)
    return if (resources.configuration.locales[0].language == language) null
    else Configuration().apply { setLocale(Locale.forLanguageTag(if (language == "zh") "zh-CN" else "en-US")) }
}

internal fun Resources.date(day: LocalDate): String =
    if (chinese) day.toString()
    else day.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(configuration.locales[0]))

@get:StringRes
internal val Mode.label: Int get() = when (this) {
    Mode.RULE -> R.string.rules
    Mode.GLOBAL -> R.string.global
    Mode.DIRECT -> R.string.direct
}

@get:StringRes
internal val Policy.label: Int get() = when (this) {
    Policy.FOLLOW -> R.string.follow_default
    Policy.DIRECT -> R.string.direct
    Policy.PROXY -> R.string.proxy
    Policy.BLOCK -> R.string.block
}

/** Names Rabbo itself writes into a configuration, in Chinese on every device: the built-in groups and the rule sets' titles
 *  (rust-core/defaults.json), and the addresses' stand-in in a rule (rust-core/src/engine.rs). Brands need no entry. */
private val builtIn = mapOf(
    SELECT to R.string.group_select, AUTO to R.string.group_auto,
    "国外 AI" to R.string.group_ai, "其他国外 AI" to R.string.group_other_ai, "国内 AI" to R.string.group_china_ai,
    "流媒体" to R.string.group_streaming, "谷歌服务" to R.string.group_google, "微软服务" to R.string.group_microsoft,
    "苹果服务" to R.string.group_apple, "香港节点" to R.string.group_hong_kong, "台湾节点" to R.string.group_taiwan,
    "日本节点" to R.string.group_japan, "新加坡节点" to R.string.group_singapore, "韩国节点" to R.string.group_korea,
    "美国节点" to R.string.group_us,
    "局域网域名" to R.string.set_private_domains, "Telegram 域名" to R.string.set_telegram_domains,
    "国外网站" to R.string.set_global_sites, "中国大陆域名" to R.string.set_china_domains,
    "局域网 IP" to R.string.set_private_ips, "Telegram IP" to R.string.set_telegram_ips, "谷歌 IP" to R.string.set_google_ips,
    "中国大陆 IP" to R.string.set_china_ips, "本地网络" to R.string.local_network,
)

private val suffixes = mapOf(" · 可回退" to R.string.group_fallback, " · 入口" to R.string.group_entry)

/** A stored group or rule set name as it is shown; one the user gave, as written. */
internal fun Resources.builtInName(name: String): String {
    for ((suffix, shown) in suffixes) if (name.endsWith(suffix)) return getString(shown, builtInName(name.removeSuffix(suffix)))
    return builtIn[name]?.let(::getString) ?: name
}

/** Where the traffic goes now, for the notification and the tile; null while 自动选择 has not picked a node. */
internal fun Resources.exit(traffic: Traffic): String? =
    if (traffic.mode == Mode.DIRECT || traffic.exit == DIRECT) getString(R.string.direct)
    else traffic.exit.ifBlank { null }?.let(::builtInName)

/** An update interval: a whole number of hours, or the seconds another device chose. */
internal fun Resources.interval(seconds: Int): String = when {
    seconds < 0 -> getString(R.string.interval_manual)
    seconds % 3600 == 0 -> getQuantityString(R.plurals.interval_hours, seconds / 3600, seconds / 3600)
    else -> getQuantityString(R.plurals.interval_seconds, seconds, seconds)
}

@StringRes
internal fun problemText(problem: Problem): Int = when (problem) {
    Problem.EMPTY -> R.string.field_empty
    Problem.FORMAT -> R.string.field_format
    Problem.PORT -> R.string.field_port
    Problem.UUID -> R.string.field_uuid
    Problem.DOMAIN -> R.string.field_domain
    Problem.PUBLIC_KEY -> R.string.field_public_key
    Problem.SHORT_ID -> R.string.field_short_id
    Problem.PIN -> R.string.field_pin
    Problem.SHORT_PASSWORD -> R.string.field_short_password
    Problem.INTEGER -> R.string.field_integer
    Problem.NAME_TAKEN -> R.string.name_taken
    Problem.NAME_RESERVED -> R.string.name_reserved
    Problem.NAME_LINE_BREAK -> R.string.name_line_break
    Problem.NAME_COMMA -> R.string.name_comma
}

/** The grey word beside a pasted row that will not be added; null for one that will. */
@get:StringRes
internal val PreviewRow.word: Int? get() = when (status) {
    "new" -> null
    "duplicate" -> R.string.row_exists
    "unsupported" -> R.string.unsupported
    "subscription" -> R.string.row_subscription
    else -> R.string.row_unreadable
}

/** A subscription edit's refusal, as the field under the address or name says it. */
@StringRes
internal fun subscriptionText(code: String): Int? = when (code) {
    "scheme" -> R.string.subscription_scheme
    "url" -> R.string.subscription_url_invalid
    "duplicate" -> R.string.subscription_exists
    "name-empty" -> R.string.field_empty
    "name-taken" -> R.string.subscription_name_taken
    "name-control" -> R.string.name_line_break
    "missing" -> R.string.subscription_missing
    else -> null
}

/** A node edit's refusal. */
@StringRes
internal fun nodeEditText(code: String): Int = NodeLinkForm.nameProblem(code)?.let(::problemText) ?: when (code) {
    "duplicate" -> R.string.row_exists
    "invalid" -> R.string.row_unreadable
    "unsupported" -> R.string.node_unsupported
    "missing" -> R.string.node_missing
    "nodes" -> R.string.nodes_nothing_to_add
    "port" -> R.string.node_port_invalid
    "server" -> R.string.node_server_invalid
    "name" -> R.string.node_name_invalid
    "referenced" -> R.string.node_referenced
    "lastSource" -> R.string.node_last_source
    "offline" -> R.string.node_offline
    "upstream" -> R.string.node_upstream
    "stale" -> R.string.node_stale
    "save" -> R.string.config_save_failed
    else -> R.string.action_failed
}

/** A card's title on the 节点 page: the sources Rabbo itself makes, or the name the user gave. */
internal fun Resources.title(section: NodeSection): String = when {
    section.kind == NodeSection.Kind.MANUAL -> getString(R.string.added_manually)
    section.kind == NodeSection.Kind.LOCAL && section.id == "android" -> getString(R.string.imported_configuration)
    section.kind == NodeSection.Kind.LOCAL && section.id == "manual-copies" -> getString(R.string.manual_copies)
    else -> section.name
}

/** The delete confirmation's message, as the Mac and iPhone say it (`NodeReferences.deletionSentences`): one sentence per kind
 *  of reference; empty when nothing breaks. Android's app policies never name a node, so no app is listed. */
internal fun Resources.sentences(references: NodeReferences): List<String> = buildList {
    val (rules, entries) = references
    if (rules.isNotEmpty()) add(getQuantityString(R.plurals.rules_point_here, rules.size, listed(rules.map { (type, payload) -> ruleLabel(type, payload) })))
    if (entries.isNotEmpty()) add(getQuantityString(R.plurals.entry_for, entries.size, listed(entries)))
}

/** A rule as the Mac's confirmation names it (`RulesDocument.Rule.matchText`). */
private fun Resources.ruleLabel(type: String, payload: String): String = when (type) {
    "MATCH", "FINAL" -> getString(R.string.other_traffic)
    "RULE-SET" -> ProxyDefaults.ruleSetTitles[payload]?.let(::builtInName) ?: payload
    "DOMAIN-SUFFIX" -> "*.$payload"
    "DOMAIN-KEYWORD" -> getString(R.string.rule_contains, payload)
    "IP-CIDR", "IP-CIDR6" -> "IP $payload"
    "PROCESS-NAME" -> getString(R.string.rule_process, payload)
    "PROCESS-PATH", "PROCESS-PATH-WILDCARD" -> getString(R.string.rule_path, payload)
    "AND", "OR", "NOT" -> "$type,$payload"
    else -> payload
}

/** `A、B、C、D 等 6 项`: a long list stays a sentence. */
private fun Resources.listed(names: List<String>): String {
    val shown = names.take(4).joinToString(getString(R.string.list_separator))
    return if (names.size > 4) getString(R.string.list_more, shown, names.size) else shown
}

internal fun Resources.moduleName(plan: ModulePlan): String = plan.name.ifEmpty { getString(R.string.module_untitled) }

internal fun Resources.moduleProblem(problem: ModulePlan.Problem): String =
    if (problem.line == null) getString(R.string.module_scripts_needed) else getString(R.string.module_line_invalid, problem.line)

/** What a module may reach and run, one line each. */
internal fun Resources.moduleScope(plan: ModulePlan): String = listOfNotNull(
    if (plan.networkHosts.isEmpty()) null else getString(R.string.scope_network, plan.networkHosts.joinToString()),
    if (plan.jobs.any { it.optBoolean("webView") }) getString(R.string.scope_web_view) else null,
    if (plan.http.isEmpty()) null else getString(R.string.scope_http, plan.http.joinToString()),
    if (plan.https.isEmpty()) null else getString(R.string.scope_https, plan.https.joinToString()),
    if (plan.jobs.isEmpty()) null else getString(R.string.scope_tasks, plan.jobs.joinToString { it.getString("name") }),
    if (plan.actions.isEmpty()) null else getQuantityString(R.plurals.module_http_actions, plan.actions.size, plan.actions.size)
).joinToString("\n")
