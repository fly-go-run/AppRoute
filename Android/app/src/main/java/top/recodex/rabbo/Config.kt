package top.recodex.rabbo

import androidx.activity.compose.BackHandler
import android.content.res.Resources
import androidx.annotation.PluralsRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** One fact per line, the value trailing. */
@Composable
private fun Fact(name: String, value: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(name, Modifier.weight(1f))
        Text(value, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
internal fun ImportDialog(summary: Summary, changes: ImportChanges, replacing: Boolean, confirm: () -> Unit, dismiss: () -> Unit) {
    // Nodes join the configuration (replacing only nodes imported the same way); a configuration file replaces it.
    val verb = stringResource(if (replacing && summary.config) R.string.replace_action else R.string.import_action)
    val title = when {
        !summary.config -> pluralStringResource(R.plurals.import_nodes_title, summary.nodes, summary.nodes)
        replacing -> stringResource(R.string.replace_configuration_title)
        else -> stringResource(R.string.import_configuration_title)
    }
    val plain = !summary.recovery && !summary.config && summary.reasons.isEmpty() && summary.replaced == 0
    Dialog(title, dismiss,
        text = if (plain) null else { {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (summary.recovery) {
                    Text(stringResource(R.string.import_recovery))
                }
                if (summary.config) {
                    if (summary.secrets) {
                        Text(stringResource(R.string.import_overwrites))
                        // A subscription's nodes are known only once it is downloaded.
                        if (summary.nodes > 0) Fact(stringResource(R.string.nodes), stringResource(R.string.count_items, summary.nodes))
                        if (summary.subscriptions > 0) Fact(stringResource(R.string.subscriptions), stringResource(R.string.count_items, summary.subscriptions))
                    } else Fact(stringResource(R.string.nodes_and_addresses), stringResource(R.string.not_included))
                    if (summary.groups > 0) Fact(stringResource(R.string.groups), stringResource(R.string.count_items, summary.groups))
                    changes.policyChange?.let {
                        Fact(stringResource(R.string.app_policies), if (it.from != it.to) stringResource(R.string.policies_count_change, it.from, it.to)
                            else stringResource(R.string.policies_changed, it.changed))
                    }
                    changes.modeChange?.let { (from, to) ->
                        Fact(stringResource(R.string.outbound_mode), "${stringResource(from.label)} → ${stringResource(to.label)}")
                    }
                } else {
                    if (summary.replaced > 0) Text(pluralStringResource(R.plurals.import_replaces_nodes, summary.replaced, summary.replaced))
                    if (summary.reasons.isNotEmpty()) {
                        Text(stringResource(R.string.skipped, summary.skipped))
                        summary.reasons.forEach { (reason, count) ->
                            Text(stringResource(reason, count), style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        } },
        confirm = { TextButton(onClick = confirm) { Text(verb) } },
        cancel = { TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) } })
}

@Composable
internal fun PasswordDialog(wrong: Boolean, busy: Boolean, unlock: (String) -> Unit, edited: () -> Unit, cancel: () -> Unit) {
    var password by remember { mutableStateOf("") }
    val submit = { if (password.isNotEmpty() && !busy) unlock(password) }
    Dialog(stringResource(R.string.enter_password), cancel,
        text = {
            OutlinedTextField(password, { password = it; edited() }, singleLine = true, shape = FieldShape,
                visualTransformation = PasswordVisualTransformation(), isError = wrong,
                supportingText = if (wrong) { { Text(stringResource(R.string.wrong_password)) } } else null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { submit() }))
        },
        confirm = { TextButton(onClick = submit, enabled = password.isNotEmpty() && !busy) { Text(stringResource(R.string.open)) } },
        cancel = { TextButton(onClick = cancel) { Text(stringResource(R.string.cancel)) } })
}

/** Like the Mac's export panel: with nodes and addresses the file is encrypted, so it asks for a password twice. */
@Composable
internal fun ExportDialog(vm: HomeViewModel, close: () -> Unit) {
    var secrets by rememberSaveable { mutableStateOf(true) }
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<Int?>(null) }
    val submit = {
        problem = vm.export(if (secrets) password else null, confirmation) { close() }
    }
    val dismiss = { if (!vm.exporting) close() }
    Dialog(stringResource(R.string.export_configuration), dismiss,
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth().clickable(!vm.exporting, role = Role.Switch) { secrets = !secrets; problem = null },
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.export_include_nodes), Modifier.weight(1f))
                    Toggle(secrets, null, enabled = !vm.exporting)
                }
                if (secrets) {
                    OutlinedTextField(password, { password = it; problem = null }, singleLine = true, label = { Text(stringResource(R.string.password)) }, shape = FieldShape,
                        enabled = !vm.exporting, visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next))
                    OutlinedTextField(confirmation, { confirmation = it; problem = null }, singleLine = true, shape = FieldShape,
                        label = { Text(stringResource(R.string.confirm_password)) }, enabled = !vm.exporting, isError = problem != null,
                        visualTransformation = PasswordVisualTransformation(),
                        supportingText = { Text(stringResource(problem ?: R.string.export_password_hint)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { submit() }))
                }
            }
        },
        confirm = {
            TextButton(onClick = submit, enabled = !vm.exporting) {
                if (vm.exporting) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp) else Text(stringResource(R.string.export_more))
            }
        },
        cancel = { TextButton(onClick = dismiss, enabled = !vm.exporting) { Text(stringResource(R.string.cancel)) } })
}

/** A row whose ⋮ opens a menu of actions; the row's state is the trailing word. */
@Composable
private fun MenuRow(name: String, value: String, enabled: Boolean, options: List<Pair<String, String>>, choose: (String) -> Unit) {
    val colors = MaterialTheme.colorScheme
    var menu by remember { mutableStateOf(false) }
    Box {
        Row(Modifier.fillMaxWidth().clickable(enabled, role = Role.DropdownList) { menu = true }
            .heightIn(min = RowHeight).padding(start = CardInset, end = 12.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Text(name, Modifier.weight(1f), style = CardTitleStyle, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(value, Modifier.padding(start = 12.dp).widthIn(max = 180.dp), style = MaterialTheme.typography.bodyLarge,
                color = colors.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Icon(painterResource(R.drawable.more), null, Modifier.padding(start = 4.dp).size(20.dp), tint = colors.onSurfaceVariant)
        }
        Box(Modifier.align(Alignment.BottomEnd)) {
            DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill,
                border = raisedBorder) {
                for ((key, label) in options) DropdownMenuItem(
                    text = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    onClick = { menu = false; choose(key) })
            }
        }
    }
}

/** Opened from the overview's 订阅 card: one card per subscription, its name and standing, then the facts its server reports.
 *  Its ⋮ has the same 更新 / 编辑… / 删除… as the subscription's card on the 节点 page. */
@Composable
internal fun SubscriptionsPage(vm: HomeViewModel, bottom: Dp, imports: Imports, back: () -> Unit) {
    BackHandler(onBack = back)
    val texts = texts()
    val subs = vm.snapshot?.subscriptions.orEmpty()
    var removing by remember { mutableStateOf<Subscription?>(null) }
    val now = System.currentTimeMillis()
    Screen(stringResource(R.string.subscriptions), bottom, back = back) {
        items(subs, key = { it.id }) { s ->
            Panel {
                MenuRow(s.name, texts.standing(s, now) ?: texts.getQuantityString(R.plurals.node_count, s.nodes, s.nodes), !vm.busy && !vm.editing,
                    listOf("refresh" to stringResource(R.string.update), "edit" to stringResource(R.string.edit_more), "remove" to stringResource(R.string.delete_more))) {
                    when (it) {
                        "refresh" -> vm.refreshSubscription(s.id)
                        "edit" -> imports.editSubscription(s.id)
                        else -> removing = s
                    }
                }
                s.usage()?.let { CardRow(stringResource(R.string.data_usage), it) }
                if (s.expire > 0) CardRow(stringResource(R.string.expires),
                    texts.date(java.time.Instant.ofEpochSecond(s.expire).atZone(java.time.ZoneId.systemDefault()).toLocalDate()))
                CardRow(stringResource(R.string.last_updated), if (s.updatedAt > 0) texts.age(now - s.updatedAt) else stringResource(R.string.never_updated))
            }
        }
        item("add") {
            Box(Modifier.padding(top = CardGap)) { PillButton(stringResource(R.string.add_subscription_more), !vm.busy) { imports.subscribe() } }
        }
    }
    removing?.let { s -> RemoveSubscriptionDialog(vm, s.id, s.name, s.nodes) { removing = null } }
}

/** The one word a subscription's row says instead of its node count, as on the Mac (App/Logic/Subscriptions.swift): expired
 *  wins over used up, which wins over a failed update, which wins over expiring within a week. */
internal fun Resources.standing(sub: Subscription, now: Long): String? {
    val left = sub.expire * 1000 - now
    return when {
        sub.expire > 0 && left <= 0 -> getString(R.string.expired)
        sub.total > 0 && sub.used >= sub.total -> getString(R.string.data_used_up)
        sub.error != null && sub.error != "duplicate-name" -> getString(if (sub.nodes > 0) R.string.standing_update_failed else R.string.no_nodes)
        sub.expire > 0 && left < 7 * DAY -> ((left + DAY - 1) / DAY).toInt().let { getQuantityString(R.plurals.expires_in_days, it, it) }
        else -> null
    }
}

/** used / total, the unit said once when both share it (12.4 / 200 GB). */
internal fun Subscription.usage(): String? {
    if (total <= 0) return null
    val base = quotaBase(total)
    val (u, unit) = bytes(used, base).split('\u00A0').let { it[0] to it[1] }
    val all = bytes(total, base)
    return if (all.endsWith("\u00A0$unit")) "$u / $all" else "${bytes(used, base)} / $all"
}

private const val DAY = 86_400_000L

private fun Resources.age(ms: Long): String {
    val s = maxOf(0L, ms / 1000)
    fun ago(@PluralsRes id: Int, count: Int) = getQuantityString(id, count, count)
    return when {
        s < 60 -> getString(R.string.just_now)
        s < 3600 -> ago(R.plurals.minutes_ago, (s / 60).toInt())
        s < 86400 -> ago(R.plurals.hours_ago, (s / 3600).toInt())
        else -> ago(R.plurals.days_ago, (s / 86400).toInt())
    }
}
