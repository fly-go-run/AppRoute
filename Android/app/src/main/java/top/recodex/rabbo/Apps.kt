package top.recodex.rabbo

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.drawable.AdaptiveIconDrawable
import android.util.LruCache
import androidx.annotation.StringRes
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.activity.compose.LocalActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.Collator
import java.util.Locale

internal data class App(val name: String, val label: String)

/** Launchable apps other than Rabbo, sorted the way the phone sorts names. */
internal fun installedApps(context: Context): List<App> {
    val pm = context.packageManager
    val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val collator = Collator.getInstance(if (context.resources.chinese) Locale.CHINA else Locale.getDefault())
    return pm.queryIntentActivities(launcher, 0)
        .map { it.activityInfo.applicationInfo }
        .filter { it.packageName != context.packageName }
        .distinctBy { it.packageName }
        .map { App(it.packageName, pm.getApplicationLabel(it).toString()) }
        .sortedWith(compareBy(collator) { it.label })
}

private val icons = LruCache<String, ImageBitmap>(256)

/** An old-style icon that fills its square, where the phone gives every adaptive icon its own shape. */
private fun Bitmap.hasSquareCorners() = listOf(0 to 0, width - 1 to 0, 0 to height - 1, width - 1 to height - 1)
    .all { (x, y) -> getPixel(x, y) ushr 24 == 255 }

private fun Bitmap.cutToIconShape() {
    val shape = AdaptiveIconDrawable(null, null).apply { setBounds(0, 0, width, height) }.iconMask
    val outside = Path().apply { addRect(0f, 0f, width.toFloat(), height.toFloat(), Path.Direction.CW); op(shape, Path.Op.DIFFERENCE) }
    Canvas(this).drawPath(outside, Paint(Paint.ANTI_ALIAS_FLAG).apply { xfermode = PorterDuffXfermode(PorterDuff.Mode.CLEAR) })
}

@Composable
private fun AppIcon(name: String) {
    val context = LocalContext.current
    val size = with(androidx.compose.ui.platform.LocalDensity.current) { 36.dp.roundToPx() }
    val icon by produceState(icons.get(name), name) {
        if (value != null) return@produceState
        value = withContext(Dispatchers.IO) {
            try {
                val drawable = context.packageManager.getApplicationIcon(name)
                val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
                drawable.setBounds(0, 0, size, size)
                drawable.draw(Canvas(bitmap))
                if (drawable !is AdaptiveIconDrawable && bitmap.hasSquareCorners()) bitmap.cutToIconShape()
                bitmap.asImageBitmap().also { icons.put(name, it) }
            } catch (_: Exception) { null }
        }
    }
    Box(Modifier.size(36.dp)) { icon?.let { Image(it, null, Modifier.fillMaxSize()) } }
}

@Composable
internal fun AppsPage(vm: HomeViewModel, bottom: Dp) {
    // Leaving the section, going back or going to the background all count as leaving the page: 直连 changes apply then.
    // A rotation is not leaving.
    val activity = LocalActivity.current
    LifecycleStartEffect(vm) {
        vm.openApps()
        onStopOrDispose { if (activity?.isChangingConfigurations != true) vm.closeApps() }
    }
    var query by rememberSaveable { mutableStateOf("") }
    val apps = vm.apps
    val shown = apps.orEmpty().filter {
        query.isBlank() || it.label.contains(query.trim(), ignoreCase = true) || it.name.contains(query.trim(), ignoreCase = true)
    }
    val (set, rest) = shown.partition { it.name in vm.policies }
    Screen(stringResource(R.string.apps), bottom) {
        item("search") { Search(query) { query = it } }
        if (apps == null) item("loading") {
            Box(Modifier.fillMaxWidth().padding(top = 48.dp), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp)
            }
        }
        if (apps != null && shown.isEmpty()) item("none") {
            Text(stringResource(R.string.no_matching_apps), Modifier.fillMaxWidth().padding(top = 48.dp),
                style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        }
        card("set", R.string.apps_set, set, vm)
        card("follow", R.string.follow_default, rest, vm)
    }
}

@Composable
private fun Search(query: String, change: (String) -> Unit) {
    val colors = MaterialTheme.colorScheme
    TextField(query, change, Modifier.padding(top = CardGap).fillMaxWidth().heightIn(min = 52.dp), singleLine = true,
        placeholder = { Text(stringResource(R.string.search)) }, shape = RoundedCornerShape(CardRadius),
        leadingIcon = { Icon(painterResource(R.drawable.search), null, tint = colors.onSurfaceVariant) },
        colors = TextFieldDefaults.colors(
            focusedContainerColor = cardFill, unfocusedContainerColor = cardFill,
            focusedIndicatorColor = androidx.compose.ui.graphics.Color.Transparent,
            unfocusedIndicatorColor = androidx.compose.ui.graphics.Color.Transparent))
}

private fun LazyListScope.card(key: String, @StringRes title: Int, apps: List<App>, vm: HomeViewModel) {
    if (apps.isEmpty()) return
    item("title-$key") { PanelSlice(first = true, last = false) { CardTitle(stringResource(title)) } }
    itemsIndexed(apps, key = { _, app -> app.name }) { i, app ->
        // A changed row moves to the other card, visibly.
        Box(Modifier.animateItem()) { PanelSlice(first = false, last = i == apps.lastIndex) {
            PolicyRow(app, vm.policies[app.name] ?: Policy.FOLLOW) { vm.setPolicy(app.name, it) }
        } }
    }
}

@Composable
private fun PolicyRow(app: App, policy: Policy, choose: (Policy) -> Unit) {
    val colors = MaterialTheme.colorScheme
    var menu by remember { mutableStateOf(false) }
    Box {
        Row(Modifier.fillMaxWidth().clickable(role = Role.DropdownList) { menu = true }
            .heightIn(min = RowHeight).padding(horizontal = CardInset, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically) {
            AppIcon(app.name)
            Spacer(Modifier.width(14.dp))
            Text(app.label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge,
                maxLines = 2, overflow = TextOverflow.Ellipsis)
            // 跟随默认 is what every other row does: only an exception is written.
            if (policy != Policy.FOLLOW) Text(stringResource(policy.label), Modifier.padding(start = 12.dp),
                style = MaterialTheme.typography.bodyLarge, color = colors.onSurfaceVariant)
        }
        Box(Modifier.align(Alignment.BottomEnd)) {
            DropdownMenu(menu, { menu = false }, shape = RoundedCornerShape(16.dp), containerColor = raisedFill,
                border = raisedBorder) {
                for (option in Policy.entries) DropdownMenuItem(
                    text = { Text(stringResource(option.label)) },
                    onClick = { menu = false; if (option != policy) choose(option) },
                    leadingIcon = { RadioButton(option == policy, onClick = null) })
            }
        }
    }
}
