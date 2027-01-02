package org.approute.android

/** Missing policies keep the phone's choices. An explicit empty map clears them. */
internal class ImportChanges(
    currentMode: Mode, current: Map<String, Policy>,
    importedMode: Mode?, imported: Map<String, Policy>?
) {
    val mode = importedMode ?: currentMode
    val policies = imported?.takeIf { it != current }
    val modeChange = if (mode == currentMode) null else "${currentMode.label} → ${mode.label}"
    val policyChange = policies?.let { next ->
        if (current.size != next.size) "${current.size} 条 → ${next.size} 条"
        else {
            val changed = next.count { (name, policy) -> current[name] != policy }
            "变更 $changed 条"
        }
    }
}
