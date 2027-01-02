package top.recodex.rabbo

/** Missing policies keep the phone's choices. An explicit empty map clears them. */
internal class ImportChanges(
    currentMode: Mode, current: Map<String, Policy>,
    importedMode: Mode?, imported: Map<String, Policy>?
) {
    val mode = importedMode ?: currentMode
    val policies = imported?.takeIf { it != current }
    val modeChange = if (mode == currentMode) null else currentMode to mode
    val policyChange = policies?.let { next ->
        PolicyChange(current.size, next.size, next.count { (name, policy) -> current[name] != policy })
    }
}

/** How many apps have a policy before and after, and how many of the new ones differ. */
internal data class PolicyChange(val from: Int, val to: Int, val changed: Int)
