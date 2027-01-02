package top.recodex.rabbo

import android.content.Context
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal enum class Mode(val key: String) { RULE("rule"), GLOBAL("global"), DIRECT("direct") }

/** What an import would bring, as the dialog lists it. */
internal data class Summary(
    val config: Boolean, val nodes: Int, val subscriptions: Int, val groups: Int, val secrets: Boolean,
    val mode: Mode?, val skipped: Int,
    /** Why nodes were skipped, each a text with its count. */
    val reasons: List<Pair<Int, Int>>,
    /** Nodes: how many of the phone's own imported nodes they replace (subscriptions and groups stay). */
    val replaced: Int = 0,
    val recovery: Boolean = false
)

/** policies: the file's app policies (from another phone); null keeps this phone's. */
internal class Preview(val summary: Summary, val sealed: ByteArray, val policies: Map<String, Policy>?, val revision: Long)
internal class FileTooLarge : Exception()
internal class SaveFailed : Exception()
internal class NoNodes : Exception()
internal class Locked : Exception()
internal class WrongPassword : Exception()
internal class Unreadable(val newer: Boolean) : Exception()

internal const val MAX_FILE = 32 * 1024 * 1024

internal enum class Policy(val key: String) {
    FOLLOW(""), DIRECT("direct"), PROXY("proxy"), BLOCK("block")
}

internal class Settings(private val context: Context) {
    private val prefs = context.getSharedPreferences("route", Context.MODE_PRIVATE)
    private val file = AtomicFile(context.noBackupFilesDir.resolve("config.v1"))
    private val legacy = AtomicFile(context.noBackupFilesDir.resolve("nodes.v1"))
    // Read once into the core's store (PL2-M1), then deleted.
    private val selections = AtomicFile(context.noBackupFilesDir.resolve("manual-selections.v1"))
    private val modules = AtomicFile(context.noBackupFilesDir.resolve("modules.v1"))
    private val modulePurpose = "Rabbo.modules.v1".encodeToByteArray()

    fun readModules(): ModuleConfig = synchronized(imports) {
        val encrypted = try { modules.readFully() } catch (_: java.io.FileNotFoundException) {
            check(!modules.baseFile.exists())
            return@synchronized ModuleConfig()
        }
        val data = open(encrypted,modulePurpose)
        try { ModuleConfig.decode(data) } finally { data.fill(0) }
    }

    fun moduleGroups(): List<String> = synchronized(imports) {
        val doc = checkNotNull(read())
        try { ModuleConfig.groups(JSONObject(doc.decodeToString()).getJSONObject("profile")) } finally { doc.fill(0) }
    }

    fun saveModules(old: ModuleConfig, next: ModuleConfig) = synchronized(imports) {
        check(readModules() == old)
        val data = next.encode()
        val sealed = try { seal(data,modulePurpose) } finally { data.fill(0) }
        val doc = checkNotNull(read())
        try {
            if (old.port != next.port) RustTunnel.preparePortChange()
            try {
                check(Engine.hold(context, doc, mode, config = next) != Held.FAILED)
                write(sealed,modules)
            } catch (e: Exception) {
                if (old.port != next.port) RustTunnel.preparePortChange()
                check(Engine.hold(context, doc, mode, config = old) != Held.FAILED)
                throw e
            }
        } finally { doc.fill(0) }
    }

    // The 0.x subscription cache, sealed by the Keystore key. Read once into the core's (PL2-M3), then deleted.
    private val cacheDir = context.noBackupFilesDir.resolve("rust-sources.v1")
    // Device-local, never included in .rabbo exports.
    var tailnet: Boolean
        get() = prefs.getBoolean("tailnet", false)
        set(value) = prefs.edit().putBoolean("tailnet", value).apply()
    var tailnetName: String
        get() = prefs.getString("tailnetName", null) ?: "rabbo-android"
        set(value) = prefs.edit().putString("tailnetName", value).apply()

    var mode: Mode
        get() = Mode.entries.getOrNull(prefs.getInt("mode", if (prefs.getBoolean("global", false)) 1 else 0)) ?: Mode.RULE
        set(value) = prefs.edit().putInt("mode", value.ordinal).remove("global").apply()
    /** Per-app policies by package; 跟随默认 is the absence of an entry. */
    var policies: Map<String, Policy>
        get() {
            val raw = prefs.getString("policies", null)
                ?: return prefs.getStringSet("direct", null).orEmpty().associateWith { Policy.DIRECT }
            val json = JSONObject(raw)
            return json.keys().asSequence().mapNotNull { name ->
                Policy.entries.find { it.key == json.optString(name) }?.let { name to it }
            }.toMap()
        }
        set(value) = prefs.edit().putString("policies",
            JSONObject(value.filterValues { it != Policy.FOLLOW }.mapValues { it.value.key }).toString())
            .remove("direct").apply()

    /** 直连 apps never enter the VPN: the system applies it when the interface is built. */
    val direct: Set<String> get() = policies.filterValues { it == Policy.DIRECT }.keys

    /** What the core matches per flow: 代理 and 拦截. */
    fun corePolicies(): ByteArray = JSONObject(policies
        .filterValues { it == Policy.PROXY || it == Policy.BLOCK }.mapValues { it.value.key })
        .toString().encodeToByteArray()
    // Older AtomicFile implementations may have only the rollback file after a crash.
    private fun AtomicFile.present() = baseFile.exists() || java.io.File(baseFile.path + ".bak").exists()
    val hasConfig: Boolean get() = file.present() || legacy.present()
    val revision: Long get() = documentRevision.get()

    private fun key(): SecretKey {
        val provider = "AndroidKeyStore"
        val alias = "Rabbo.nodes.v1"
        val store = KeyStore.getInstance(provider).apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, provider).run {
            init(spec)
            generateKey()
        }
    }

    private fun open(sealed: ByteArray, purpose: ByteArray? = null): ByteArray {
        require(sealed.size >= 28)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed, 0, 12))
            if (purpose != null) updateAAD(purpose)
            doFinal(sealed, 12, sealed.size - 12)
        }
    }

    private fun seal(raw: ByteArray, purpose: ByteArray? = null): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        if (purpose != null) cipher.updateAAD(purpose)
        require(cipher.iv.size == 12)
        return cipher.iv + cipher.doFinal(raw)
    }

    // AtomicFile.finishWrite only logs a failed sync or rename: what is on disk is read back. The bytes carry a fresh
    // IV, so the file before never matches them.
    private fun write(sealed: ByteArray, target: AtomicFile = file) {
        val stream = target.startWrite()
        try {
            stream.write(sealed)
            target.finishWrite(stream)
        } catch (e: Exception) {
            target.failWrite(stream)
            throw e
        }
        check(target.readFully().contentEquals(sealed)) { "${target.baseFile.name} not saved" }
    }

    // The choices saved before PL2-M1, when the core did not keep them yet; null when there are none.
    private fun readSelections(): Map<String, String>? {
        if (!selections.present()) return null
        val raw = try { open(selections.readFully(), selectionPurpose) }
            catch (_: javax.crypto.AEADBadTagException) { return null }
        return try {
            val obj = JSONObject(raw.decodeToString())
            obj.keys().asSequence().associateWith { obj.getString(it) }
        } finally { raw.fill(0) }
    }

    /** Moves renamed nodes in the stored document (PL2-M1): `rename` gets it and answers the moved one, or null. Never
     * the runtime copy, which carries modules, their secrets and the mixed port. The engine calls it under its lock,
     * which every commit of a staged document holds too, so it never replaces a newer document. */
    fun saveRenamed(rename: (ByteArray) -> ByteArray?) {
        if (!file.present()) return
        val doc = open(file.readFully())
        try {
            val next = rename(doc) ?: return
            try { write(seal(next)); documentRevision.incrementAndGet() } finally { next.fill(0) }
        } finally { doc.fill(0) }
    }

    // A source's digest covers the complete secret URL, ID and rule format.
    // The ciphertext is bound to that digest so files cannot be interchanged.
    private fun cachedFile(digest: String): AtomicFile {
        require(digest.length == 64 && digest.all { it in 'a'..'f' || it in '0'..'9' })
        return AtomicFile(cacheDir.resolve(digest))
    }

    private fun sourcePurpose(digest: String) = "Rabbo.rust-sources.v1/$digest".encodeToByteArray()

    /** A 0.x cache entry and its time. Caller decodes and wipes the plaintext. One that does not authenticate under
     * the Keystore key can never be opened: none. */
    private fun readSource(digest: String): Pair<ByteArray, Long>? {
        val source = cachedFile(digest)
        val backup = java.io.File(source.baseFile.path + ".bak")
        val effective = if (backup.exists()) backup else source.baseFile
        if (effective.length() !in 28L..(8L * 1024 * 1024 + 28)) return null
        val raw = try { open(source.readFully(), sourcePurpose(digest)) } catch (_: javax.crypto.AEADBadTagException) {
            return null
        }
        return raw to source.baseFile.lastModified()
    }

    private val sourcesKey = AtomicFile(context.noBackupFilesDir.resolve("sources-key.v1"))

    /** Where the core keeps subscriptions and rule sets, and the key that seals them (PL2 D1). */
    fun sourceHome(): SourceHome = object : SourceHome {
        override val dir = context.noBackupFilesDir.resolve("rust")
        // 32 random bytes, sealed at rest by the Keystore key. The caller wipes the copy it gets. The engine asks for it
        // under its own lock, which install() and saveModules() take inside `imports`: never take `imports` here. A new
        // key counts as saved only once it is read back (write()). Without a saved one the core still runs, on a key
        // in memory (SourceKey).
        override fun key(): SourceKey = synchronized(sourcesKeyLock) {
            SourceKey.load(
                read = { if (sourcesKey.present()) sourcesKey.readFully() else null },
                decrypt = { open(it, sourcesKeyPurpose) },
                save = { write(seal(it, sourcesKeyPurpose), sourcesKey) }
            )
        }
        override val hasLegacy get() = cacheDir.exists()
        override fun legacy(digest: String) = readSource(digest)
        override fun dropLegacy() {
            if (cacheDir.exists() && !cacheDir.deleteRecursively()) android.util.Log.w("Rabbo", "0.x source cache cleanup failed")
            // The flag of the builds before this one; the cache directory is its own marker now.
            if (prefs.contains("sourcesMigrated")) prefs.edit().remove("sourcesMigrated").apply()
        }
        override fun legacySelections() = readSelections()
        override var selectionsMigrated: Boolean
            get() = prefs.getBoolean("selectionsMigrated", false)
            // On disk before the older table goes: otherwise the next start would take the document's 0.2 choice over
            // the ones the core saved.
            set(value) { check(prefs.edit().putBoolean("selectionsMigrated", value).commit()) { "selections flag not saved" } }
        override fun dropLegacySelections() = selections.delete()
        // A day that does not parse was never a count: it goes with the rest.
        override fun legacyToday() =
            prefs.getString("proxyDay", null)?.let { runCatching { java.time.LocalDate.parse(it) }.getOrNull() }
                ?.let { it to prefs.getLong("proxyBytes", 0) }
        override fun dropLegacyToday() {
            val keys = listOf("proxyDay", "proxyBytes", "trafficImported")
            if (keys.none(prefs::contains)) return
            val edit = prefs.edit()
            keys.forEach { edit.remove(it) }
            edit.apply()
        }
    }

    /** The configuration document, or null when there is none. The caller wipes it. */
    fun read(): ByteArray? {
        if (!file.present() && legacy.present()) synchronized(imports) {
            if (!file.present() && legacy.present()) migrate()
        }
        if (!file.present()) return null
        return open(file.readFully())
    }

    /** A saved profile may have no sources after its last subscription is removed. */
    fun canStart(): Boolean {
        val doc = read() ?: return false
        return try { RustTunnel.hasSources(doc) } finally { doc.fill(0) }
    }

    /** Restore even a 0.2 choice made while disconnected, before removing the original. */
    private fun migrate() {
        val raw = open(legacy.readFully())
        try {
            val doc = JSONObject((RustTunnel.manage("inspect", null, raw) ?: throw NoNodes()).decodeToString())
                .optJSONObject("document") ?: throw NoNodes()
            val choice = prefs.getString("choice", null)?.encodeToByteArray()
            val index = prefs.getInt("selection", -2)
            val encoded = checkNotNull(RustTunnel.manage("legacy", null, raw, choice, index.toString().encodeToByteArray()))
            val target = org.json.JSONTokener(encoded.decodeToString()).nextValue() as String
            if (target.isNotEmpty()) doc.put("legacyChoice", target)
            val bytes = doc.toString().encodeToByteArray()
            try { write(seal(bytes)) } finally { bytes.fill(0) }
        } finally { raw.fill(0) }
        legacy.delete()
        prefs.edit().remove("choice").remove("selection").apply()
    }

    fun readFile(uri: Uri): ByteArray =
        requireNotNull(context.contentResolver.openInputStream(uri)).use { stream ->
            val bytes = ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            while (true) {
                val n = stream.read(chunk)
                if (n < 0) break
                if (bytes.size() + n > MAX_FILE) throw FileTooLarge()
                bytes.write(chunk, 0, n)
            }
            bytes.toByteArray()
        }

    /** Reads an .rabbo file (with its password when encrypted) or nodes. Does not wipe raw. */
    fun preview(raw: ByteArray, password: String? = null): Preview {
        if (raw.size > MAX_FILE) throw FileTooLarge()
        val secret = password?.let { java.text.Normalizer.normalize(it, java.text.Normalizer.Form.NFC).encodeToByteArray() }
        // A confirmed replacement import is the recovery path for an unauthenticatable file.
        // Never treat transient Keystore, storage or lock errors as a missing document.
        val before = revision
        var recovery = false
        val current = try { read() } catch (_: javax.crypto.AEADBadTagException) {
            recovery = true
            null
        }
        val result = try {
            JSONObject((RustTunnel.manage("inspect", current, raw, secret) ?: throw NoNodes()).decodeToString())
        } finally {
            current?.fill(0)
            secret?.fill(0)
        }
        when (result.optString("error")) {
            "" -> {}
            "locked" -> throw Locked()
            "password" -> throw WrongPassword()
            "newer" -> throw Unreadable(newer = true)
            "unreadable" -> throw Unreadable(newer = false)
            else -> throw NoNodes()
        }
        val s = result.getJSONObject("summary")
        val doc = result.getJSONObject("document").toString().encodeToByteArray()
        val reasons = buildList {
            for ((field, text) in listOf("invalid" to R.string.skipped_invalid, "unsupported" to R.string.skipped_unsupported,
                "duplicates" to R.string.skipped_duplicates)) {
                val count = s.optInt(field)
                if (count > 0) add(text to count)
            }
        }
        val summary = Summary(config = s.optString("kind") == "config", nodes = s.optInt("nodes"),
            subscriptions = s.optInt("subscriptions"), groups = s.optInt("groups"), secrets = s.optBoolean("secrets"),
            mode = Mode.entries.find { it.key == s.optString("mode") }, skipped = s.optInt("skipped"), reasons = reasons,
            replaced = s.optInt("replaced"), recovery = recovery)
        val policies = result.optJSONObject("policies")?.let { p ->
            p.keys().asSequence().mapNotNull { name -> Policy.entries.find { it.key == p.optString(name) }?.let { name to it } }.toMap()
        }
        return try { Preview(summary, seal(doc), policies, before) } finally { doc.fill(0) }
    }

    fun unseal(preview: Preview): ByteArray = open(preview.sealed)

    /** The .rabbo file: encrypted with password (nodes and addresses included), without both when it is null. */
    fun export(password: String?): ByteArray {
        val current = read() ?: throw NoNodes()
        val secret = password?.let { java.text.Normalizer.normalize(it, java.text.Normalizer.Form.NFC).encodeToByteArray() }
        val all = JSONObject(policies.mapValues { it.value.key }).toString().encodeToByteArray()
        return try {
            RustTunnel.manage("export", current, mode.key.encodeToByteArray(), secret, all, BuildConfig.VERSION_NAME.encodeToByteArray())
                ?: throw IllegalStateException("export")
        } finally {
            current.fill(0)
            secret?.fill(0)
        }
    }

    fun writeFile(uri: Uri, data: ByteArray) {
        val out = context.contentResolver.openOutputStream(uri, "wt") ?: throw java.io.IOException("open")
        out.use { it.write(data) }
    }

    private companion object {
        val documentRevision = java.util.concurrent.atomic.AtomicLong()
        val imports = Any()
        val sourcesKeyLock = Any()
        val selectionPurpose = "Rabbo.manual-selections.v1".encodeToByteArray()
        val sourcesKeyPurpose = "Rabbo.sources-key.v1".encodeToByteArray()
    }

    /** Serialize writers only. The old encrypted document stays readable while
     * the engine validates or downloads. Go renames this same-directory file
     * at commit, including when deleting the last subscription. */
    fun install(doc: ByteArray, next: Mode, encrypted: ByteArray? = null, expected: Long? = null, recovery: Boolean = false): Held = synchronized(imports) {
        val pending = context.noBackupFilesDir.resolve("config.v1.pending")
        try {
            val data = encrypted ?: seal(doc)
            try {
                pending.outputStream().use { out ->
                    out.write(data)
                    out.fd.sync()
                }
            } catch (e: java.io.IOException) {
                report("stage", e)
                throw SaveFailed()
            }
            var brokenModules = false
            val config = try { readModules() } catch (e: javax.crypto.AEADBadTagException) {
                if (!recovery) throw e
                brokenModules = true
                ModuleConfig()
            }
            // saveRenamed runs under this same monitor. Reject a stale editor instead of
            // writing an old document over a subscription rename.
            synchronized(RustTunnel) {
                check(expected == null || revision == expected) { "stale document" }
                if (recovery) {
                    val old = if (file.present()) file else legacy
                    // Preserve the encrypted original only on confirmed recovery.
                    val bytes = old.readFully()
                    try {
                        open(bytes).fill(0)
                        throw IllegalStateException("document changed")
                    } catch (_: javax.crypto.AEADBadTagException) {
                        write(bytes, AtomicFile(context.noBackupFilesDir.resolve("config.unreadable")))
                    }
                }
                val savedModules = context.noBackupFilesDir.resolve("modules.unreadable")
                if (brokenModules) check(modules.baseFile.renameTo(savedModules))
                var installed = false
                try {
                    Engine.hold(context, doc, next, staged = true, config = config).also {
                        installed = it != Held.FAILED
                        if (installed) documentRevision.incrementAndGet()
                    }
                } finally {
                    if (brokenModules && !installed) check(savedModules.renameTo(modules.baseFile))
                }
            }
        } finally {
            if (pending.exists() && !pending.delete()) android.util.Log.w("Rabbo", "pending config cleanup failed")
        }
    }
}
