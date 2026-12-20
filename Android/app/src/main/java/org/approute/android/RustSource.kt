package org.approute.android

import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.MessageDigest

/** Where the core keeps subscriptions, rule sets (PL2-M3), manual choices (PL2-M1) and today's traffic (PL2-M2), and
 * what the app kept before: read into the core's store, then deleted once the store holds it. Never deleted after a
 * read error or a failed import: the next start tries again. */
internal interface SourceHome {
    val dir: java.io.File
    /** The 32-byte key that seals the core's store. The caller wipes it. */
    fun key(): SourceKey
    /** Whether the 0.x cache is still there. It is its own marker: gone only once deleted. */
    val hasLegacy: Boolean
    /** A 0.x cache entry by its digest, and when it was saved; null when there is none or it can never be opened again.
     * Throws when it cannot be read now. */
    fun legacy(digest: String): Pair<ByteArray, Long>?
    /** Deletes the 0.x cache. */
    fun dropLegacy()
    /** The manual choices saved before PL2-M1 (the core keeps them in this store now), null when there are none. */
    fun legacySelections(): Map<String, String>?
    /** Set once the core saved them: the 0.2 choice the document carries is not read again. The setter throws unless
     * the flag is on disk. */
    var selectionsMigrated: Boolean
    fun dropLegacySelections()
    /** 今日代理 as the app counted it before PL2-M2: the day and its proxy bytes, null when there is none. */
    fun legacyToday(): Pair<java.time.LocalDate, Long>?
    fun dropLegacyToday()
}

/** The store's key. `saved`: read from its file, or written and read back. One held in memory only still runs the
 * core in a separate scratch store. No durable choice or subscription is replaced with that key. */
internal class SourceKey(val bytes: ByteArray, val saved: Boolean) {
    companion object {
        // AES-GCM with a 12-byte nonce and 16-byte tag wraps exactly 32 bytes.
        // A malformed envelope cannot be fixed by retrying the Keystore.
        fun load(read: () -> ByteArray?, decrypt: (ByteArray) -> ByteArray, save: (ByteArray) -> Unit): SourceKey {
            fun fresh() = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
            try {
                val sealed = read()
                if (sealed != null && sealed.size == 12 + 32 + 16) {
                    return SourceKey(decrypt(sealed), true)
                }
            } catch (_: javax.crypto.AEADBadTagException) {
                // The original wrapping key is gone.
            } catch (_: Exception) {
                // A temporary storage or Keystore error must preserve the file.
                return SourceKey(fresh(), false)
            }
            val key = fresh()
            val saved = try { save(key); true } catch (_: Exception) { false }
            return SourceKey(key, saved)
        }
    }
}

/** The 0.x cache (RustSource before PL2-M3), read into the core's own, then deleted. */
internal object LegacySources {
    // Length-prefixed fields, as the 0.x cache keyed its files.
    private fun digest(identity: List<String>): String {
        val hash = MessageDigest.getInstance("SHA-256")
        for (field in identity) {
            val raw = field.encodeToByteArray()
            hash.update(ByteBuffer.allocate(4).putInt(raw.size).array())
            hash.update(raw)
            raw.fill(0)
        }
        return hash.digest().joinToString("") { "%02x".format(it) }
    }

    /** The import request for ar_sources_import, from a core configuration that names its URLs. The caller wipes it. */
    fun collect(config: ByteArray, home: SourceHome): ByteArray {
        val c = JSONObject(config.decodeToString())
        val urls = c.optJSONObject("sourceUrls") ?: JSONObject()
        val profile = c.getJSONObject("appProfile")
        fun entry(identity: List<String>) = home.legacy(digest(identity))?.let { (raw, time) ->
            try { JSONObject().put("body", raw.decodeToString()).put("updatedAt", time) } finally { raw.fill(0) }
        }
        val subscriptions = JSONArray()
        for (id in urls.keys()) {
            val url = urls.getString(id)
            entry(listOf("subscription", id, url))?.let { subscriptions.put(it.put("id", id).put("url", url)) }
        }
        val rules = JSONArray()
        val sets = profile.optJSONArray("ruleSets")
        val sources = c.optJSONObject("ruleSources") ?: JSONObject()
        for (i in 0 until (sets?.length() ?: 0)) {
            val item = sets!!.getJSONObject(i)
            val ref = item.getString("url")
            val name = item.getString("name")
            val source = sources.optJSONArray(name) ?: continue
            if (!ref.startsWith("secret:")) continue
            val (url, format, behavior) = Triple(source.getString(0), source.getString(1), item.getString("behavior"))
            entry(listOf("rule", ref, name, url, format, behavior))?.let {
                rules.put(it.put("name", name).put("url", url).put("behavior", behavior).put("format", format))
            }
        }
        return JSONObject().put("subscriptions", subscriptions).put("ruleSets", rules).toString().encodeToByteArray()
    }
}
