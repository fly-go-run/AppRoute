package top.recodex.rabbo

/**
 * 添加节点… and 编辑…: one manual node as a form, the Mac's `NodeLinkForm` (App/Logic/NodeLinkForm.swift) for Android. A manual
 * node stays one line of the document's share links; the form reads that line into fields ([parse]) and writes the fields back
 * ([link]). Nothing here talks to the core: [problems] only keeps the user from saving obvious nonsense, and the core stays the
 * authority (`replaceLink` / `addLinks` refuse what it cannot run).
 *
 * Editing loses nothing: a field the form shows is rewritten only when the edit changed it, and a parameter the form does not show
 * (`alpn`, `pcs`, `ed`, an insecure flag, ...) is carried over byte for byte. Unlike the Mac form there is no 跳过证书验证: the Rust
 * core refuses that in a link. Credentials live in [Draft] only; its toString never shows them. No Android imports, so the host
 * test (Android/tests/NodeFormHost.java) runs it on the JVM.
 */
internal object NodeLinkForm {
    enum class Kind(val key: String, val label: String) {
        VLESS("vless", "VLESS"), VMESS("vmess", "VMess"), HYSTERIA2("hysteria2", "Hysteria 2"), TUIC("tuic", "TUIC"),
        TROJAN("trojan", "Trojan"), SHADOWSOCKS("ss", "Shadowsocks"), ANYTLS("anytls", "AnyTLS")
    }

    enum class Transport(val key: String, val label: String) { TCP("tcp", "TCP"), WS("ws", "WebSocket"), XHTTP("xhttp", "XHTTP") }
    /** A null label is a word of its own, in the phone's language: 无, 原生, 自动. */
    enum class Security(val key: String, val label: String?) { NONE("none", null), TLS("tls", "TLS"), REALITY("reality", "Reality") }
    enum class Congestion(val key: String, val label: String) { CUBIC("cubic", "CUBIC"), BBR("bbr", "BBR") }
    enum class UdpRelay(val key: String, val label: String?) { NATIVE("native", null), QUIC("quic", "QUIC") }
    enum class XhttpMode(val key: String, val label: String?) {
        AUTO("", null), PACKET_UP("packet-up", "packet-up"), STREAM_UP("stream-up", "stream-up"), STREAM_ONE("stream-one", "stream-one")
    }

    /** The browser presets the core takes for `fp`. */
    val fingerprints = listOf("chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random")
    val ciphers = listOf("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305")
    const val VISION = "xtls-rprx-vision"
    val vmessCiphers = listOf("auto", "aes-128-gcm", "chacha20-poly1305")

    /** One node's fields, whatever its type; a field that does not belong to the type is ignored by [link] and [problems]. */
    data class Draft(
        val kind: Kind,
        val name: String = "",
        val host: String = "",
        /** Text, because Hysteria 2 takes a hop spec (`443,20000-30000`) whose first number is the node's port. */
        val port: String = if (kind == Kind.SHADOWSOCKS) "" else "443",
        /** The UUID (VLESS, VMess, TUIC), the auth (Hysteria 2) or the password (Trojan, Shadowsocks, AnyTLS). */
        val secret: String = "",
        val secretIsOptional: Boolean = false,
        val transport: Transport = Transport.TCP,
        val path: String = "",
        val hostHeader: String = "",
        val mode: XhttpMode = XhttpMode.AUTO,
        val security: Security = if (kind == Kind.VLESS) Security.REALITY else Security.TLS,
        val sni: String = "",
        val fingerprint: String = "chrome",
        val publicKey: String = "",
        val shortId: String = "",
        val vision: Boolean = false,
        val obfs: Boolean = false,
        val obfsPassword: String = "",
        val pin: String = "",
        val up: String = "",
        val down: String = "",
        val method: String = "aes-256-gcm",
        val cipher: String = "auto",
        /** TUIC's password, next to its UUID in [secret]. */
        val password: String = "",
        val passwordIsOptional: Boolean = false,
        val congestion: Congestion = if (kind == Kind.TUIC) Congestion.BBR else Congestion.CUBIC,
        val udpRelay: UdpRelay = UdpRelay.NATIVE,
        val zeroRtt: Boolean = false,
    ) {
        override fun toString() = "Draft(${kind.key})"

        /** Trimmed as the link is built from it; a bracketed IPv6 host without its brackets. */
        fun normalised(): Draft {
            var h = host.trim()
            if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length - 1)
            return copy(name = name.trim(), host = h, port = port.trim(),
                secret = if (kind in setOf(Kind.VLESS, Kind.VMESS, Kind.TUIC)) secret.trim() else secret,
                path = path.trim(), hostHeader = hostHeader.trim(), sni = sni.trim(),
                publicKey = publicKey.trim().replace("=", ""), shortId = shortId.trim(), up = up.trim(), down = down.trim(),
                pin = pin.trim(), obfsPassword = obfsPassword)
        }
    }

    // ---- Reading a link ----

    /** The fields of [link], or null when the form cannot show it faithfully: another protocol or form, or what the core refuses. */
    fun parse(link: String): Draft? {
        val raw = RawLink.cut(link.trim()) ?: return null
        val name = raw.fragment?.let { decode(it, false) ?: it } ?: ""
        return when (raw.scheme.lowercase()) {
            "vless" -> vless(raw, name)
            "vmess" -> vmess(raw, name)
            "hysteria2", "hy2" -> hysteria2(raw, name)
            "tuic" -> tuic(raw, name)
            "trojan" -> trojan(raw, name)
            "ss" -> shadowsocks(raw, name)
            "anytls" -> anytls(raw, name)
            else -> null
        }
    }

    private fun hostPort(raw: RawLink): Pair<String, String>? = RawLink.splitHostPort(raw.hostPart)?.takeIf { it.first.isNotEmpty() }

    private fun vless(raw: RawLink, name: String): Draft? {
        val uuid = decode(raw.userinfo, false) ?: return null
        if (uuid.isEmpty() || ':' in uuid) return null
        val (host, portText) = hostPort(raw) ?: return null
        val port = RawLink.port(portText) ?: return null
        val transport = when (raw.get("type").lowercase()) {
            "", "tcp", "raw" -> Transport.TCP
            "ws" -> Transport.WS
            "xhttp" -> Transport.XHTTP
            else -> return null
        }
        if (raw.get("headerType").lowercase() == "http") return null
        val security = when (raw.get("security").lowercase()) {
            "", "none" -> Security.NONE
            "tls" -> Security.TLS
            "reality" -> Security.REALITY
            else -> return null
        }
        val encryption = raw.get("encryption").lowercase()
        if (encryption.isNotEmpty() && encryption != "none") return null
        if (listOf("ech", "pqv", "vcn").any { raw.get(it).isNotEmpty() }) return null
        if (transport == Transport.XHTTP && "h3" in raw.get("alpn").split(',')) return null
        if (security == Security.REALITY && transport == Transport.WS) return null
        val vision = when (raw.get("flow").lowercase()) {
            "" -> false
            VISION -> if (security != Security.NONE && transport == Transport.TCP) true else return null
            else -> return null
        }
        val fp = fingerprint(raw.get("fp")) ?: return null
        val mode = when (raw.get("mode").lowercase()) {
            "", "auto" -> XhttpMode.AUTO
            "packet-up" -> XhttpMode.PACKET_UP
            "stream-up" -> XhttpMode.STREAM_UP
            "stream-one" -> XhttpMode.STREAM_ONE
            else -> return null
        }
        return Draft(Kind.VLESS, name, host, port.toString(), uuid, transport = transport, security = security, vision = vision,
            fingerprint = fp, mode = mode, path = raw.get("path"), hostHeader = raw.get("host"), sni = raw.get("sni"),
            publicKey = raw.get("pbk"), shortId = raw.get("sid"))
    }

    private fun vmess(raw: RawLink, name: String): Draft? {
        val uuid = decode(raw.userinfo, false) ?: return null
        if (uuid.isEmpty() || ':' in uuid) return null
        val (host, portText) = hostPort(raw) ?: return null
        val port = RawLink.port(portText) ?: return null
        val transport = when (raw.get("type").lowercase()) {
            "", "tcp", "raw" -> Transport.TCP
            "ws" -> Transport.WS
            else -> return null
        }
        if (raw.get("headerType").lowercase() == "http") return null
        val security = when (raw.get("security").lowercase()) {
            "", "none" -> Security.NONE
            "tls" -> Security.TLS
            else -> return null
        }
        val cipher = raw.get("encryption").lowercase().ifEmpty { "auto" }
        if (cipher !in vmessCiphers) return null
        val aid = raw.get("aid")
        if (aid.isNotEmpty() && aid.toIntOrNull() != 0) return null
        if (raw.get("packetEncoding").lowercase() !in setOf("", "none", "xudp")) return null
        if (listOf("ech", "vcn", "pbk").any { raw.get(it).isNotEmpty() }) return null
        if (transport == Transport.WS && raw.get("ed").isNotEmpty() && (raw.get("ed").toIntOrNull() ?: -1) < 0) return null
        val fp = fingerprint(raw.get("fp")) ?: return null
        return Draft(Kind.VMESS, name, host, port.toString(), uuid, transport = transport, security = security, cipher = cipher,
            fingerprint = fp, path = raw.get("path"), hostHeader = raw.get("host"), sni = raw.get("sni"))
    }

    private fun hysteria2(raw: RawLink, name: String): Draft? {
        val auth = if (raw.userinfo.isEmpty()) "" else decode(raw.userinfo, false) ?: return null
        val (host, spec) = hostPort(raw) ?: return null
        val portText = spec.ifEmpty { "443" }
        if (!portSpecIsValid(portText)) return null
        val obfs = raw.get("obfs").lowercase()
        if (obfs.isNotEmpty() && obfs != "salamander" || raw.get("ech").isNotEmpty()) return null
        val alpn = raw.get("alpn")
        if (alpn.isNotEmpty() && alpn != "h3") return null
        val up = bandwidth(raw, "up", "upmbps") ?: return null
        val down = bandwidth(raw, "down", "downmbps") ?: return null
        return Draft(Kind.HYSTERIA2, name, host, portText, auth, secretIsOptional = auth.isEmpty(),
            sni = if (raw.has("sni")) raw.get("sni") else raw.get("peer"), obfs = obfs == "salamander",
            obfsPassword = raw.get("obfs-password"), pin = if (raw.has("pinSHA256")) raw.get("pinSHA256") else raw.get("hpkp"),
            up = up, down = down)
    }

    private fun tuicName(key: String) = key.lowercase().replace('_', '-')

    private fun tuic(raw: RawLink, name: String): Draft? {
        // A userinfo without a password is TUIC v4's token, which the core does not serve.
        val colon = raw.userinfo.indexOf(':').takeIf { it >= 0 } ?: return null
        val uuid = decode(raw.userinfo.substring(0, colon), false) ?: return null
        val password = decode(raw.userinfo.substring(colon + 1), false) ?: return null
        if (!isUuid(uuid)) return null
        val (host, portText) = hostPort(raw) ?: return null
        val port = RawLink.port(portText) ?: return null
        // Two spellings of one name that disagree would be settled by chance in the core: not shown.
        val values = HashMap<String, String>()
        for (pair in raw.pairs) {
            val key = tuicName(pair.key)
            val seen = values[key]
            if (seen != null && seen != pair.value) return null
            values[key] = pair.value
        }
        fun value(n: String) = values[n] ?: ""
        fun flag(vararg names: String) = names.any { RawLink.isTrue(value(it)) }
        if (flag("udp-over-stream") || value("ech").isNotEmpty()) return null
        val congestion = when (value("congestion-control").ifEmpty { value("congestion-controller") }.lowercase()) {
            "", "cubic" -> Congestion.CUBIC
            "bbr" -> Congestion.BBR
            else -> return null
        }
        val relay = when (value("udp-relay-mode").lowercase()) {
            "", "native" -> UdpRelay.NATIVE
            "quic" -> UdpRelay.QUIC
            else -> return null
        }
        return Draft(Kind.TUIC, name, host, port.toString(), uuid, password = password, passwordIsOptional = password.isEmpty(),
            congestion = congestion, udpRelay = relay, zeroRtt = flag("reduce-rtt", "zero-rtt-handshake"), sni = value("sni"))
    }

    private fun anytls(raw: RawLink, name: String): Draft? {
        val auth = decode(raw.userinfo, false) ?: return null
        if (auth.isEmpty()) return null
        val (host, portText) = hostPort(raw) ?: return null
        val port = if (portText.isEmpty()) 443 else RawLink.port(portText) ?: return null
        val pin = raw.get("hpkp")
        if (pin.isNotEmpty() && !isPin(pin)) return null
        return Draft(Kind.ANYTLS, name, host, port.toString(), auth, sni = raw.get("sni"))
    }

    private fun trojan(raw: RawLink, name: String): Draft? {
        val password = decode(raw.userinfo, false) ?: return null
        if (password.isEmpty()) return null
        val (host, portText) = hostPort(raw) ?: return null
        val port = if (portText.isEmpty()) 443 else RawLink.port(portText) ?: return null
        if (raw.get("plugin").isNotEmpty()) return null
        val transport = when (raw.get("type").lowercase()) {
            "", "tcp", "raw", "original" -> Transport.TCP
            "ws" -> Transport.WS
            else -> return null
        }
        if (raw.get("headerType").lowercase() == "http") return null
        val security = raw.get("security").lowercase()
        if (security.isNotEmpty() && security != "tls") return null
        val encryption = raw.get("encryption").lowercase()
        if (encryption.isNotEmpty() && encryption != "none") return null
        val fp = fingerprint(raw.get("fp")) ?: return null
        return Draft(Kind.TROJAN, name, host, port.toString(), password, transport = transport, fingerprint = fp,
            path = raw.get("path"), hostHeader = raw.get("host"), sni = if (raw.has("sni")) raw.get("sni") else raw.get("peer"))
    }

    private fun shadowsocks(raw: RawLink, name: String): Draft? {
        if (raw.get("plugin").isNotEmpty() || listOf("udp-over-tcp", "udp_over_tcp", "uot").any { RawLink.isTrue(raw.get(it)) }) return null
        val (method, password, hostPart) = if (raw.legacyShadowsocks) raw.legacy() ?: return null
        else RawLink.shadowsocksUserinfo(raw.userinfo)?.let { Triple(it.first, it.second, raw.hostPart) } ?: return null
        if (method.lowercase() !in ciphers || password.isEmpty()) return null
        val (host, portText) = RawLink.splitHostPort(hostPart)?.takeIf { it.first.isNotEmpty() } ?: return null
        val port = RawLink.port(portText) ?: return null
        return Draft(Kind.SHADOWSOCKS, name, host, port.toString(), password, method = method.lowercase())
    }

    private fun fingerprint(text: String): String? {
        val value = text.lowercase()
        if (value.isEmpty()) return "chrome"
        return value.takeIf { it in fingerprints }
    }

    private fun mbps(text: String): String? {
        val value = text.trim().lowercase()
        if (value.isEmpty()) return ""
        val digits = if (value.endsWith("mbps")) value.dropLast(4).trim() else value
        return digits.takeIf { it.isNotEmpty() && it.all { c -> c in '0'..'9' } }
    }

    private fun bandwidth(raw: RawLink, name: String, alias: String): String? {
        val first = raw.get(name)
        val second = raw.get(alias)
        if (first.isNotEmpty() && second.isNotEmpty() && first != second) return null
        return mbps(first.ifEmpty { second })
    }

    // ---- Writing a link ----

    /** One group of query parameters the form owns: written from the draft when the edit changed it, carried otherwise. */
    private class Field(val keys: List<String>, val applies: (Draft) -> Boolean, val value: (Draft) -> String,
                        val emit: (Draft) -> List<Pair<String, String>>)

    private fun text(key: String, applies: (Draft) -> Boolean = { true }, value: (Draft) -> String) =
        Field(listOf(key), applies, value) { d -> value(d).let { if (it.isEmpty()) emptyList() else listOf(key to it) } }

    private fun fields(kind: Kind): List<Field> {
        val transported: (Draft) -> Boolean = { it.transport != Transport.TCP }
        val type = Field(listOf("type"), { true }, { it.transport.key }) { listOf("type" to it.transport.key) }
        val security = Field(listOf("security"), { true }, { it.security.key }) {
            if (it.security == Security.NONE) emptyList() else listOf("security" to it.security.key)
        }
        return when (kind) {
            Kind.VLESS -> {
                val secure: (Draft) -> Boolean = { it.security != Security.NONE }
                listOf(type, security,
                    Field(listOf("flow"), { it.security != Security.NONE && it.transport == Transport.TCP }, { if (it.vision) VISION else "" }) {
                        if (it.vision) listOf("flow" to VISION) else emptyList()
                    },
                    text("sni", secure) { it.sni }, text("fp", secure) { it.fingerprint },
                    text("pbk", { it.security == Security.REALITY }) { it.publicKey },
                    text("sid", { it.security == Security.REALITY }) { it.shortId },
                    text("path", transported) { it.path }, text("host", transported) { it.hostHeader },
                    Field(listOf("mode"), { it.transport == Transport.XHTTP }, { it.mode.key }) {
                        if (it.mode == XhttpMode.AUTO) emptyList() else listOf("mode" to it.mode.key)
                    })
            }
            Kind.VMESS -> {
                val tls: (Draft) -> Boolean = { it.security == Security.TLS }
                listOf(Field(listOf("encryption"), { true }, { it.cipher }) { listOf("encryption" to it.cipher) }, type, security,
                    text("sni", tls) { it.sni }, text("fp", tls) { it.fingerprint },
                    text("path", transported) { it.path }, text("host", transported) { it.hostHeader })
            }
            Kind.TUIC -> listOf(
                Field(listOf("congestion-control", "congestion-controller"), { true }, { it.congestion.key }) {
                    if (it.congestion == Congestion.CUBIC) emptyList() else listOf("congestion_control" to it.congestion.key)
                },
                Field(listOf("udp-relay-mode"), { true }, { it.udpRelay.key }) {
                    if (it.udpRelay == UdpRelay.NATIVE) emptyList() else listOf("udp_relay_mode" to it.udpRelay.key)
                },
                Field(listOf("reduce-rtt", "zero-rtt-handshake"), { true }, { if (it.zeroRtt) "1" else "0" }) {
                    if (it.zeroRtt) listOf("reduce_rtt" to "1") else emptyList()
                },
                text("sni") { it.sni })
            Kind.TROJAN -> listOf(type, text("path", transported) { it.path }, text("host", transported) { it.hostHeader },
                Field(listOf("sni", "peer"), { true }, { it.sni }) { if (it.sni.isEmpty()) emptyList() else listOf("sni" to it.sni) },
                text("fp") { it.fingerprint })
            Kind.HYSTERIA2 -> listOf(
                Field(listOf("sni", "peer"), { true }, { it.sni }) { if (it.sni.isEmpty()) emptyList() else listOf("sni" to it.sni) },
                Field(listOf("pinSHA256", "hpkp"), { true }, { it.pin }) { if (it.pin.isEmpty()) emptyList() else listOf("pinSHA256" to it.pin) },
                Field(listOf("obfs", "obfs-password"), { true }, { if (it.obfs) "1" + it.obfsPassword else "" }) {
                    if (it.obfs) listOf("obfs" to "salamander", "obfs-password" to it.obfsPassword) else emptyList()
                },
                Field(listOf("up", "upmbps"), { true }, { it.up }) { if (it.up.isEmpty()) emptyList() else listOf("up" to it.up) },
                Field(listOf("down", "downmbps"), { true }, { it.down }) { if (it.down.isEmpty()) emptyList() else listOf("down" to it.down) })
            Kind.ANYTLS -> listOf(text("sni") { it.sni })
            Kind.SHADOWSOCKS -> emptyList()
        }
    }

    /** The link for [draft]. With [original] (the link the draft was read from) everything the edit left alone stays as written. */
    fun link(draft: Draft, original: String? = null): String {
        val d = draft.normalised()
        val baseRaw = original?.let { RawLink.cut(it.trim()) }
        val baseDraft = original?.let { parse(it) }?.takeIf { it.kind == d.kind }?.normalised()
        val raw = if (baseDraft != null) baseRaw else null
        val all = fields(d.kind)
        val written = ArrayList<List<String>>()
        val carried = ArrayList<Boolean>()
        for (f in all) {
            val applies = f.applies(d)
            if (raw != null && baseDraft != null) {
                val baseApplies = f.applies(baseDraft)
                if (applies && baseApplies && f.value(d) == f.value(baseDraft) || !applies && !baseApplies) {
                    written.add(emptyList()); carried.add(true); continue
                }
            }
            written.add(if (applies) f.emit(d).map { encode(it.first) + "=" + encode(it.second) } else emptyList())
            carried.add(false)
        }
        // The original order stays: a changed field takes its first old pair's place, a field the original lacked goes last.
        val pairs = ArrayList<String>()
        val placed = HashSet<Int>()
        if (d.kind == Kind.VLESS && raw == null) pairs.add("encryption=none")
        for (pair in raw?.pairs.orEmpty()) {
            if (baseDraft != null) {
                if (baseDraft.transport == Transport.WS && d.transport != Transport.WS && (pair.key == "ed" || pair.key == "eh")) continue
                if (baseDraft.security == Security.REALITY && d.security != Security.REALITY && pair.key == "spx") continue
                if (d.kind == Kind.HYSTERIA2 && baseDraft.port != d.port && (pair.key == "mport" || pair.key == "ports")) continue
            }
            val key = if (d.kind == Kind.TUIC) tuicName(pair.key) else pair.key
            val index = all.indexOfFirst { key in it.keys }
            if (index < 0 || carried[index]) { pairs.add(pair.raw); continue }
            if (placed.add(index)) pairs.addAll(written[index])
        }
        for (i in all.indices) if (i !in placed) pairs.addAll(written[i])

        val hostPort = if (raw != null && baseDraft != null && raw.hostPart.isNotEmpty() && baseDraft.host == d.host && baseDraft.port == d.port)
            raw.hostPart else (if (':' in d.host) "[${d.host}]" else d.host).let { if (d.port.isEmpty()) it else "$it:${d.port}" }
        val unchanged = baseDraft != null && baseDraft.secret == d.secret && baseDraft.method == d.method && baseDraft.password == d.password
        val userinfo = when {
            unchanged && raw != null && !raw.legacyShadowsocks -> raw.userinfo
            d.kind == Kind.SHADOWSOCKS -> d.method + ":" + encode(d.secret)
            d.kind == Kind.TUIC -> {
                var uuid = encode(d.secret)
                var pw = encode(d.password)
                val colon = raw?.userinfo?.indexOf(':') ?: -1
                if (raw != null && baseDraft != null && colon >= 0) {
                    if (baseDraft.secret == d.secret) uuid = raw.userinfo.substring(0, colon)
                    if (baseDraft.password == d.password) pw = raw.userinfo.substring(colon + 1)
                }
                "$uuid:$pw"
            }
            else -> if (d.secret.isEmpty()) "" else encode(d.secret)
        }
        val scheme = raw?.scheme ?: d.kind.key
        val after = raw?.afterAuthority ?: if (d.kind == Kind.HYSTERIA2 || d.kind == Kind.ANYTLS) "/" else ""
        val sb = StringBuilder(scheme).append("://")
        if (userinfo.isNotEmpty()) sb.append(userinfo).append('@')
        sb.append(hostPort).append(after)
        if (pairs.isNotEmpty()) sb.append('?').append(pairs.joinToString("&"))
        if (raw != null && baseDraft != null && baseDraft.name == d.name) {
            raw.fragment?.let { sb.append('#').append(it) }
        } else if (d.name.isNotEmpty()) sb.append('#').append(encode(d.name))
        return sb.toString()
    }

    // ---- Checking a draft ----

    enum class FieldId { NAME, HOST, PORT, SECRET, SNI, PASSWORD, PUBLIC_KEY, SHORT_ID, OBFS_PASSWORD, PIN, UP, DOWN }

    /** What the message under a field says (`problemText` has the words). */
    enum class Problem {
        EMPTY, FORMAT, PORT, UUID, DOMAIN, PUBLIC_KEY, SHORT_ID, PIN, SHORT_PASSWORD, INTEGER,
        NAME_TAKEN, NAME_RESERVED, NAME_LINE_BREAK, NAME_COMMA
    }

    /** What is wrong with the fields that apply to the type, one problem each; the name is judged by [nameProblem]. */
    fun problems(draft: Draft): Map<FieldId, Problem> {
        val d = draft.normalised()
        val found = LinkedHashMap<FieldId, Problem>()
        if (d.host.isEmpty()) found[FieldId.HOST] = Problem.EMPTY else if (!hostIsValid(d.host)) found[FieldId.HOST] = Problem.FORMAT
        if (d.port.isEmpty()) found[FieldId.PORT] = Problem.EMPTY
        else if (d.kind == Kind.HYSTERIA2) { if (!portSpecIsValid(d.port)) found[FieldId.PORT] = Problem.FORMAT }
        else if (RawLink.port(d.port) == null) found[FieldId.PORT] = Problem.PORT
        when (d.kind) {
            Kind.VLESS, Kind.VMESS, Kind.TUIC -> {
                if (d.secret.isEmpty()) found[FieldId.SECRET] = Problem.EMPTY else if (!isUuid(d.secret)) found[FieldId.SECRET] = Problem.UUID
                if (d.kind == Kind.TUIC && d.password.isEmpty() && !d.passwordIsOptional) found[FieldId.PASSWORD] = Problem.EMPTY
            }
            Kind.HYSTERIA2 -> if (d.secret.isEmpty() && !d.secretIsOptional) found[FieldId.SECRET] = Problem.EMPTY
            Kind.TROJAN, Kind.SHADOWSOCKS, Kind.ANYTLS -> if (d.secret.isEmpty()) found[FieldId.SECRET] = Problem.EMPTY
        }
        if (d.kind == Kind.VLESS && d.security == Security.REALITY) {
            // The core's Reality handshake needs the camouflage site's name: it never falls back to the address.
            if (d.sni.isEmpty()) found[FieldId.SNI] = Problem.EMPTY
            else if (d.sni.all { it.isDigit() || it == '.' } || ':' in d.sni) found[FieldId.SNI] = Problem.DOMAIN
            if (d.publicKey.isEmpty()) found[FieldId.PUBLIC_KEY] = Problem.EMPTY
            else if (!isRealityKey(d.publicKey)) found[FieldId.PUBLIC_KEY] = Problem.PUBLIC_KEY
            val id = d.shortId
            if (id.isNotEmpty() && (id.length > 16 || id.length % 2 != 0 || !id.all { it.isHex() }))
                found[FieldId.SHORT_ID] = Problem.SHORT_ID
        }
        if (d.kind == Kind.HYSTERIA2) {
            if (d.pin.isNotEmpty() && !isPin(d.pin)) found[FieldId.PIN] = Problem.PIN
            if (d.obfs && d.obfsPassword.length < 4) found[FieldId.OBFS_PASSWORD] = Problem.SHORT_PASSWORD
            for ((id, v) in listOf(FieldId.UP to d.up, FieldId.DOWN to d.down)) {
                if (v.isNotEmpty() && (v.any { it !in '0'..'9' } || v.toLongOrNull()?.let { it > 0xFFFF_FFFFL } != false)) found[id] = Problem.INTEGER
            }
        }
        return found
    }

    /** The core's refusal codes (`renameNode`, `replaceLink`, `addLinks`) that are about the name. */
    fun nameProblem(code: String): Problem? = when (code) {
        "name-empty" -> Problem.EMPTY
        "name-taken" -> Problem.NAME_TAKEN
        "name-reserved" -> Problem.NAME_RESERVED
        "name-control" -> Problem.NAME_LINE_BREAK
        "name-comma" -> Problem.NAME_COMMA
        else -> null
    }

    private val BUILTIN = setOf("DIRECT", "REJECT", "REJECT-DROP", "PASS")

    /** As the core judges a typed name (src/document/manual.rs `name_problem`); [taken] the built-ins and groups, [others] the other nodes. */
    fun nameProblem(name: String, taken: Collection<String>, others: Collection<String>): Problem? {
        val n = name.trim()
        return when {
            n.isEmpty() -> Problem.EMPTY
            n.any { it.isISOControl() } -> Problem.NAME_LINE_BREAK
            ',' in n -> Problem.NAME_COMMA
            n.uppercase() in BUILTIN || n in taken -> Problem.NAME_RESERVED
            n in others -> Problem.NAME_TAKEN
            else -> null
        }
    }

    private fun Char.isHex() = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

    private fun hostIsValid(host: String): Boolean {
        if (host.any { it.isWhitespace() || it in "/@#?[]" }) return false
        return ':' !in host || isIpv6(host)
    }

    private fun isIpv6(text: String): Boolean {
        var s = text
        val v4 = s.substringAfterLast(':', "")
        if ('.' in v4) {
            val parts = v4.split('.')
            if (parts.size != 4 || parts.any { p -> p.isEmpty() || p.length > 3 || p.any { it !in '0'..'9' } || p.toInt() > 255 }) return false
            s = s.dropLast(v4.length) + "0:0"
        }
        val halves = s.split("::")
        if (halves.size > 2) return false
        fun groups(part: String) = if (part.isEmpty()) emptyList() else part.split(':')
        val all = halves.flatMap { groups(it) }
        if (all.any { g -> g.isEmpty() || g.length > 4 || !g.all { it.isHex() } }) return false
        return if (halves.size == 2) all.size < 8 else all.size == 8
    }

    private fun portSpecIsValid(spec: String): Boolean {
        if (spec.isEmpty()) return false
        for (part in spec.split(',')) {
            val ends = part.split('-', limit = 2)
            val low = RawLink.port(ends[0]) ?: return false
            if (ends.size == 2) {
                val high = RawLink.port(ends[1]) ?: return false
                if (high < low) return false
            }
        }
        return true
    }

    private fun isUuid(text: String): Boolean {
        val groups = text.split('-')
        return groups.map { it.length } == listOf(8, 4, 4, 4, 12) && groups.all { g -> g.all { it.isHex() } }
    }

    /** 32 bytes of base64url, padding optional (the core's check on `pbk`). */
    private fun isRealityKey(text: String): Boolean {
        val body = text.replace("=", "")
        if (!body.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' }) return false
        return try { java.util.Base64.getUrlDecoder().decode(body).size == 32 } catch (e: IllegalArgumentException) { false }
    }

    /** A SHA-256 certificate fingerprint: 64 hex digits, colons between pairs allowed. */
    private fun isPin(text: String): Boolean {
        val hex = text.replace(":", "")
        return hex.length == 64 && hex.all { it.isHex() }
    }

    // ---- Escaping ----

    /** Everything but unreserved characters escaped, as the Mac writes query values, userinfo and names. */
    fun encode(text: String): String {
        val sb = StringBuilder()
        for (b in text.encodeToByteArray()) {
            val c = b.toInt() and 0xff
            val ch = c.toChar()
            if (ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch in "-._~") sb.append(ch)
            else sb.append('%').append("0123456789ABCDEF"[c shr 4]).append("0123456789ABCDEF"[c and 15])
        }
        return sb.toString()
    }

    /** Percent-decoding (a `+` is a space in a query); null on a bad escape or bytes that are not UTF-8. */
    fun decode(text: String, plus: Boolean): String? {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < text.length) {
            val ch = text[i]
            when {
                ch == '%' -> {
                    if (i + 2 > text.length - 1) return null
                    val hex = text.substring(i + 1, i + 3)
                    if (!hex.all { it.isHex() }) return null
                    out.write(hex.toInt(16)); i += 3; continue
                }
                plus && ch == '+' -> out.write(' '.code)
                else -> out.write(ch.toString().encodeToByteArray())
            }
            i++
        }
        val bytes = out.toByteArray()
        val decoder = Charsets.UTF_8.newDecoder()
        return try { decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString() } catch (e: java.nio.charset.CharacterCodingException) { null }
    }

    /** One link cut along RFC 3986's lines, nothing interpreted, so unchanged pieces are written back byte for byte. */
    class RawLink private constructor(val scheme: String) {
        class Pair(val raw: String, val key: String, val value: String)

        var userinfo = ""
            private set
        var hostPart = ""
            private set
        var afterAuthority = ""
            private set
        var pairs: List<RawLink.Pair> = emptyList()
            private set
        var fragment: String? = null
            private set
        /** `ss://base64(method:password@host:port)`: no userinfo to reuse. */
        var legacyShadowsocks = false
            private set
        private var legacyBody = ""

        fun get(key: String) = pairs.firstOrNull { it.key == key }?.value ?: ""
        fun has(key: String) = pairs.any { it.key == key }

        fun legacy(): Triple<String, String, String>? {
            val decoded = base64(legacyBody) ?: return null
            val at = decoded.lastIndexOf('@').takeIf { it >= 0 } ?: return null
            val colon = decoded.substring(0, at).indexOf(':').takeIf { it >= 0 } ?: return null
            return Triple(decoded.substring(0, colon), decoded.substring(colon + 1, at), decoded.substring(at + 1))
        }

        companion object {
            /** Null for anything without `scheme://`, a bad query, or a v2rayN VMess / Shadowrocket VLESS body the form does not read. */
            fun cut(line: String): RawLink? {
                val sep = line.indexOf("://")
                if (sep <= 0 || sep + 3 >= line.length) return null
                val r = RawLink(line.substring(0, sep))
                val (main, frag) = splitOnce(line.substring(sep + 3), '#')
                r.fragment = frag?.takeIf { it.isNotEmpty() }
                val (beforeQuery, query) = splitOnce(main, '?')
                r.pairs = pairs(query) ?: return null
                val authority = beforeQuery.takeWhile { it != '/' }
                r.afterAuthority = beforeQuery.substring(authority.length)
                val at = authority.lastIndexOf('@')
                when {
                    at >= 0 -> { r.userinfo = authority.substring(0, at); r.hostPart = authority.substring(at + 1) }
                    r.scheme.lowercase() == "ss" -> { r.legacyShadowsocks = true; r.legacyBody = authority }
                    // The base64 bodies of v2rayN VMess and Shadowrocket VLESS: not a form the editor writes back.
                    r.scheme.lowercase() in setOf("vmess", "vless") -> return null
                    else -> r.hostPart = authority
                }
                return r
            }

            fun pairs(query: String?): List<RawLink.Pair>? {
                if (query == null) return emptyList()
                val out = ArrayList<RawLink.Pair>()
                for (part in query.split('&')) {
                    if (part.isEmpty()) continue
                    if (';' in part) return null
                    val (k, v) = splitOnce(part, '=')
                    out.add(Pair(part, decode(k, false) ?: return null, decode(v ?: "", false) ?: return null))
                }
                return out
            }

            fun splitOnce(text: String, separator: Char): kotlin.Pair<String, String?> {
                val i = text.indexOf(separator)
                return if (i < 0) text to null else text.substring(0, i) to text.substring(i + 1)
            }

            /** `host:spec` or `[v6]:spec`; the spec is "" without a colon. */
            fun splitHostPort(text: String): kotlin.Pair<String, String>? {
                if (text.startsWith("[")) {
                    val end = text.indexOf(']').takeIf { it >= 0 } ?: return null
                    val host = text.substring(1, end)
                    val tail = text.substring(end + 1)
                    if (tail.isEmpty()) return host to ""
                    if (!tail.startsWith(":")) return null
                    return host to tail.substring(1)
                }
                val colon = text.lastIndexOf(':')
                return if (colon >= 0) text.substring(0, colon) to text.substring(colon + 1) else text to ""
            }

            fun port(text: String): Int? =
                if (text.isEmpty() || text.length > 5 || !text.all { it in '0'..'9' }) null else text.toInt().takeIf { it in 1..65535 }

            fun isTrue(text: String) = text.lowercase() in setOf("1", "t", "true")

            fun shadowsocksUserinfo(userinfo: String): kotlin.Pair<String, String>? {
                if (':' in userinfo) {
                    val (m, p) = splitOnce(userinfo, ':')
                    return (decode(m, false) ?: m) to (decode(p ?: "", false) ?: p ?: "")
                }
                val decoded = base64(decode(userinfo, false) ?: userinfo) ?: return null
                val colon = decoded.indexOf(':').takeIf { it >= 0 } ?: return null
                return decoded.substring(0, colon) to decoded.substring(colon + 1)
            }

            fun base64(text: String): String? {
                var s = text.trim().replace('-', '+').replace('_', '/')
                if (s.isEmpty()) return null
                while (s.length % 4 != 0) s += "="
                return try {
                    val bytes = java.util.Base64.getDecoder().decode(s)
                    Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
                } catch (e: Exception) { null }
            }
        }
    }
}
