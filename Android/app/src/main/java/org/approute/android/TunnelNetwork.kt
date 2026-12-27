package org.approute.android

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

internal object TunnelNetwork {
    const val DNS = "10.73.0.2"
    private val resolver = byteArrayOf(10, 73, 0, 2)

    // Android can attribute a delegated DNS request to a system UID with
    // no package. Only the virtual resolver can receive anonymous traffic.
    fun decision(policies: Map<String, String>, owner: String?, protocol: Int, dst: ByteArray, port: Int): Int {
        if (policies.isEmpty()) return 0
        if (owner == null) {
            return if ((protocol == 6 || protocol == 17) && port == 53 && dst.contentEquals(resolver)) 0 else -1
        }
        return when (policies[owner]) {
            null -> 0
            "proxy" -> 1
            else -> -1
        }
    }

    // The Rust upstream is plain DNS. Never substitute it for Android's
    // encrypted resolver or feed a synthetic destination back into the VPN.
    fun upstream(servers: List<InetAddress>, privateDns: Boolean): String? {
        if (privateDns) return null
        for (ip in servers) {
            if (ip.isLoopbackAddress || ip.isAnyLocalAddress || ip.isMulticastAddress || ip.isLinkLocalAddress) continue
            val address = ip.hostAddress ?: continue
            if (address == DNS || address.startsWith("198.18.") || address.startsWith("198.19.") || '%' in address) continue
            return if (ip is Inet4Address) "$address:53" else "[$address]:53"
        }
        return null
    }

    /** The default network as the tunnel compares it: its interface and every address on it (stacked CLAT links too). */
    data class Path(val name: String, val addresses: List<String>) {
        // Which network this is: the interface with its IPv4 addresses and IPv6 /64 prefixes, as iOS fingerprints it.
        // IPv6 privacy addresses rotate within a prefix; link-local addresses say nothing.
        val identity: Pair<String, Set<String>> by lazy {
            name to addresses.mapNotNull { text ->
                when (val ip = runCatching { InetAddress.getByName(text) }.getOrNull()) {
                    is Inet4Address -> if (ip.isLinkLocalAddress) null else "4:${ip.hostAddress}"
                    is Inet6Address -> if (ip.isLinkLocalAddress || ip.isLoopbackAddress) null
                        else "6:" + ip.address.take(8).joinToString("") { "%02x".format(it) }
                    else -> null
                }
            }.toSet()
        }
    }

    /**
     * The Rust core's `change` level (PL2 M4, rust-core/src/control/network.rs) for an online update of the default
     * network. [last] is the last online path, [switched] whether the default network is another one than before (a new
     * Network), [back] whether the core was told offline. 3: another network; 2: the path moved within the same network;
     * 0: the same network again; null: the path did not move (or this is the first one, a baseline), so only new DNS
     * servers are worth sending.
     */
    fun change(last: Path?, next: Path, switched: Boolean, back: Boolean): Int? {
        if (last == null) return if (back) 2 else null
        if (switched || back) {
            if (last.identity != next.identity) return 3
            return if (last.addresses.toSet() == next.addresses.toSet()) 0 else 2
        }
        return if (last.name == next.name && last.addresses.toSet() == next.addresses.toSet()) null else 2
    }
}
