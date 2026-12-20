package org.approute.android

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.util.SparseArray
import java.net.InetAddress
import java.net.InetSocketAddress

/** Which app owns a connection, for the Rust core's per-app policies (RustTunnel.ownerPolicy). */
internal object Owners {
    private var connectivity: ConnectivityManager? = null
    private var packages: PackageManager? = null
    private val names = SparseArray<String>()

    fun attach(context: Context) {
        connectivity = context.getSystemService(ConnectivityManager::class.java)
        packages = context.packageManager
        synchronized(names) { names.clear() }
    }

    /**
     * Called on the core's threads for each new flow while some app has a policy.
     * Only the active VPN app may ask the system for a connection's owner.
     */
    fun owner(proto: Int, src: ByteArray, sport: Int, dst: ByteArray, dport: Int): ByteArray? = try {
        val uid = connectivity?.getConnectionOwnerUid(proto,
            InetSocketAddress(InetAddress.getByAddress(src), sport),
            InetSocketAddress(InetAddress.getByAddress(dst), dport)) ?: -1
        if (uid < 0) null
        else synchronized(names) {
            names[uid] ?: (packages?.getPackagesForUid(uid)?.firstOrNull() ?: "").also { names.put(uid, it) }
        }.takeIf { it.isNotEmpty() }?.encodeToByteArray()
    } catch (_: Exception) { null }
}
