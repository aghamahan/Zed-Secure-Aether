package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build

/** Android Private DNS (DoT) can resolve outside the VPN tunnel. */
object PrivateDns {
    /** Manual Private DNS hostname, null for automatic/off. */
    fun manualHost(context: Context): String? = runCatching {
        if (Build.VERSION.SDK_INT < 28) return@runCatching null
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return@runCatching null
        cm.allNetworks.firstNotNullOfOrNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@firstNotNullOfOrNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@firstNotNullOfOrNull null
            cm.getLinkProperties(n)?.takeIf { it.isPrivateDnsActive }?.privateDnsServerName
        }
    }.getOrNull()

    /** Rust gate input lines: vpn|internet|privateDnsActive|manualHost. */
    fun snapshotLines(context: Context): String = runCatching {
        if (Build.VERSION.SDK_INT < 28) return@runCatching ""
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return@runCatching ""
        cm.allNetworks.joinToString("\n") { n ->
            val caps = cm.getNetworkCapabilities(n)
            val lp = cm.getLinkProperties(n)
            listOf(
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) 1 else 0,
                if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true) 1 else 0,
                if (lp?.isPrivateDnsActive == true) 1 else 0,
                if (!lp?.privateDnsServerName.isNullOrBlank()) 1 else 0,
            ).joinToString("|")
        }
    }.getOrDefault("")

    fun isActive(context: Context): Boolean = runCatching {
        if (Build.VERSION.SDK_INT < 28) return@runCatching false
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return@runCatching false
        cm.allNetworks.any { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@any false
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@any false
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@any false
            cm.getLinkProperties(n)?.isPrivateDnsActive == true
        }
    }.getOrDefault(false)
}
