package com.fingerprintunlock.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import java.net.Inet4Address
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class DiscoveredPc(val host: String, val port: Int, val name: String)

/**
 * Discovers _fingerprintunlock._tcp. on the local Wi-Fi network via Android's built-in NsdManager.
 * Matches the paired PC using the SHA-256 TLS fingerprint prefix in the mDNS TXT record.
 */
object MdnsDiscovery {
    private const val SERVICE_TYPE = "_fingerprintunlock._tcp."

    fun findPc(context: Context, expectedFingerprint: String, timeoutMs: Long = 3500): DiscoveredPc? {
        val nsd = context.applicationContext.getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return null
        val fpPrefix = expectedFingerprint.lowercase().take(16)
        val latch = CountDownLatch(1)
        val found = AtomicReference<DiscoveredPc?>(null)
        val executor = Executors.newSingleThreadExecutor()
        val activeCallbacks = mutableListOf<NsdManager.ServiceInfoCallback>()

        fun handleResolved(info: NsdServiceInfo) {
            val txtFp = info.attributes["fp"]?.let { String(it, Charsets.UTF_8).lowercase() }
            if (fpPrefix.isNotEmpty() && txtFp != null && txtFp != fpPrefix) return

            val ipv4 = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                info.hostAddresses.firstOrNull { it is Inet4Address }?.hostAddress
            } else {
                @Suppress("DEPRECATION")
                info.host?.hostAddress
            } ?: return

            val displayName = info.attributes["host"]?.let { String(it, Charsets.UTF_8) } ?: info.serviceName
            val port = if (info.port > 0) info.port else 9842
            if (found.compareAndSet(null, DiscoveredPc(ipv4, port, displayName))) {
                latch.countDown()
            }
        }

        val discoveryListener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) { latch.countDown() }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (found.get() != null) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val cb = object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {}
                        override fun onServiceUpdated(updatedInfo: NsdServiceInfo) { handleResolved(updatedInfo) }
                        override fun onServiceLost() {}
                        override fun onServiceInfoCallbackUnregistered() {}
                    }
                    synchronized(activeCallbacks) { activeCallbacks.add(cb) }
                    try {
                        nsd.registerServiceInfoCallback(serviceInfo, executor, cb)
                    } catch (_: Exception) {}
                } else {
                    @Suppress("DEPRECATION")
                    nsd.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                        override fun onResolveFailed(si: NsdServiceInfo, errorCode: Int) {}
                        override fun onServiceResolved(resolved: NsdServiceInfo) { handleResolved(resolved) }
                    })
                }
            }
        }

        try {
            nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discoveryListener)
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
        } finally {
            try { nsd.stopServiceDiscovery(discoveryListener) } catch (_: Exception) {}
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                synchronized(activeCallbacks) {
                    activeCallbacks.forEach { cb ->
                        try { nsd.unregisterServiceInfoCallback(cb) } catch (_: Exception) {}
                    }
                    activeCallbacks.clear()
                }
            }
            executor.shutdownNow()
        }

        return found.get()
    }
}
