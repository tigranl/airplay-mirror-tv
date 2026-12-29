package com.airplaymirror.tv.protocol

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import javax.jmdns.JmDNS
import javax.jmdns.ServiceInfo

/**
 * Advertises _airplay._tcp and _raop._tcp services on the local LAN via JmDNS,
 * holding a WifiManager.MulticastLock so Android TV receives mDNS queries reliably.
 */
class MdnsAdvertiser(private val context: Context) {

    private var jmdns: JmDNS? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    @Volatile
    var advertisedAddress: String? = null
        private set

    @Synchronized
    fun start(settings: AirPlaySettings, identity: AirPlayIdentity, port: Int): String? {
        stop()

        val ipv4 = findLocalIpv4Address()
        if (ipv4 == null) {
            Log.w(TAG, "No active LAN IPv4 address found for mDNS advertising")
            return null
        }

        acquireMulticastLock()

        return try {
            val dns = JmDNS.create(ipv4, settings.receiverName.replace(" ", "-"))
            jmdns = dns

            val flags = if (settings.passcodeEnabled) "0x84" else "0x4"
            val featuresStr = "0x%X,0x%X".format(
                AirPlayConfigStore.FEATURES_LOW,
                AirPlayConfigStore.FEATURES_HIGH
            )

            val airplayTxt = linkedMapOf(
                "deviceid" to settings.macColonHex,
                "features" to featuresStr,
                "flags" to flags,
                "model" to AirPlayConfigStore.MODEL,
                "pi" to settings.devicePi,
                "pk" to identity.publicKeyHex,
                "srcvers" to AirPlayConfigStore.SOURCE_VERSION,
                "vv" to "2"
            )
            if (settings.passcodeEnabled) {
                airplayTxt["pw"] = "true"
            }

            val airplayService = ServiceInfo.create(
                "_airplay._tcp.local.",
                settings.receiverName,
                port,
                0,
                0,
                airplayTxt
            )

            val raopTxt = linkedMapOf(
                "am" to AirPlayConfigStore.MODEL,
                "ch" to "2",
                "cn" to "0,1,2,3",
                "da" to "true",
                "et" to "0,3,5",
                "ft" to featuresStr,
                "md" to "0,1,2",
                "pk" to identity.publicKeyHex,
                "pw" to if (settings.passcodeEnabled) "true" else "false",
                "rhd" to "5.6.0.0",
                "sf" to flags,
                "sr" to "44100",
                "ss" to "16",
                "sv" to "false",
                "tp" to "UDP",
                "txtvers" to "1",
                "vn" to "65537",
                "vs" to AirPlayConfigStore.SOURCE_VERSION,
                "vv" to "2"
            )

            val raopName = "${settings.macPlainHex}@${settings.receiverName}"
            val raopService = ServiceInfo.create(
                "_raop._tcp.local.",
                raopName,
                port,
                0,
                0,
                raopTxt
            )

            dns.registerService(airplayService)
            dns.registerService(raopService)

            advertisedAddress = ipv4.hostAddress
            Log.i(TAG, "Advertising AirPlay '${settings.receiverName}' on ${ipv4.hostAddress}:$port")
            ipv4.hostAddress
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start mDNS advertising", e)
            stop()
            null
        }
    }

    @Synchronized
    fun stop() {
        try {
            jmdns?.unregisterAllServices()
            jmdns?.close()
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping JmDNS", e)
        } finally {
            jmdns = null
            advertisedAddress = null
            releaseMulticastLock()
        }
    }

    private fun acquireMulticastLock() {
        try {
            val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            if (wifiManager != null && multicastLock == null) {
                multicastLock = wifiManager.createMulticastLock("AirPlayMirrorTV_mDNS").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Could not acquire MulticastLock", e)
        }
    }

    private fun releaseMulticastLock() {
        try {
            multicastLock?.let { if (it.isHeld) it.release() }
        } catch (_: Exception) {
        } finally {
            multicastLock = null
        }
    }

    companion object {
        private const val TAG = "MdnsAdvertiser"

        /**
         * Picks the best non-loopback site-local IPv4 address (preferring wlan/eth interfaces).
         */
        fun findLocalIpv4Address(): InetAddress? {
            return try {
                val candidates = mutableListOf<Pair<String, Inet4Address>>()
                val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
                for (iface in interfaces.asSequence()) {
                    if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                    for (addr in iface.inetAddresses.asSequence()) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                            candidates.add(iface.name.lowercase() to addr)
                        }
                    }
                }
                candidates.firstOrNull { it.first.startsWith("wlan") || it.first.startsWith("eth") }?.second
                    ?: candidates.firstOrNull()?.second
            } catch (_: Exception) {
                null
            }
        }
    }
}
