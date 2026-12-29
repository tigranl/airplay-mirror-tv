package com.airplaymirror.tv.protocol

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import java.security.SecureRandom
import java.util.UUID

enum class MirrorQuality(
    val label: String,
    val width: Int,
    val height: Int,
    val refreshRate: Int
) {
    LOW_720P_30("720p · 30 fps (Low latency)", 1280, 720, 30),
    MEDIUM_1080P_30("1080p · 30 fps (Balanced)", 1920, 1080, 30),
    HIGH_1080P_60("1080p · 60 fps (High quality)", 1920, 1080, 60);

    companion object {
        fun fromName(name: String?): MirrorQuality =
            entries.firstOrNull { it.name == name } ?: MEDIUM_1080P_30
    }
}

data class AirPlaySettings(
    val receiverName: String,
    val discoveryEnabled: Boolean,
    val passcodeEnabled: Boolean,
    val passcode: String,
    val quality: MirrorQuality,
    val deviceMac: ByteArray,
    val devicePi: String,
    val ed25519Seed: ByteArray
) {
    val macColonHex: String
        get() = deviceMac.joinToString(":") { "%02X".format(it) }

    val macPlainHex: String
        get() = deviceMac.joinToString("") { "%02X".format(it) }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AirPlaySettings) return false
        return receiverName == other.receiverName &&
            discoveryEnabled == other.discoveryEnabled &&
            passcodeEnabled == other.passcodeEnabled &&
            passcode == other.passcode &&
            quality == other.quality &&
            deviceMac.contentEquals(other.deviceMac) &&
            devicePi == other.devicePi &&
            ed25519Seed.contentEquals(other.ed25519Seed)
    }

    override fun hashCode(): Int {
        var result = receiverName.hashCode()
        result = 31 * result + discoveryEnabled.hashCode()
        result = 31 * result + passcodeEnabled.hashCode()
        result = 31 * result + passcode.hashCode()
        result = 31 * result + quality.hashCode()
        result = 31 * result + deviceMac.contentHashCode()
        result = 31 * result + devicePi.hashCode()
        result = 31 * result + ed25519Seed.contentHashCode()
        return result
    }
}

class AirPlayConfigStore(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun load(): AirPlaySettings {
        val mac = getOrCreateBytes(KEY_MAC, 6) { randomLocallyAdministeredMac() }
        val seed = getOrCreateBytes(KEY_ED25519_SEED, 32) { randomBytes(32) }
        val pi = prefs.getString(KEY_PI, null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString(KEY_PI, it).apply()
        }

        val name = prefs.getString(KEY_NAME, null)?.takeIf { it.isNotBlank() } ?: defaultReceiverName()
        val discoveryEnabled = prefs.getBoolean(KEY_DISCOVERY, true)
        val passcodeEnabled = prefs.getBoolean(KEY_PASSCODE_ENABLED, false)
        val passcode = prefs.getString(KEY_PASSCODE, DEFAULT_PASSCODE) ?: DEFAULT_PASSCODE
        val quality = MirrorQuality.fromName(prefs.getString(KEY_QUALITY, null))

        return AirPlaySettings(
            receiverName = name,
            discoveryEnabled = discoveryEnabled,
            passcodeEnabled = passcodeEnabled,
            passcode = passcode,
            quality = quality,
            deviceMac = mac,
            devicePi = pi,
            ed25519Seed = seed
        )
    }

    fun update(
        receiverName: String? = null,
        discoveryEnabled: Boolean? = null,
        passcodeEnabled: Boolean? = null,
        passcode: String? = null,
        quality: MirrorQuality? = null
    ): AirPlaySettings {
        val editor = prefs.edit()
        receiverName?.trim()?.takeIf { it.isNotEmpty() }?.let { editor.putString(KEY_NAME, it) }
        discoveryEnabled?.let { editor.putBoolean(KEY_DISCOVERY, it) }
        passcodeEnabled?.let { editor.putBoolean(KEY_PASSCODE_ENABLED, it) }
        passcode?.trim()?.let { editor.putString(KEY_PASSCODE, it) }
        quality?.let { editor.putString(KEY_QUALITY, it.name) }
        editor.apply()
        return load()
    }

    fun resetToDefaults(): AirPlaySettings {
        prefs.edit()
            .putString(KEY_NAME, defaultReceiverName())
            .putBoolean(KEY_DISCOVERY, true)
            .putBoolean(KEY_PASSCODE_ENABLED, false)
            .putString(KEY_PASSCODE, DEFAULT_PASSCODE)
            .putString(KEY_QUALITY, MirrorQuality.MEDIUM_1080P_30.name)
            .apply()
        return load()
    }

    private fun getOrCreateBytes(key: String, size: Int, generator: () -> ByteArray): ByteArray {
        val hex = prefs.getString(key, null)
        if (hex != null && hex.length == size * 2) {
            return hex.hexToBytes()
        }
        val bytes = generator()
        prefs.edit().putString(key, bytes.toHex()).apply()
        return bytes
    }

    companion object {
        private const val PREFS_NAME = "airplay_mirror_tv_prefs"
        private const val KEY_NAME = "receiver_name"
        private const val KEY_DISCOVERY = "discovery_enabled"
        private const val KEY_PASSCODE_ENABLED = "passcode_enabled"
        private const val KEY_PASSCODE = "passcode"
        private const val KEY_QUALITY = "quality"
        private const val KEY_MAC = "device_mac"
        private const val KEY_PI = "device_pi"
        private const val KEY_ED25519_SEED = "ed25519_seed"
        const val DEFAULT_PASSCODE = "1234"
        const val AIRPLAY_PORT = 7000
        const val MODEL = "AppleTV3,2"
        const val SOURCE_VERSION = "220.68"
        const val FEATURES_LOW = 0x5A7FFEE6L
        const val FEATURES_HIGH = 0x0L

        fun defaultReceiverName(): String {
            val model = Build.MODEL?.trim().orEmpty()
            return if (model.isNotEmpty() && !model.equals("unknown", ignoreCase = true)) {
                "AirPlay $model"
            } else {
                "Android TV"
            }
        }

        private fun randomBytes(size: Int): ByteArray =
            ByteArray(size).also { SecureRandom().nextBytes(it) }

        private fun randomLocallyAdministeredMac(): ByteArray {
            val mac = randomBytes(6)
            // Locally administered, unicast MAC address
            mac[0] = ((mac[0].toInt() and 0xFE) or 0x02).toByte()
            return mac
        }
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    check(length % 2 == 0) { "Hex string must have even length" }
    return ByteArray(length / 2) { i ->
        substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}
