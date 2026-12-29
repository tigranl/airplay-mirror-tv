package com.airplaymirror.tv.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.util.Log
import android.view.Surface
import androidx.core.app.NotificationCompat
import com.airplaymirror.tv.R
import com.airplaymirror.tv.media.AudioDecoder
import com.airplaymirror.tv.media.VideoDecoder
import com.airplaymirror.tv.protocol.AirPlayConfigStore
import com.airplaymirror.tv.protocol.AirPlayIdentity
import com.airplaymirror.tv.protocol.AirPlayServer
import com.airplaymirror.tv.protocol.AirPlaySessionCallbacks
import com.airplaymirror.tv.protocol.AirPlaySettings
import com.airplaymirror.tv.protocol.AudioStreamConfig
import com.airplaymirror.tv.protocol.MdnsAdvertiser
import com.airplaymirror.tv.protocol.MirrorQuality
import com.airplaymirror.tv.protocol.VideoCodecConfig
import com.airplaymirror.tv.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.Executors

data class ReceiverState(
    val receiverName: String = "Android TV",
    val localIp: String? = null,
    val port: Int = AirPlayConfigStore.AIRPLAY_PORT,
    val discoveryEnabled: Boolean = true,
    val isAdvertising: Boolean = false,
    val passcodeEnabled: Boolean = false,
    val passcode: String = AirPlayConfigStore.DEFAULT_PASSCODE,
    val quality: MirrorQuality = MirrorQuality.MEDIUM_1080P_30,
    val isMirroring: Boolean = false,
    val connectedDeviceName: String? = null,
    val videoWidth: Int = 1920,
    val videoHeight: Int = 1080,
    val isMuted: Boolean = false
)

/**
 * Foreground service hosting the AirPlay RTSP/HTTP server, JmDNS advertisement,
 * network auto-recovery, and hardware A/V decoders so the TV stays discoverable
 * even when the UI is in the background.
 */
class AirPlayService : Service() {

    inner class LocalBinder : Binder() {
        fun getService(): AirPlayService = this@AirPlayService
    }

    private val binder = LocalBinder()
    private val ioExecutor = Executors.newSingleThreadExecutor()

    private lateinit var configStore: AirPlayConfigStore
    private lateinit var settings: AirPlaySettings
    private lateinit var identity: AirPlayIdentity
    private lateinit var mdnsAdvertiser: MdnsAdvertiser

    private var airPlayServer: AirPlayServer? = null
    private lateinit var videoDecoder: VideoDecoder
    private lateinit var audioDecoder: AudioDecoder
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private val _state = MutableStateFlow(ReceiverState())
    val state: StateFlow<ReceiverState> = _state.asStateFlow()

    override fun onCreate() {
        super.onCreate()
        configStore = AirPlayConfigStore(this)
        settings = configStore.load()
        identity = AirPlayIdentity(settings.ed25519Seed)
        mdnsAdvertiser = MdnsAdvertiser(this)

        videoDecoder = VideoDecoder { w, h ->
            _state.update { it.copy(videoWidth = w, videoHeight = h) }
        }
        audioDecoder = AudioDecoder()

        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification(settings.receiverName, null))
        syncSettingsToState()

        startServerAndDiscovery()
        registerNetworkRecovery()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        unregisterNetworkRecovery()
        ioExecutor.execute {
            mdnsAdvertiser.stop()
            airPlayServer?.close()
            airPlayServer = null
        }
        videoDecoder.stop()
        audioDecoder.stop()
        ioExecutor.shutdown()
        super.onDestroy()
    }

    fun attachSurface(surface: Surface?) {
        videoDecoder.attachSurface(surface)
    }

    fun toggleMute(): Boolean {
        val next = !_state.value.isMuted
        audioDecoder.setMuted(next)
        _state.update { it.copy(isMuted = next) }
        return next
    }

    fun disconnectClient() {
        ioExecutor.execute {
            airPlayServer?.disconnectAllClients()
        }
        videoDecoder.stop()
        audioDecoder.stop()
        _state.update { it.copy(isMirroring = false, connectedDeviceName = null) }
        updateNotification()
    }

    fun updateSettings(
        receiverName: String? = null,
        discoveryEnabled: Boolean? = null,
        passcodeEnabled: Boolean? = null,
        passcode: String? = null,
        quality: MirrorQuality? = null
    ) {
        val updated = configStore.update(
            receiverName = receiverName,
            discoveryEnabled = discoveryEnabled,
            passcodeEnabled = passcodeEnabled,
            passcode = passcode,
            quality = quality
        )
        applyNewSettings(updated)
    }

    fun resetSettingsToDefaults() {
        applyNewSettings(configStore.resetToDefaults())
    }

    fun restartDiscovery() {
        ioExecutor.execute {
            refreshMdnsLocked()
        }
    }

    private fun applyNewSettings(updated: AirPlaySettings) {
        settings = updated
        syncSettingsToState()
        updateNotification()
        ioExecutor.execute {
            refreshMdnsLocked()
        }
    }

    private fun syncSettingsToState() {
        val s = settings
        _state.update {
            it.copy(
                receiverName = s.receiverName,
                discoveryEnabled = s.discoveryEnabled,
                passcodeEnabled = s.passcodeEnabled,
                passcode = s.passcode,
                quality = s.quality
            )
        }
    }

    private fun startServerAndDiscovery() {
        ioExecutor.execute {
            val server = AirPlayServer(
                settingsProvider = { settings },
                identity = identity,
                callbacks = sessionCallbacks
            )
            airPlayServer = server
            server.start()
            _state.update { it.copy(port = server.listenPort) }
            refreshMdnsLocked()
        }
    }

    private fun refreshMdnsLocked() {
        val server = airPlayServer ?: return
        val current = settings
        if (!current.discoveryEnabled) {
            mdnsAdvertiser.stop()
            val ip = MdnsAdvertiser.findLocalIpv4Address()?.hostAddress
            _state.update { it.copy(isAdvertising = false, localIp = ip) }
            return
        }

        val ip = mdnsAdvertiser.start(current, identity, server.listenPort)
        _state.update {
            it.copy(
                localIp = ip,
                isAdvertising = ip != null
            )
        }
    }

    private val sessionCallbacks = object : AirPlaySessionCallbacks {
        override fun onClientConnected(clientName: String, clientAddress: String) {
            Log.i(TAG, "Client connected: $clientName ($clientAddress)")
            _state.update {
                it.copy(
                    isMirroring = true,
                    connectedDeviceName = clientName
                )
            }
            updateNotification()
            // Bring mirroring UI to front if the user pressed Home/Back earlier
            val bringToFront = Intent(this@AirPlayService, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            try {
                startActivity(bringToFront)
            } catch (_: Exception) {
            }
        }

        override fun onClientDisconnected() {
            Log.i(TAG, "Client disconnected")
            videoDecoder.stop()
            audioDecoder.stop()
            _state.update {
                it.copy(
                    isMirroring = false,
                    connectedDeviceName = null
                )
            }
            updateNotification()
        }

        override fun onVolumeChanged(volumeDb: Float) {
            audioDecoder.setVolumeDb(volumeDb)
        }

        override fun onVideoConfig(config: VideoCodecConfig) {
            videoDecoder.configure(config)
        }

        override fun onVideoFrame(annexBData: ByteArray, presentationTimeUs: Long) {
            videoDecoder.submitFrame(annexBData, presentationTimeUs)
        }

        override fun onVideoStopped() {
            videoDecoder.stop()
        }

        override fun onAudioStart(config: AudioStreamConfig) {
            audioDecoder.start(config)
        }

        override fun onAudioPacket(decodedPayload: ByteArray, rtpTimestamp: Long) {
            audioDecoder.submitPacket(decodedPayload, rtpTimestamp)
        }

        override fun onAudioStop() {
            audioDecoder.stop()
        }
    }

    private fun registerNetworkRecovery() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                restartDiscovery()
            }

            override fun onLost(network: Network) {
                restartDiscovery()
            }
        }
        networkCallback = cb
        try {
            cm.registerNetworkCallback(request, cb)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register network callback", e)
        }
    }

    private fun unregisterNetworkRecovery() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notification_channel_desc)
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }

    private fun updateNotification() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val st = _state.value
        nm.notify(NOTIFICATION_ID, buildNotification(st.receiverName, st.connectedDeviceName))
    }

    private fun buildNotification(receiverName: String, connectedDevice: String?): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val contentText = if (connectedDevice != null) {
            getString(R.string.notification_mirroring, connectedDevice)
        } else {
            getString(R.string.notification_ready, receiverName)
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_airplay_tv)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val TAG = "AirPlayService"
        private const val CHANNEL_ID = "airplay_receiver_channel"
        private const val NOTIFICATION_ID = 1001
    }
}
