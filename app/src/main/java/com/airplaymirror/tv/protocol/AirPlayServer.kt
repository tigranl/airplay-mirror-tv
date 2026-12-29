package com.airplaymirror.tv.protocol

import com.dd.plist.BinaryPropertyListParser
import com.dd.plist.BinaryPropertyListWriter
import com.dd.plist.NSArray
import com.dd.plist.NSData
import com.dd.plist.NSDictionary
import com.dd.plist.NSNumber
import com.dd.plist.NSString
import java.io.BufferedInputStream
import java.io.Closeable
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

interface AirPlaySessionCallbacks : VideoStreamListener, AudioStreamListener {
    fun onClientConnected(clientName: String, clientAddress: String)
    fun onClientDisconnected()
    fun onVolumeChanged(volumeDb: Float)
}

/**
 * Core AirPlay Mirroring HTTP/RTSP TCP server (binds 0.0.0.0:7000).
 * Implements /info, /pair-setup, /pair-verify, /fp-setup, OPTIONS, SETUP (FairPlay + video + audio),
 * RECORD, GET_PARAMETER, SET_PARAMETER, FLUSH, /feedback, TEARDOWN, and optional Digest passcode auth.
 */
class AirPlayServer(
    private val settingsProvider: () -> AirPlaySettings,
    private val identity: AirPlayIdentity,
    private val callbacks: AirPlaySessionCallbacks,
    private val fairPlayFactory: () -> FairPlaySession = { FairPlay() },
    preferredPort: Int = AirPlayConfigStore.AIRPLAY_PORT
) : Closeable {

    private val serverSocket = ServerSocket().apply {
        reuseAddress = true
        try {
            bind(InetSocketAddress("0.0.0.0", preferredPort))
        } catch (_: Exception) {
            bind(InetSocketAddress("0.0.0.0", 0))
        }
    }

    val listenPort: Int = serverSocket.localPort

    @Volatile
    private var running = false
    private var acceptThread: Thread? = null
    private val activeConnections = CopyOnWriteArrayList<ClientConnection>()

    fun start() {
        if (running) return
        running = true
        acceptThread = thread(isDaemon = true, name = "AirPlay-Accept-$listenPort") {
            while (running && !serverSocket.isClosed) {
                try {
                    val socket = serverSocket.accept()
                    socket.tcpNoDelay = true
                    socket.keepAlive = true
                    val conn = ClientConnection(socket)
                    activeConnections.add(conn)
                    conn.start()
                } catch (_: Exception) {
                    if (!running) break
                }
            }
        }
    }

    fun disconnectAllClients() {
        val snapshot = activeConnections.toList()
        activeConnections.clear()
        snapshot.forEach { it.close() }
    }

    override fun close() {
        running = false
        disconnectAllClients()
        try {
            serverSocket.close()
        } catch (_: Exception) {
        }
        acceptThread?.interrupt()
    }

    private inner class ClientConnection(private val socket: Socket) : Closeable {
        private val pairVerify = PairVerifySession(identity)
        private val fairPlay: FairPlaySession = fairPlayFactory()
        private val authNonce = AirPlayCrypto.randomNonceHex()

        @Volatile
        private var authenticated = false
        private var aesKey: ByteArray? = null
        private var aesIv: ByteArray? = null
        private var timingServer: TimingServer? = null
        private var eventServerSocket: ServerSocket? = null
        private var eventClientSocket: Socket? = null
        private var videoServer: MirrorVideoServer? = null
        private var audioServer: MirrorAudioServer? = null
        private var currentVolumeDb: Float = 0.0f
        private var notifiedConnected = false
        private var clientName: String = socket.inetAddress.hostAddress ?: "Apple Device"
        private var worker: Thread? = null

        fun start() {
            worker = thread(isDaemon = true, name = "AirPlay-Client-${socket.port}") {
                try {
                    val input = BufferedInputStream(socket.getInputStream(), 64 * 1024)
                    val output = socket.getOutputStream()

                    while (running && !socket.isClosed) {
                        val req = RtspHttpParser.readRequest(input) ?: break
                        val resp = handleRequest(req)
                        resp.writeTo(output)
                    }
                } catch (_: Exception) {
                    // Normal disconnect or timeout
                } finally {
                    close()
                }
            }
        }

        private fun handleRequest(req: ProtocolRequest): ProtocolResponse {
            val settings = settingsProvider()
            val protocol = if (req.isRtsp) "RTSP/1.0" else "HTTP/1.1"
            val baseHeaders = linkedMapOf<String, String>()
            req.cseq?.let { baseHeaders["CSeq"] = it }
            baseHeaders["Server"] = "AirTunes/${AirPlayConfigStore.SOURCE_VERSION}"

            val path = normalizePath(req.uri)

            // Optional passcode enforcement via RFC 2617 Digest auth on pairing & SETUP
            if (settings.passcodeEnabled && requiresAuth(req.method, path) && !authenticated) {
                val ok = AirPlayCrypto.verifyDigestAuth(
                    authorizationHeader = req.header("authorization"),
                    method = req.method,
                    expectedPassword = settings.passcode,
                    expectedNonce = authNonce
                )
                if (!ok) {
                    baseHeaders["WWW-Authenticate"] = "Digest realm=\"raop\", nonce=\"$authNonce\""
                    return ProtocolResponse(protocol, 401, "Unauthorized", baseHeaders)
                }
                authenticated = true
            }

            return when {
                req.method == "GET" && path == "/info" -> {
                    val plist = buildInfoPlist(settings, identity)
                    baseHeaders["Content-Type"] = "application/x-apple-binary-plist"
                    ProtocolResponse(protocol, 200, "OK", baseHeaders, plist)
                }

                req.method == "POST" && path == "/pair-setup" -> {
                    baseHeaders["Content-Type"] = "application/octet-stream"
                    ProtocolResponse(protocol, 200, "OK", baseHeaders, identity.publicKeyBytes)
                }

                req.method == "POST" && path == "/pair-verify" -> {
                    val reply = pairVerify.handlePairVerify(req.body)
                    if (reply == null) {
                        ProtocolResponse(protocol, 401, "Unauthorized", baseHeaders)
                    } else {
                        baseHeaders["Content-Type"] = "application/octet-stream"
                        ProtocolResponse(protocol, 200, "OK", baseHeaders, reply)
                    }
                }

                req.method == "POST" && path == "/fp-setup" -> {
                    val reply = fairPlay.setup(req.body)
                    if (reply == null) {
                        ProtocolResponse(protocol, 400, "Bad Request", baseHeaders)
                    } else {
                        baseHeaders["Content-Type"] = "application/octet-stream"
                        ProtocolResponse(protocol, 200, "OK", baseHeaders, reply)
                    }
                }

                req.method == "OPTIONS" -> {
                    baseHeaders["Public"] =
                        "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, GET_PARAMETER, SET_PARAMETER, POST, GET"
                    ProtocolResponse(protocol, 200, "OK", baseHeaders)
                }

                req.method == "SETUP" -> handleSetup(req, protocol, baseHeaders)

                req.method == "RECORD" -> {
                    baseHeaders["Audio-Latency"] = "0"
                    ProtocolResponse(protocol, 200, "OK", baseHeaders)
                }

                req.method == "GET_PARAMETER" -> {
                    val bodyStr = String(req.body, Charsets.UTF_8)
                    val responseBody = if (bodyStr.contains("volume", ignoreCase = true)) {
                        "volume: %.6f\r\n".format(currentVolumeDb).toByteArray(Charsets.UTF_8)
                    } else {
                        ByteArray(0)
                    }
                    baseHeaders["Content-Type"] = "text/parameters"
                    ProtocolResponse(protocol, 200, "OK", baseHeaders, responseBody)
                }

                req.method == "SET_PARAMETER" -> {
                    val bodyStr = String(req.body, Charsets.UTF_8)
                    val volLine = bodyStr.lines().firstOrNull { it.startsWith("volume:", ignoreCase = true) }
                    if (volLine != null) {
                        volLine.substringAfter(':').trim().toFloatOrNull()?.let { db ->
                            currentVolumeDb = db
                            callbacks.onVolumeChanged(db)
                        }
                    }
                    ProtocolResponse(protocol, 200, "OK", baseHeaders)
                }

                req.method == "FLUSH" -> {
                    audioServer?.resetSequence()
                    ProtocolResponse(protocol, 200, "OK", baseHeaders)
                }

                req.method == "POST" && path == "/feedback" -> {
                    ProtocolResponse(protocol, 200, "OK", baseHeaders)
                }

                req.method == "TEARDOWN" -> handleTeardown(req, protocol, baseHeaders)

                else -> ProtocolResponse(protocol, 200, "OK", baseHeaders)
            }
        }

        private fun handleSetup(
            req: ProtocolRequest,
            protocol: String,
            headers: LinkedHashMap<String, String>
        ): ProtocolResponse {
            val dict = parsePlistDict(req.body)
                ?: return ProtocolResponse(protocol, 400, "Bad Request", headers)

            // Update friendly sender name if provided by iOS/macOS
            (dict["name"] as? NSString)?.content?.takeIf { it.isNotBlank() }?.let {
                clientName = it
            }

            // Stage 1 SETUP: FairPlay encrypted AES key (ekey) + IV (eiv) + timing/event ports
            val ekeyObj = dict["ekey"] as? NSData
            val eivObj = dict["eiv"] as? NSData
            if (ekeyObj != null && eivObj != null) {
                val decryptedKey = fairPlay.decryptKey(ekeyObj.bytes())
                    ?: return ProtocolResponse(protocol, 400, "Bad Request", headers)
                aesKey = decryptedKey
                aesIv = eivObj.bytes().copyOf(16)

                val timing = timingServer ?: TimingServer().also {
                    it.start()
                    timingServer = it
                }
                val eventPort = ensureEventServer()

                val replyDict = NSDictionary().apply {
                    put("eventPort", eventPort)
                    put("timingPort", timing.localPort)
                }
                headers["Content-Type"] = "application/x-apple-binary-plist"
                return ProtocolResponse(
                    protocol,
                    200,
                    "OK",
                    headers,
                    BinaryPropertyListWriter.writeToArray(replyDict)
                )
            }

            // Stage 2/3 SETUP: stream definitions (type 110 = video mirroring, type 96 = audio)
            val streamsObj = dict["streams"] as? NSArray
            if (streamsObj != null) {
                val replyStreams = mutableListOf<NSDictionary>()
                for (item in streamsObj.array) {
                    val sDict = item as? NSDictionary ?: continue
                    val type = (sDict["type"] as? NSNumber)?.intValue() ?: continue

                    when (type) {
                        STREAM_TYPE_VIDEO -> {
                            val key = aesKey ?: continue
                            val streamConnId = (sDict["streamConnectionID"] as? NSNumber)?.longValue() ?: 0L
                            videoServer?.close()
                            val vServer = MirrorVideoServer(
                                aesKey = key,
                                streamConnectionId = streamConnId,
                                listener = callbacks,
                                ecdhSecret = pairVerify.ecdhSecret
                            )
                            vServer.start()
                            videoServer = vServer
                            notifyClientConnectedIfNeeded()

                            replyStreams.add(
                                NSDictionary().apply {
                                    put("dataPort", vServer.localPort)
                                    put("type", STREAM_TYPE_VIDEO)
                                }
                            )
                        }

                        STREAM_TYPE_AUDIO -> {
                            val ct = (sDict["ct"] as? NSNumber)?.intValue() ?: AudioCodecType.AAC_ELD.ctValue
                            val sr = (sDict["sr"] as? NSNumber)?.intValue() ?: 44100
                            val spf = (sDict["spf"] as? NSNumber)?.intValue() ?: 480
                            val audioCfg = AudioStreamConfig(
                                codec = AudioCodecType.fromCt(ct),
                                sampleRate = sr,
                                channels = 2,
                                samplesPerFrame = spf
                            )
                            val key = aesKey
                            val iv = aesIv
                            val audioDecryptor = if (key != null && iv != null) {
                                AirPlayAudioDecryptor(key, pairVerify.ecdhSecret, iv)
                            } else {
                                null
                            }

                            val remoteCtrlPort = (sDict["controlPort"] as? NSNumber)?.intValue() ?: 0
                            val remoteCtrlAddr = if (remoteCtrlPort > 0) {
                                InetSocketAddress(socket.inetAddress, remoteCtrlPort)
                            } else {
                                null
                            }

                            audioServer?.close()
                            val aServer = MirrorAudioServer(audioCfg, audioDecryptor, callbacks, remoteCtrlAddr)
                            aServer.start()
                            audioServer = aServer
                            notifyClientConnectedIfNeeded()

                            replyStreams.add(
                                NSDictionary().apply {
                                    put("dataPort", aServer.dataPort)
                                    put("controlPort", aServer.controlPort)
                                    put("type", STREAM_TYPE_AUDIO)
                                }
                            )
                        }
                    }
                }

                val replyDict = NSDictionary().apply {
                    put("streams", NSArray(*replyStreams.toTypedArray()))
                }
                headers["Content-Type"] = "application/x-apple-binary-plist"
                return ProtocolResponse(
                    protocol,
                    200,
                    "OK",
                    headers,
                    BinaryPropertyListWriter.writeToArray(replyDict)
                )
            }

            return ProtocolResponse(protocol, 200, "OK", headers)
        }

        private fun handleTeardown(
            req: ProtocolRequest,
            protocol: String,
            headers: LinkedHashMap<String, String>
        ): ProtocolResponse {
            val dict = if (req.body.isNotEmpty()) parsePlistDict(req.body) else null
            val streamsObj = dict?.get("streams") as? NSArray

            if (streamsObj != null && streamsObj.count() > 0) {
                for (item in streamsObj.array) {
                    val type = ((item as? NSDictionary)?.get("type") as? NSNumber)?.intValue()
                    when (type) {
                        STREAM_TYPE_VIDEO -> {
                            videoServer?.close()
                            videoServer = null
                        }
                        STREAM_TYPE_AUDIO -> {
                            audioServer?.close()
                            audioServer = null
                        }
                    }
                }
                if (videoServer == null && audioServer == null && notifiedConnected) {
                    notifiedConnected = false
                    callbacks.onClientDisconnected()
                }
            } else {
                tearDownStreams()
            }

            return ProtocolResponse(protocol, 200, "OK", headers)
        }

        private fun ensureEventServer(): Int {
            eventServerSocket?.let { if (!it.isClosed) return it.localPort }
            val ss = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress("0.0.0.0", 0))
            }
            eventServerSocket = ss
            thread(isDaemon = true, name = "AirPlay-Event-${ss.localPort}") {
                try {
                    val client = ss.accept()
                    eventClientSocket = client
                    val buf = ByteArray(1024)
                    val input = client.getInputStream()
                    while (running && !client.isClosed) {
                        if (input.read(buf) < 0) break
                    }
                } catch (_: Exception) {
                }
            }
            return ss.localPort
        }

        private fun notifyClientConnectedIfNeeded() {
            if (!notifiedConnected) {
                notifiedConnected = true
                callbacks.onClientConnected(clientName, socket.inetAddress.hostAddress ?: "")
            }
        }

        private fun tearDownStreams() {
            videoServer?.close()
            videoServer = null
            audioServer?.close()
            audioServer = null
            timingServer?.close()
            timingServer = null
            try {
                eventClientSocket?.close()
            } catch (_: Exception) {
            }
            try {
                eventServerSocket?.close()
            } catch (_: Exception) {
            }
            eventClientSocket = null
            eventServerSocket = null
            if (notifiedConnected) {
                notifiedConnected = false
                callbacks.onClientDisconnected()
            }
        }

        override fun close() {
            activeConnections.remove(this)
            tearDownStreams()
            fairPlay.close()
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    companion object {
        const val STREAM_TYPE_AUDIO = 96
        const val STREAM_TYPE_VIDEO = 110

        fun normalizePath(uri: String): String {
            if (uri.startsWith("/")) return uri.substringBefore('?')
            val schemeIdx = uri.indexOf("://")
            if (schemeIdx >= 0) {
                val slashIdx = uri.indexOf('/', schemeIdx + 3)
                return if (slashIdx >= 0) uri.substring(slashIdx).substringBefore('?') else "/"
            }
            return uri.substringBefore('?')
        }

        fun requiresAuth(method: String, path: String): Boolean {
            return method == "SETUP" ||
                method == "RECORD" ||
                (method == "POST" && (path == "/pair-verify" || path == "/fp-setup"))
        }

        fun parsePlistDict(bytes: ByteArray): NSDictionary? {
            if (bytes.isEmpty()) return null
            return try {
                BinaryPropertyListParser.parse(bytes) as? NSDictionary
            } catch (_: Throwable) {
                null
            }
        }

        fun buildInfoPlist(settings: AirPlaySettings, identity: AirPlayIdentity): ByteArray {
            val features64 = (AirPlayConfigStore.FEATURES_HIGH shl 32) or AirPlayConfigStore.FEATURES_LOW
            val statusFlags = if (settings.passcodeEnabled) 0x84 else 0x4

            val display = NSDictionary().apply {
                put("uuid", "e5f7a68d-7b0f-4305-984b-974f677a150b")
                put("widthPhysical", false)
                put("heightPhysical", false)
                put("width", settings.quality.width)
                put("height", settings.quality.height)
                put("widthPixels", settings.quality.width)
                put("heightPixels", settings.quality.height)
                put("refreshRate", settings.quality.refreshRate.toDouble())
                put("maxFPS", settings.quality.refreshRate)
                put("overscanned", false)
                put("rotation", false)
                put("features", 0x1E)
            }

            val audioFormat1 = NSDictionary().apply {
                put("type", 100)
                put("audioInputFormats", 0x03FFFFFC)
                put("audioOutputFormats", 0x03FFFFFC)
            }
            val audioFormat2 = NSDictionary().apply {
                put("type", 101)
                put("audioInputFormats", 0x03FFFFFC)
                put("audioOutputFormats", 0x03FFFFFC)
            }

            val audioLatency1 = NSDictionary().apply {
                put("type", 100)
                put("audioType", "default")
                put("inputLatencyMicros", 0)
                put("outputLatencyMicros", 0)
            }
            val audioLatency2 = NSDictionary().apply {
                put("type", 101)
                put("audioType", "default")
                put("inputLatencyMicros", 0)
                put("outputLatencyMicros", 0)
            }

            val info = NSDictionary().apply {
                put("deviceID", settings.macColonHex)
                put("macAddress", settings.macColonHex)
                put("model", AirPlayConfigStore.MODEL)
                put("name", settings.receiverName)
                put("sourceVersion", AirPlayConfigStore.SOURCE_VERSION)
                put("vv", 2)
                put("features", features64)
                put("statusFlags", statusFlags)
                put("keepAliveLowPower", true)
                put("keepAliveSendStatsAsBody", true)
                put("pi", settings.devicePi)
                put("pk", NSData(identity.publicKeyBytes))
                put("displays", NSArray(display))
                put("audioFormats", NSArray(audioFormat1, audioFormat2))
                put("audioLatencies", NSArray(audioLatency1, audioLatency2))
            }

            return BinaryPropertyListWriter.writeToArray(info)
        }
    }
}
