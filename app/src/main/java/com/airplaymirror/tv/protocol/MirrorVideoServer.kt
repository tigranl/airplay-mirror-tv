package com.airplaymirror.tv.protocol

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.concurrent.thread

data class VideoCodecConfig(
    val sps: ByteArray,
    val pps: ByteArray,
    val width: Int,
    val height: Int,
    val naluLengthSize: Int = 4
)

interface VideoStreamListener {
    fun onVideoConfig(config: VideoCodecConfig)
    fun onVideoFrame(annexBData: ByteArray, presentationTimeUs: Long)
    fun onVideoStopped()
}

/**
 * TCP receiver for AirPlay screen mirroring video (stream type 110).
 * Reads 128-byte AirPlay headers, parses unencrypted avcC SPS/PPS headers (type 1),
 * decrypts continuous AES-128-CTR H.264 payloads (type 0), and converts AVCC
 * length-prefixed NALUs to Annex-B start codes for Android MediaCodec.
 */
class MirrorVideoServer(
    private val aesKey: ByteArray,
    private val streamConnectionId: Long,
    private val listener: VideoStreamListener,
    private val ecdhSecret: ByteArray? = null
) : Closeable {

    private val serverSocket = ServerSocket().apply {
        reuseAddress = true
        bind(InetSocketAddress("0.0.0.0", 0))
    }

    val localPort: Int = serverSocket.localPort

    @Volatile
    private var running = false
    @Volatile
    private var clientSocket: Socket? = null
    private var worker: Thread? = null

    fun start() {
        if (running) return
        running = true
        worker = thread(isDaemon = true, name = "AirPlay-Video-$localPort") {
            try {
                val client = serverSocket.accept()
                client.tcpNoDelay = true
                clientSocket = client
                handleClient(client)
            } catch (_: Exception) {
                // Socket closed or client disconnected
            } finally {
                listener.onVideoStopped()
            }
        }
    }

    private fun handleClient(socket: Socket) {
        val input = BufferedInputStream(socket.getInputStream(), 256 * 1024)
        val decryptor = AirPlayVideoDecryptor(aesKey, streamConnectionId, ecdhSecret)
        var naluLengthSize = 4
        var firstNtpUs = -1L
        var pendingCsd: ByteArray? = null
        var badFrameLogs = 0
        var truncatedFrameLogs = 0
        var decodedFrameCount = 0

        while (running && !socket.isClosed) {
            val header = try {
                RtspHttpParser.readExact(input, HEADER_SIZE)
            } catch (_: EOFException) {
                break
            }

            val bb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            val payloadSize = bb.getInt(0)
            // Byte 4 is the payload type; byte 5 carries flags (e.g. 0x10 on IDR keyframes)
            val payloadType = header[4].toInt() and 0xFF
            val ntpTimestamp = bb.getLong(8)
            val widthSource = bb.getFloat(16).toInt()
            val heightSource = bb.getFloat(20).toInt()
            val displayWidth = bb.getFloat(40).toInt()
            val displayHeight = bb.getFloat(44).toInt()

            if (payloadSize < 0 || payloadSize > MAX_VIDEO_PACKET_BYTES) {
                break
            }

            val payload = if (payloadSize > 0) {
                RtspHttpParser.readExact(input, payloadSize)
            } else {
                ByteArray(0)
            }

            when (payloadType) {
                PAYLOAD_TYPE_CODEC_CONFIG -> {
                    val width = when {
                        widthSource > 0 -> widthSource
                        displayWidth > 0 -> displayWidth
                        else -> 1920
                    }
                    val height = when {
                        heightSource > 0 -> heightSource
                        displayHeight > 0 -> displayHeight
                        else -> 1080
                    }
                    parseAvcC(payload, width, height)?.let { cfg ->
                        naluLengthSize = cfg.naluLengthSize
                        pendingCsd = cfg.sps + cfg.pps
                        listener.onVideoConfig(cfg)
                    }
                }

                PAYLOAD_TYPE_VIDEO_FRAME -> {
                    if (payload.isNotEmpty()) {
                        val decrypted = decryptor.decrypt(payload)
                        val annexB = avccToAnnexB(decrypted, naluLengthSize)
                        if (annexB.isNotEmpty()) {
                            if (naluLengthSize == 4 && annexB.size != decrypted.size && truncatedFrameLogs < 5) {
                                truncatedFrameLogs++
                                logWarn(
                                    "Partial AVCC parse: consumed ${annexB.size}/${decrypted.size}B (flag=0x%02x)".format(header[5])
                                )
                            }
                            if (decodedFrameCount < 5) {
                                decodedFrameCount++
                                val nalType = if (annexB.size > 4) annexB[4].toInt() and 0x1F else -1
                                logInfo(
                                    "Frame #$decodedFrameCount: ${annexB.size}B flag=0x%02x nalType=$nalType".format(header[5])
                                )
                            }
                            val frameBytes = pendingCsd?.let { csd ->
                                pendingCsd = null
                                csd + annexB
                            } ?: annexB
                            val ptsUs = ntpToMicros(ntpTimestamp)
                            if (firstNtpUs < 0) firstNtpUs = ptsUs
                            val relativePts = (ptsUs - firstNtpUs).coerceAtLeast(0L)
                            listener.onVideoFrame(frameBytes, relativePts)
                        } else if (badFrameLogs < 3) {
                            badFrameLogs++
                            val head = decrypted.take(8).joinToString(" ") { "%02x".format(it) }
                            logWarn("Dropped undecodable video packet (${payload.size}B, head=$head)")
                        }
                    }
                }

                PAYLOAD_TYPE_HEARTBEAT, PAYLOAD_TYPE_STREAM_REPORT -> {
                    // Keepalive / telemetry packet
                }
            }
        }
    }

    override fun close() {
        running = false
        try {
            clientSocket?.close()
        } catch (_: Exception) {
        }
        try {
            serverSocket.close()
        } catch (_: Exception) {
        }
        worker?.interrupt()
    }

    companion object {
        private const val TAG = "MirrorVideoServer"
        const val HEADER_SIZE = 128

        private fun logInfo(msg: String) {
            try {
                android.util.Log.i(TAG, msg)
            } catch (_: Throwable) {
            }
        }

        private fun logWarn(msg: String) {
            try {
                android.util.Log.w(TAG, msg)
            } catch (_: Throwable) {
            }
        }
        const val PAYLOAD_TYPE_VIDEO_FRAME = 0
        const val PAYLOAD_TYPE_CODEC_CONFIG = 1
        const val PAYLOAD_TYPE_HEARTBEAT = 2
        const val PAYLOAD_TYPE_STREAM_REPORT = 5
        private const val MAX_VIDEO_PACKET_BYTES = 8 * 1024 * 1024 // 8 MB safety bound

        fun ntpToMicros(ntp: Long): Long {
            val seconds = (ntp ushr 32) and 0xFFFFFFFFL
            val fraction = ntp and 0xFFFFFFFFL
            return seconds * 1_000_000L + ((fraction * 1_000_000L) ushr 32)
        }

        /**
         * Parses an ISO/IEC 14496-15 AVCDecoderConfigurationRecord (avcC) payload into
         * Annex-B prefixed SPS and PPS buffers for MediaCodec csd-0 / csd-1.
         */
        fun parseAvcC(data: ByteArray, fallbackWidth: Int, fallbackHeight: Int): VideoCodecConfig? {
            if (data.size < 8) return null
            val naluLengthSize = (data[4].toInt() and 0x03) + 1
            var offset = 5
            val numSps = data[offset++].toInt() and 0x1F
            if (numSps == 0 || offset + 2 > data.size) return null

            val spsLen = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            offset += 2
            if (spsLen <= 0 || offset + spsLen > data.size) return null
            val rawSps = data.copyOfRange(offset, offset + spsLen)
            offset += spsLen

            // Skip any extra SPS entries
            for (i in 1 until numSps) {
                if (offset + 2 > data.size) return null
                val len = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
                offset += 2 + len
            }

            if (offset >= data.size) return null
            val numPps = data[offset++].toInt() and 0xFF
            if (numPps == 0 || offset + 2 > data.size) return null

            val ppsLen = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            offset += 2
            if (ppsLen <= 0 || offset + ppsLen > data.size) return null
            val rawPps = data.copyOfRange(offset, offset + ppsLen)

            val startCode = byteArrayOf(0x00, 0x00, 0x00, 0x01)
            return VideoCodecConfig(
                sps = startCode + rawSps,
                pps = startCode + rawPps,
                width = fallbackWidth,
                height = fallbackHeight,
                naluLengthSize = naluLengthSize
            )
        }

        /**
         * Converts AVCC length-prefixed NALUs into Annex-B (0x00 0x00 0x00 0x01) format.
         */
        fun avccToAnnexB(data: ByteArray, naluLengthSize: Int = 4): ByteArray {
            if (naluLengthSize == 4) {
                // Fast path: replace 4-byte BE length prefixes in-place with 00 00 00 01
                val out = data.copyOf()
                var pos = 0
                var wroteAny = false
                while (pos + 4 <= out.size) {
                    val naluLen = ((out[pos].toInt() and 0xFF) shl 24) or
                        ((out[pos + 1].toInt() and 0xFF) shl 16) or
                        ((out[pos + 2].toInt() and 0xFF) shl 8) or
                        (out[pos + 3].toInt() and 0xFF)
                    if (naluLen <= 0 || pos + 4 + naluLen > out.size) {
                        break
                    }
                    out[pos] = 0x00
                    out[pos + 1] = 0x00
                    out[pos + 2] = 0x00
                    out[pos + 3] = 0x01
                    pos += 4 + naluLen
                    wroteAny = true
                }
                return if (wroteAny) out.copyOf(pos) else ByteArray(0)
            }

            val result = ArrayList<Byte>(data.size + 16)
            var pos = 0
            while (pos + naluLengthSize <= data.size) {
                var naluLen = 0
                for (i in 0 until naluLengthSize) {
                    naluLen = (naluLen shl 8) or (data[pos + i].toInt() and 0xFF)
                }
                pos += naluLengthSize
                if (naluLen <= 0 || pos + naluLen > data.size) break
                result.add(0x00)
                result.add(0x00)
                result.add(0x00)
                result.add(0x01)
                for (i in 0 until naluLen) {
                    result.add(data[pos + i])
                }
                pos += naluLen
            }
            return result.toByteArray()
        }
    }
}
