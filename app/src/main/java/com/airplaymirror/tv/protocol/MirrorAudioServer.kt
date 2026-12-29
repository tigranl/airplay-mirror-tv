package com.airplaymirror.tv.protocol

import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import kotlin.concurrent.thread

enum class AudioCodecType(val ctValue: Int) {
    PCM(1),
    ALAC(2),
    AAC_LC(4),
    AAC_ELD(8);

    companion object {
        fun fromCt(ct: Int): AudioCodecType = entries.firstOrNull { it.ctValue == ct } ?: AAC_ELD
    }
}

data class AudioStreamConfig(
    val codec: AudioCodecType,
    val sampleRate: Int = 44100,
    val channels: Int = 2,
    val samplesPerFrame: Int = 480
)

interface AudioStreamListener {
    fun onAudioStart(config: AudioStreamConfig)
    fun onAudioPacket(decodedPayload: ByteArray, rtpTimestamp: Long)
    fun onAudioStop()
}

/**
 * Small 16-bit RTP sequence reorder buffer for UDP AirPlay audio packets.
 * Emits packets strictly in sequence order, triggers RTCP PT 85 resend requests on gaps,
 * and skips unrecoverable gaps once the reorder window fills so playback never stalls.
 */
internal class RtpAudioReorderBuffer(
    private val maxWindow: Int = 10,
    private val onRequestResend: (missingSeq: Int, count: Int) -> Unit = { _, _ -> },
    private val onEmit: (payload: ByteArray, rtpTimestamp: Long) -> Unit
) {
    private data class Entry(val payload: ByteArray, val rtpTimestamp: Long)

    private val pending = HashMap<Int, Entry>()
    private var nextSeq = -1
    private var lastResendSeq = -1
    var skippedPackets = 0
        private set
    var reorderedPackets = 0
        private set

    @Synchronized
    fun reset() {
        pending.clear()
        nextSeq = -1
        lastResendSeq = -1
    }

    @Synchronized
    fun push(seq: Int, payload: ByteArray, rtpTimestamp: Long) {
        val maskedSeq = seq and 0xFFFF
        if (nextSeq < 0) {
            nextSeq = (maskedSeq + 1) and 0xFFFF
            onEmit(payload, rtpTimestamp)
            return
        }

        val diff = seqDiff(maskedSeq, nextSeq)
        when {
            diff == 0 -> {
                onEmit(payload, rtpTimestamp)
                nextSeq = (nextSeq + 1) and 0xFFFF
                drainConsecutive()
            }
            diff in 1..MAX_GAP -> {
                if (!pending.containsKey(maskedSeq)) {
                    pending[maskedSeq] = Entry(payload, rtpTimestamp)
                    reorderedPackets++
                }
                if (lastResendSeq != nextSeq) {
                    lastResendSeq = nextSeq
                    onRequestResend(nextSeq, diff.coerceAtMost(8))
                }
                // Advance past unrecoverable loss once the reorder window fills
                while (pending.size >= maxWindow && !pending.containsKey(nextSeq)) {
                    nextSeq = (nextSeq + 1) and 0xFFFF
                    skippedPackets++
                    drainConsecutive()
                }
            }
            diff > MAX_GAP || diff < -MAX_GAP -> {
                // Large jump (stream restart / FLUSH)
                pending.clear()
                lastResendSeq = -1
                nextSeq = (maskedSeq + 1) and 0xFFFF
                onEmit(payload, rtpTimestamp)
            }
            // diff in -MAX_GAP..-1: late or duplicate packet, ignore
        }
    }

    private fun drainConsecutive() {
        while (true) {
            val entry = pending.remove(nextSeq) ?: break
            onEmit(entry.payload, entry.rtpTimestamp)
            nextSeq = (nextSeq + 1) and 0xFFFF
        }
        if (pending.isEmpty()) {
            lastResendSeq = -1
        }
    }

    companion object {
        private const val MAX_GAP = 48

        /** Signed 16-bit wrapping sequence difference (a - b) in [-32768, 32767]. */
        fun seqDiff(a: Int, b: Int): Int {
            var d = (a - b) and 0xFFFF
            if (d >= 0x8000) d -= 0x10000
            return d
        }
    }
}

/**
 * UDP receiver for AirPlay mirroring / RAOP audio (stream type 96).
 * Decrypts per-packet AES-128-CBC RTP payloads, reorders UDP packets by 16-bit sequence number,
 * requests RTCP PT 85 retransmits on packet loss, and forwards ordered frames to AudioDecoder.
 */
class MirrorAudioServer(
    private val config: AudioStreamConfig,
    private val decryptor: AirPlayAudioDecryptor?,
    private val listener: AudioStreamListener,
    initialRemoteControl: InetSocketAddress? = null
) : Closeable {

    private val dataSocket = DatagramSocket(InetSocketAddress("0.0.0.0", 0)).apply {
        try {
            receiveBufferSize = 256 * 1024
        } catch (_: Exception) {
        }
    }
    private val controlSocket = DatagramSocket(InetSocketAddress("0.0.0.0", 0)).apply {
        try {
            receiveBufferSize = 64 * 1024
        } catch (_: Exception) {
        }
    }

    val dataPort: Int = dataSocket.localPort
    val controlPort: Int = controlSocket.localPort

    @Volatile
    private var running = false
    @Volatile
    private var remoteControlAddr: InetSocketAddress? = initialRemoteControl
    private var controlSeqNum = 0
    private var dataWorker: Thread? = null
    private var controlWorker: Thread? = null
    private var resendRequestsSent = 0
    private var resendPacketsReceived = 0

    private val reorderBuffer = RtpAudioReorderBuffer(
        maxWindow = 6,
        onRequestResend = { missingSeq, count -> sendResendRequest(missingSeq, count) },
        onEmit = { payload, rtpTs -> listener.onAudioPacket(payload, rtpTs) }
    )

    fun resetSequence() {
        reorderBuffer.reset()
    }

    fun start() {
        if (running) return
        running = true
        listener.onAudioStart(config)

        dataWorker = thread(isDaemon = true, name = "AirPlay-AudioData-$dataPort") {
            val buf = ByteArray(4096)
            val packet = DatagramPacket(buf, buf.size)
            while (running && !dataSocket.isClosed) {
                try {
                    dataSocket.receive(packet)
                    val len = packet.length
                    if (len <= RTP_HEADER_SIZE) continue
                    val payloadType = buf[1].toInt() and 0x7F
                    if (payloadType != RTP_PT_AUDIO && payloadType != RTP_PT_RETRANSMIT) continue

                    val isRetransmit = payloadType == RTP_PT_RETRANSMIT
                    val headerBase = if (isRetransmit) 4 else 0
                    val rtpOffset = headerBase + RTP_HEADER_SIZE
                    if (len <= rtpOffset) continue

                    val seq = ((buf[headerBase + 2].toInt() and 0xFF) shl 8) or
                        (buf[headerBase + 3].toInt() and 0xFF)
                    val timestamp = ((buf[headerBase + 4].toLong() and 0xFF) shl 24) or
                        ((buf[headerBase + 5].toLong() and 0xFF) shl 16) or
                        ((buf[headerBase + 6].toLong() and 0xFF) shl 8) or
                        (buf[headerBase + 7].toLong() and 0xFF)

                    val payloadLen = len - rtpOffset
                    val payload = if (decryptor != null) {
                        decryptor.decryptPacket(buf, rtpOffset, payloadLen)
                    } else {
                        buf.copyOfRange(rtpOffset, len)
                    }
                    reorderBuffer.push(seq, payload, timestamp)
                } catch (_: Exception) {
                    if (!running) break
                }
            }
        }

        // Control port receives sync packets (PT 84) and retransmitted audio packets (PT 86)
        controlWorker = thread(isDaemon = true, name = "AirPlay-AudioCtrl-$controlPort") {
            val buf = ByteArray(4096)
            val packet = DatagramPacket(buf, buf.size)
            while (running && !controlSocket.isClosed) {
                try {
                    controlSocket.receive(packet)
                    val addr = packet.address
                    if (addr != null && packet.port > 0) {
                        remoteControlAddr = InetSocketAddress(addr, packet.port)
                    }
                    val len = packet.length
                    if (len > RTP_HEADER_SIZE + 4) {
                        val payloadType = buf[1].toInt() and 0x7F
                        if (payloadType == RTP_PT_RETRANSMIT) {
                            val rtpOffset = RTP_HEADER_SIZE + 4
                            val payloadLen = len - rtpOffset
                            val seq = ((buf[6].toInt() and 0xFF) shl 8) or
                                (buf[7].toInt() and 0xFF)
                            val timestamp = ((buf[8].toLong() and 0xFF) shl 24) or
                                ((buf[9].toLong() and 0xFF) shl 16) or
                                ((buf[10].toLong() and 0xFF) shl 8) or
                                (buf[11].toLong() and 0xFF)
                            val payload = if (decryptor != null) {
                                decryptor.decryptPacket(buf, rtpOffset, payloadLen)
                            } else {
                                buf.copyOfRange(rtpOffset, len)
                            }
                            resendPacketsReceived++
                            reorderBuffer.push(seq, payload, timestamp)
                        }
                    }
                } catch (_: Exception) {
                    if (!running) break
                }
            }
        }
    }

    private fun sendResendRequest(missingSeq: Int, count: Int) {
        val target = remoteControlAddr ?: return
        if (controlSocket.isClosed) return
        try {
            val ourSeq = (controlSeqNum++) and 0xFFFF
            val req = byteArrayOf(
                0x80.toByte(),
                (RTP_PT_RESEND_REQ or 0x80).toByte(),
                ((ourSeq ushr 8) and 0xFF).toByte(),
                (ourSeq and 0xFF).toByte(),
                ((missingSeq ushr 8) and 0xFF).toByte(),
                (missingSeq and 0xFF).toByte(),
                ((count ushr 8) and 0xFF).toByte(),
                (count and 0xFF).toByte()
            )
            controlSocket.send(DatagramPacket(req, req.size, target))
            resendRequestsSent++
            if (resendRequestsSent <= 5 || resendRequestsSent % 25 == 0) {
                logInfo(
                    "Audio RTCP resend #$resendRequestsSent (seq=$missingSeq, count=$count, recovered=$resendPacketsReceived, skipped=${reorderBuffer.skippedPackets})"
                )
            }
        } catch (_: Exception) {
        }
    }

    override fun close() {
        running = false
        try {
            dataSocket.close()
        } catch (_: Exception) {
        }
        try {
            controlSocket.close()
        } catch (_: Exception) {
        }
        dataWorker?.interrupt()
        controlWorker?.interrupt()
        listener.onAudioStop()
    }

    companion object {
        private const val TAG = "MirrorAudioServer"
        private const val RTP_HEADER_SIZE = 12
        private const val RTP_PT_RESEND_REQ = 85
        private const val RTP_PT_RETRANSMIT = 86
        private const val RTP_PT_AUDIO = 96

        private fun logInfo(msg: String) {
            try {
                android.util.Log.i(TAG, msg)
            } catch (_: Throwable) {
            }
        }
    }
}
