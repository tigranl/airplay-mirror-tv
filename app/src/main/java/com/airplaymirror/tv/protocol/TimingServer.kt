package com.airplaymirror.tv.protocol

import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.concurrent.thread

/**
 * UDP NTP-like timing server for AirPlay A/V clock synchronization.
 * Responds to 32-byte timing requests (payload type 82 / 0x52) with
 * timing responses (payload type 83 / 0x53) containing receive & transmit NTP timestamps.
 */
class TimingServer : Closeable {

    private val socket = DatagramSocket(InetSocketAddress("0.0.0.0", 0))
    val localPort: Int = socket.localPort

    @Volatile
    private var running = false
    private var worker: Thread? = null

    fun start() {
        if (running) return
        running = true
        worker = thread(isDaemon = true, name = "AirPlay-Timing-$localPort") {
            val buf = ByteArray(64)
            val packet = DatagramPacket(buf, buf.size)
            while (running && !socket.isClosed) {
                try {
                    socket.receive(packet)
                    if (packet.length >= 32) {
                        val payloadType = buf[1].toInt() and 0x7F
                        if (payloadType == 82) {
                            val receiveNtp = currentNtpTimestamp()
                            val response = buildTimingResponse(buf, receiveNtp, currentNtpTimestamp())
                            val reply = DatagramPacket(response, response.size, packet.address, packet.port)
                            socket.send(reply)
                        }
                    }
                } catch (_: Exception) {
                    if (!running) break
                }
            }
        }
    }

    override fun close() {
        running = false
        try {
            socket.close()
        } catch (_: Exception) {
        }
        worker?.interrupt()
    }

    companion object {
        private const val NTP_EPOCH_OFFSET_SECONDS = 2208988800L

        fun currentNtpTimestamp(): Long {
            val nowMs = System.currentTimeMillis()
            val seconds = (nowMs / 1000L) + NTP_EPOCH_OFFSET_SECONDS
            val fraction = ((nowMs % 1000L) * 0x100000000L) / 1000L
            return (seconds shl 32) or (fraction and 0xFFFFFFFFL)
        }

        fun buildTimingResponse(request: ByteArray, receiveNtp: Long, transmitNtp: Long): ByteArray {
            val out = ByteArray(32)
            out[0] = 0x80.toByte()
            out[1] = (0x80 or 83).toByte() // Marker + PT 83
            out[2] = 0x00
            out[3] = 0x07
            // Bytes 4..7 remain 0
            // Bytes 8..15: reference timestamp = sender's transmit timestamp (bytes 24..31 of request)
            System.arraycopy(request, 24, out, 8, 8)
            val bb = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)
            bb.putLong(16, receiveNtp)
            bb.putLong(24, transmitNtp)
            return out
        }
    }
}
