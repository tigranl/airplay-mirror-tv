package com.airplaymirror.tv.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class MirrorVideoParserTest {

    @Test
    fun parseAvcCExtractsAnnexBSpsAndPps() {
        val rawSps = byteArrayOf(0x67, 0x64, 0x00, 0x28, 0xAC.toByte())
        val rawPps = byteArrayOf(0x68, 0xEE.toByte(), 0x3C, 0x80.toByte())

        val avcc = byteArrayOf(
            0x01, 0x64, 0x00, 0x28, 0xFF.toByte(), // lengthSizeMinusOne=3 -> 4 bytes
            0xE1.toByte(), // 1 SPS
            0x00, rawSps.size.toByte()
        ) + rawSps + byteArrayOf(
            0x01, // 1 PPS
            0x00, rawPps.size.toByte()
        ) + rawPps

        val cfg = MirrorVideoServer.parseAvcC(avcc, 1170, 2532)
        assertNotNull(cfg)
        assertEquals(1170, cfg!!.width)
        assertEquals(2532, cfg.height)
        assertEquals(4, cfg.naluLengthSize)
        assertArrayEquals(byteArrayOf(0, 0, 0, 1) + rawSps, cfg.sps)
        assertArrayEquals(byteArrayOf(0, 0, 0, 1) + rawPps, cfg.pps)
    }

    @Test
    fun avccToAnnexBConvertsMultipleNalusInSinglePacket() {
        val nalu1 = byteArrayOf(0x06, 0x05, 0x01)
        val nalu2 = byteArrayOf(0x65, 0x88.toByte(), 0x84.toByte(), 0x21)
        val avccFrame = byteArrayOf(0, 0, 0, nalu1.size.toByte()) + nalu1 +
            byteArrayOf(0, 0, 0, nalu2.size.toByte()) + nalu2

        val annexB = MirrorVideoServer.avccToAnnexB(avccFrame, 4)
        val expected = byteArrayOf(0, 0, 0, 1) + nalu1 + byteArrayOf(0, 0, 0, 1) + nalu2
        assertArrayEquals(expected, annexB)
    }

    @Test
    fun timingResponseEchoesSenderTransmitTimestamp() {
        val req = ByteArray(32)
        req[0] = 0x80.toByte()
        req[1] = (0x80 or 82).toByte()
        for (i in 24..31) req[i] = (i - 20).toByte()

        val resp = TimingServer.buildTimingResponse(req, 0x1122334455667788L, 0x2233445566778899L)
        assertEquals(32, resp.size)
        assertEquals(83, resp[1].toInt() and 0x7F)
        assertArrayEquals(req.copyOfRange(24, 32), resp.copyOfRange(8, 16))
    }

    @Test
    fun mirrorVideoServerDecryptsIdrPacketWithFlagByteAndPrependsCsd() {
        val aesKey = ByteArray(16) { (it + 5).toByte() }
        val ecdh = ByteArray(32) { (it + 11).toByte() }
        val streamId = 424242L

        val rawSps = byteArrayOf(0x67, 0x64, 0x00, 0x28)
        val rawPps = byteArrayOf(0x68, 0xEE.toByte(), 0x3C)
        val avcc = byteArrayOf(
            0x01, 0x64, 0x00, 0x28, 0xFF.toByte(),
            0xE1.toByte(), 0x00, rawSps.size.toByte()
        ) + rawSps + byteArrayOf(0x01, 0x00, rawPps.size.toByte()) + rawPps

        val idrNalu = byteArrayOf(0x65, 0x88.toByte(), 0x84.toByte(), 0x21)
        val avccIdr = byteArrayOf(0, 0, 0, idrNalu.size.toByte()) + idrNalu

        val baseKey = AirPlayCrypto.sha512Trunc16(aesKey, ecdh)
        val enc = javax.crypto.Cipher.getInstance("AES/CTR/NoPadding").apply {
            init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(AirPlayVideoDecryptor.sha512Key(baseKey, streamId), "AES"),
                javax.crypto.spec.IvParameterSpec(AirPlayVideoDecryptor.sha512Iv(baseKey, streamId))
            )
        }
        val encryptedIdr = enc.update(avccIdr)

        val latch = java.util.concurrent.CountDownLatch(1)
        var receivedFrame: ByteArray? = null
        val server = MirrorVideoServer(
            aesKey = aesKey,
            streamConnectionId = streamId,
            ecdhSecret = ecdh,
            listener = object : VideoStreamListener {
                override fun onVideoConfig(config: VideoCodecConfig) {}
                override fun onVideoFrame(annexBData: ByteArray, presentationTimeUs: Long) {
                    receivedFrame = annexBData
                    latch.countDown()
                }
                override fun onVideoStopped() {}
            }
        )
        server.start()
        try {
            java.net.Socket("127.0.0.1", server.localPort).use { sock ->
                val out = sock.getOutputStream()
                // Header 1: payloadType = 0x01, flag = 0x00 (avcC)
                val h1 = ByteArray(128)
                java.nio.ByteBuffer.wrap(h1).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0, avcc.size)
                    put(4, 0x01)
                    putFloat(16, 1920f)
                    putFloat(20, 1080f)
                }
                out.write(h1)
                out.write(avcc)

                // Header 2: payloadType = 0x00, flag = 0x10 (IDR keyframe!)
                val h2 = ByteArray(128)
                java.nio.ByteBuffer.wrap(h2).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0, encryptedIdr.size)
                    put(4, 0x00)
                    put(5, 0x10)
                }
                out.write(h2)
                out.write(encryptedIdr)
                out.flush()

                org.junit.Assert.assertTrue(latch.await(3, java.util.concurrent.TimeUnit.SECONDS))
                val expected = byteArrayOf(0, 0, 0, 1) + rawSps +
                    byteArrayOf(0, 0, 0, 1) + rawPps +
                    byteArrayOf(0, 0, 0, 1) + idrNalu
                assertArrayEquals(expected, receivedFrame)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun rtpAudioReorderBufferOrdersWraparoundAndRequestsResend() {
        val emitted = mutableListOf<Int>()
        val resends = mutableListOf<Pair<Int, Int>>()
        val buf = RtpAudioReorderBuffer(
            maxWindow = 4,
            onRequestResend = { seq, count -> resends.add(seq to count) },
            onEmit = { payload, _ -> emitted.add(payload[0].toInt() and 0xFF) }
        )

        // Wrap around 65534 -> 65535 -> 0 -> 1 with 65535 arriving out of order
        buf.push(65534, byteArrayOf(1), 100)
        buf.push(0, byteArrayOf(3), 300)
        buf.push(1, byteArrayOf(4), 400)
        assertEquals(listOf(1), emitted)
        assertEquals(listOf(65535 to 1), resends)

        // Late arrival of 65535 flushes 65535, 0, 1 in exact order
        buf.push(65535, byteArrayOf(2), 200)
        assertEquals(listOf(1, 2, 3, 4), emitted)
    }
}
