package com.airplaymirror.tv.protocol

import com.dd.plist.BinaryPropertyListParser
import com.dd.plist.BinaryPropertyListWriter
import com.dd.plist.NSArray
import com.dd.plist.NSData
import com.dd.plist.NSDictionary
import com.dd.plist.NSNumber
import com.dd.plist.NSString
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.net.Socket

class AirPlayServerHandshakeTest {

    private class FakeFairPlay : FairPlaySession {
        override fun setup(request: ByteArray): ByteArray {
            return if (request.size == 16) ByteArray(142) { 0x42 } else ByteArray(32) { 0x24 }
        }

        override fun decryptKey(encryptedKey: ByteArray): ByteArray {
            return ByteArray(16) { (it + 1).toByte() }
        }

        override fun close() {}
    }

    private fun testSettings(passcodeEnabled: Boolean = false) = AirPlaySettings(
        receiverName = "Living Room Android TV",
        discoveryEnabled = true,
        passcodeEnabled = passcodeEnabled,
        passcode = "4321",
        quality = MirrorQuality.HIGH_1080P_60,
        deviceMac = byteArrayOf(0x02, 0x11, 0x22, 0x33, 0x44, 0x55),
        devicePi = "2e388006-13ba-4041-9a67-25dd4a43d536",
        ed25519Seed = ByteArray(32) { 0x07 }
    )

    private fun noopCallbacks() = object : AirPlaySessionCallbacks {
        override fun onClientConnected(clientName: String, clientAddress: String) {}
        override fun onClientDisconnected() {}
        override fun onVolumeChanged(volumeDb: Float) {}
        override fun onVideoConfig(config: VideoCodecConfig) {}
        override fun onVideoFrame(annexBData: ByteArray, presentationTimeUs: Long) {}
        override fun onVideoStopped() {}
        override fun onAudioStart(config: AudioStreamConfig) {}
        override fun onAudioPacket(decodedPayload: ByteArray, rtpTimestamp: Long) {}
        override fun onAudioStop() {}
    }

    @Test
    fun infoPairSetupFpSetupAndRtspSetupEndToEnd() {
        val settings = testSettings(passcodeEnabled = false)
        val identity = AirPlayIdentity(settings.ed25519Seed)
        val server = AirPlayServer(
            settingsProvider = { settings },
            identity = identity,
            callbacks = noopCallbacks(),
            fairPlayFactory = { FakeFairPlay() },
            preferredPort = 0
        )
        server.start()

        try {
            Socket("127.0.0.1", server.listenPort).use { socket ->
                val out = socket.getOutputStream()
                val input = BufferedInputStream(socket.getInputStream())

                // 1. GET /info
                out.write("GET /info RTSP/1.0\r\nCSeq: 1\r\n\r\n".toByteArray())
                out.flush()
                val infoResp = readResponse(input)
                assertEquals(200, infoResp.statusCode)
                val infoDict = BinaryPropertyListParser.parse(infoResp.body) as NSDictionary
                assertEquals("Living Room Android TV", (infoDict["name"] as NSString).content)
                assertEquals("AppleTV3,2", (infoDict["model"] as NSString).content)

                // 2. POST /pair-setup
                out.write("POST /pair-setup RTSP/1.0\r\nCSeq: 2\r\nContent-Length: 32\r\n\r\n".toByteArray())
                out.write(ByteArray(32))
                out.flush()
                val psResp = readResponse(input)
                assertEquals(200, psResp.statusCode)
                assertArrayEquals(identity.publicKeyBytes, psResp.body)

                // 3. POST /fp-setup (stage 1)
                out.write("POST /fp-setup RTSP/1.0\r\nCSeq: 3\r\nContent-Length: 16\r\n\r\n".toByteArray())
                out.write(ByteArray(16))
                out.flush()
                val fpResp = readResponse(input)
                assertEquals(200, fpResp.statusCode)
                assertEquals(142, fpResp.body.size)

                // 4. SETUP stage 1 (ekey + eiv)
                val setup1Body = BinaryPropertyListWriter.writeToArray(
                    NSDictionary().apply {
                        put("name", "Tigran's iPhone")
                        put("ekey", NSData(ByteArray(72)))
                        put("eiv", NSData(ByteArray(16)))
                    }
                )
                out.write(
                    "SETUP rtsp://127.0.0.1/1 RTSP/1.0\r\nCSeq: 4\r\nContent-Length: ${setup1Body.size}\r\n\r\n"
                        .toByteArray()
                )
                out.write(setup1Body)
                out.flush()
                val s1Resp = readResponse(input)
                assertEquals(200, s1Resp.statusCode)
                val s1Dict = BinaryPropertyListParser.parse(s1Resp.body) as NSDictionary
                assertTrue((s1Dict["timingPort"] as NSNumber).intValue() > 0)
                assertTrue((s1Dict["eventPort"] as NSNumber).intValue() > 0)

                // 5. SETUP stage 2 (video stream type 110)
                val setup2Body = BinaryPropertyListWriter.writeToArray(
                    NSDictionary().apply {
                        put(
                            "streams",
                            NSArray(
                                NSDictionary().apply {
                                    put("type", 110)
                                    put("streamConnectionID", 987654321L)
                                }
                            )
                        )
                    }
                )
                out.write(
                    "SETUP rtsp://127.0.0.1/1 RTSP/1.0\r\nCSeq: 5\r\nContent-Length: ${setup2Body.size}\r\n\r\n"
                        .toByteArray()
                )
                out.write(setup2Body)
                out.flush()
                val s2Resp = readResponse(input)
                assertEquals(200, s2Resp.statusCode)
                val s2Dict = BinaryPropertyListParser.parse(s2Resp.body) as NSDictionary
                val streams = (s2Dict["streams"] as NSArray).array
                assertEquals(1, streams.size)
                assertTrue(((streams[0] as NSDictionary)["dataPort"] as NSNumber).intValue() > 0)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun passcodeProtectionChallengesUnauthenticatedSetup() {
        val settings = testSettings(passcodeEnabled = true)
        val identity = AirPlayIdentity(settings.ed25519Seed)
        val server = AirPlayServer(
            settingsProvider = { settings },
            identity = identity,
            callbacks = noopCallbacks(),
            fairPlayFactory = { FakeFairPlay() },
            preferredPort = 0
        )
        server.start()

        try {
            Socket("127.0.0.1", server.listenPort).use { socket ->
                val out = socket.getOutputStream()
                val input = BufferedInputStream(socket.getInputStream())

                out.write("POST /fp-setup RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 16\r\n\r\n".toByteArray())
                out.write(ByteArray(16))
                out.flush()

                val resp = readResponse(input)
                assertEquals(401, resp.statusCode)
                assertTrue(resp.headers["www-authenticate"]?.startsWith("Digest ") == true)
            }
        } finally {
            server.close()
        }
    }

    private data class SimpleResponse(
        val statusCode: Int,
        val headers: Map<String, String>,
        val body: ByteArray
    )

    private fun readResponse(input: BufferedInputStream): SimpleResponse {
        val sb = StringBuilder()
        var prev = -1
        while (true) {
            val b = input.read()
            if (b == -1) break
            if (b == '\n'.code) {
                val line = sb.toString().removeSuffix("\r")
                sb.clear()
                if (line.isNotEmpty()) {
                    val code = line.split(' ')[1].toInt()
                    val headers = mutableMapOf<String, String>()
                    while (true) {
                        val hLine = readLine(input)
                        if (hLine.isEmpty()) break
                        val idx = hLine.indexOf(':')
                        if (idx > 0) {
                            headers[hLine.substring(0, idx).trim().lowercase()] =
                                hLine.substring(idx + 1).trim()
                        }
                    }
                    val len = headers["content-length"]?.toIntOrNull() ?: 0
                    val body = if (len > 0) RtspHttpParser.readExact(input, len) else ByteArray(0)
                    return SimpleResponse(code, headers, body)
                }
            } else {
                sb.append(b.toChar())
            }
            prev = b
        }
        error("Unexpected EOF reading response (last byte=$prev)")
    }

    private fun readLine(input: BufferedInputStream): String {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b == -1 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString()
    }
}
