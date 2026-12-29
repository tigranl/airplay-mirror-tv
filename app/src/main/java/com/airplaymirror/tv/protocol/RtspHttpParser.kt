package com.airplaymirror.tv.protocol

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

data class ProtocolRequest(
    val method: String,
    val uri: String,
    val protocol: String,
    val headers: Map<String, String>,
    val body: ByteArray
) {
    fun header(name: String): String? = headers[name.lowercase()]

    val cseq: String?
        get() = header("cseq")

    val isRtsp: Boolean
        get() = protocol.startsWith("RTSP", ignoreCase = true)
}

data class ProtocolResponse(
    val protocol: String = "RTSP/1.0",
    val statusCode: Int = 200,
    val reason: String = "OK",
    val headers: LinkedHashMap<String, String> = linkedMapOf(),
    val body: ByteArray = ByteArray(0)
) {
    fun writeTo(out: OutputStream) {
        val sb = StringBuilder()
        sb.append(protocol).append(' ').append(statusCode).append(' ').append(reason).append("\r\n")
        if (body.isNotEmpty() && headers.keys.none { it.equals("Content-Length", ignoreCase = true) }) {
            headers["Content-Length"] = body.size.toString()
        }
        for ((k, v) in headers) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        if (body.isNotEmpty()) {
            out.write(body)
        }
        out.flush()
    }
}

object RtspHttpParser {
    const val MAX_BODY_BYTES = 1024 * 1024 // 1 MB cap for iOS 17+ binary plists
    private const val MAX_HEADER_LINE_BYTES = 8192
    private const val MAX_HEADERS = 64

    fun readRequest(input: BufferedInputStream): ProtocolRequest? {
        val requestLine = readLineCrlf(input) ?: return null
        if (requestLine.isBlank()) return null

        val parts = requestLine.split(' ', limit = 3)
        if (parts.size < 3) {
            throw IllegalArgumentException("Malformed request line: $requestLine")
        }
        val method = parts[0]
        val uri = parts[1]
        val protocol = parts[2]

        val headers = LinkedHashMap<String, String>()
        var headerCount = 0
        while (true) {
            val line = readLineCrlf(input) ?: throw EOFException("Unexpected EOF in headers")
            if (line.isEmpty()) break
            if (++headerCount > MAX_HEADERS) {
                throw IllegalArgumentException("Too many headers")
            }
            val colon = line.indexOf(':')
            if (colon > 0) {
                val key = line.substring(0, colon).trim().lowercase()
                val value = line.substring(colon + 1).trim()
                headers[key] = value
            }
        }

        val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
        if (contentLength < 0 || contentLength > MAX_BODY_BYTES) {
            throw IllegalArgumentException("Invalid Content-Length: $contentLength")
        }

        val body = if (contentLength > 0) readExact(input, contentLength) else ByteArray(0)
        return ProtocolRequest(method, uri, protocol, headers, body)
    }

    private fun readLineCrlf(input: InputStream): String? {
        val buf = ByteArrayOutputStream(128)
        var prev = -1
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (buf.size() == 0) null else buf.toString(Charsets.ISO_8859_1.name())
            }
            if (b == '\n'.code) {
                val bytes = buf.toByteArray()
                val len = if (prev == '\r'.code && bytes.isNotEmpty()) bytes.size - 1 else bytes.size
                return String(bytes, 0, len, Charsets.ISO_8859_1)
            }
            if (buf.size() >= MAX_HEADER_LINE_BYTES) {
                throw IllegalArgumentException("Header line exceeds limit")
            }
            buf.write(b)
            prev = b
        }
    }

    fun readExact(input: InputStream, count: Int): ByteArray {
        val buffer = ByteArray(count)
        var read = 0
        while (read < count) {
            val n = input.read(buffer, read, count - read)
            if (n < 0) throw EOFException("Expected $count bytes, got $read")
            read += n
        }
        return buffer
    }
}
