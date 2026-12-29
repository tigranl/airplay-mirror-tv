package com.airplaymirror.tv.protocol

import java.io.Closeable

interface FairPlaySession : Closeable {
    fun setup(request: ByteArray): ByteArray?
    fun decryptKey(encryptedKey: ByteArray): ByteArray?
}

/**
 * Pure JVM/Android FairPlay SAP v3 (PlayFair) session handler.
 * Works identically across all CPU architectures (armeabi-v7a, arm64-v8a, x86, x86_64)
 * and JVM unit tests with no native NDK dependency.
 */
class FairPlay : FairPlaySession {

    private val engine = PlayFairEngine()

    override fun setup(request: ByteArray): ByteArray? = engine.setup(request)

    override fun decryptKey(encryptedKey: ByteArray): ByteArray? = engine.decryptKey(encryptedKey)

    override fun close() {
        engine.close()
    }
}
