package com.airplaymirror.tv.protocol

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic primitives for AirPlay Mirroring:
 * - Ed25519 identity keypair & signing (/pair-setup, /pair-verify)
 * - X25519 ephemeral ECDH (/pair-verify)
 * - Continuous AES-128-CTR decryption for video mirroring stream
 * - Per-packet AES-128-CBC decryption for RTP audio stream
 * - RFC 2617 Digest Auth for optional receiver passcode
 */
class AirPlayIdentity(seed: ByteArray) {
    private val privateKey = Ed25519PrivateKeyParameters(seed, 0)
    val publicKeyBytes: ByteArray = privateKey.generatePublicKey().encoded
    val publicKeyHex: String = publicKeyBytes.toHex()

    fun sign(message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    companion object {
        fun verifyEd25519(publicKeyBytes: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
            if (publicKeyBytes.size != 32 || signature.size != 64) return false
            return try {
                val verifier = Ed25519Signer()
                verifier.init(false, Ed25519PublicKeyParameters(publicKeyBytes, 0))
                verifier.update(message, 0, message.size)
                verifier.verifySignature(signature)
            } catch (_: Exception) {
                false
            }
        }
    }
}

class PairVerifySession(private val identity: AirPlayIdentity) {
    private val secureRandom = SecureRandom()
    private var ourCurvePub: ByteArray? = null
    private var clientCurvePub: ByteArray? = null
    private var clientEdPub: ByteArray? = null
    private var sharedSecret: ByteArray? = null
    private var aesCtrCipher: Cipher? = null

    val ecdhSecret: ByteArray?
        get() = sharedSecret?.copyOf()

    /**
     * Handles POST /pair-verify (68 bytes).
     * Byte 0 == 1: Stage 1 (returns 96 bytes: 32B ourCurvePub + 64B encrypted signature)
     * Byte 0 == 0: Stage 2 (verifies client's 64B encrypted signature, returns empty byte array on success)
     */
    fun handlePairVerify(body: ByteArray): ByteArray? {
        if (body.size < 68) return null
        val flag = body[0].toInt() and 0xFF
        return when (flag) {
            1 -> handleStage1(body)
            0 -> handleStage2(body)
            else -> null
        }
    }

    private fun handleStage1(body: ByteArray): ByteArray {
        val cCurve = body.copyOfRange(4, 36)
        val cEd = body.copyOfRange(36, 68)
        clientCurvePub = cCurve
        clientEdPub = cEd

        val ourPriv = X25519PrivateKeyParameters(secureRandom)
        val ourPub = ourPriv.generatePublicKey().encoded
        ourCurvePub = ourPub

        val agreement = X25519Agreement()
        agreement.init(ourPriv)
        val secret = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(cCurve, 0), secret, 0)
        sharedSecret = secret

        val aesKey = AirPlayCrypto.sha512Trunc16("Pair-Verify-AES-Key".toByteArray(), secret)
        val aesIv = AirPlayCrypto.sha512Trunc16("Pair-Verify-AES-IV".toByteArray(), secret)

        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), IvParameterSpec(aesIv))
        aesCtrCipher = cipher

        val sigMessage = ourPub + cCurve
        val signature = identity.sign(sigMessage)
        val encryptedSig = cipher.update(signature)

        return ourPub + encryptedSig
    }

    private fun handleStage2(body: ByteArray): ByteArray? {
        val cipher = aesCtrCipher ?: return null
        val ourPub = ourCurvePub ?: return null
        val cCurve = clientCurvePub ?: return null
        val cEd = clientEdPub ?: return null

        val encryptedClientSig = body.copyOfRange(4, 68)
        // AES-CTR encryption and decryption are identical (XOR with continuous keystream)
        val clientSig = cipher.update(encryptedClientSig) ?: return null
        val expectedMsg = cCurve + ourPub

        return if (AirPlayIdentity.verifyEd25519(cEd, expectedMsg, clientSig)) {
            ByteArray(0)
        } else {
            null
        }
    }
}

/**
 * Continuous AES-128-CTR stream decryptor for AirPlay video mirroring packets.
 * AirPlay maintains a single unbroken CTR keystream across consecutive video packets
 * (the 16-byte block offset does NOT reset at packet boundaries).
 */
class AirPlayVideoDecryptor(
    aesKey: ByteArray,
    streamConnectionId: Long,
    ecdhSecret: ByteArray? = null
) {
    private val cipher: Cipher

    init {
        val baseKey = if (ecdhSecret != null) {
            AirPlayCrypto.sha512Trunc16(aesKey, ecdhSecret)
        } else {
            aesKey.copyOf(16)
        }
        val keyMaterial = sha512Key(baseKey, streamConnectionId)
        val ivMaterial = sha512Iv(baseKey, streamConnectionId)
        cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyMaterial, "AES"), IvParameterSpec(ivMaterial))
    }

    fun decrypt(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): ByteArray {
        return cipher.update(data, offset, length) ?: ByteArray(0)
    }

    companion object {
        fun sha512Key(aesKey: ByteArray, streamConnectionId: Long): ByteArray {
            // Note: AirPlay formats streamConnectionID as unsigned decimal string
            val prefix = "AirPlayStreamKey${java.lang.Long.toUnsignedString(streamConnectionId)}".toByteArray()
            return AirPlayCrypto.sha512Trunc16(prefix, aesKey)
        }

        fun sha512Iv(aesKey: ByteArray, streamConnectionId: Long): ByteArray {
            val prefix = "AirPlayStreamIV${java.lang.Long.toUnsignedString(streamConnectionId)}".toByteArray()
            return AirPlayCrypto.sha512Trunc16(prefix, aesKey)
        }
    }
}

/**
 * Per-packet AES-128-CBC decryptor for AirPlay/RAOP audio RTP packets.
 * Per AirPlay spec, IV resets per packet and trailing bytes (< 16 bytes) are sent unencrypted.
 */
class AirPlayAudioDecryptor(
    aesKey: ByteArray,
    ecdhSecret: ByteArray?,
    aesIv: ByteArray
) {
    private val keySpec: SecretKeySpec
    private val ivSpec: IvParameterSpec = IvParameterSpec(aesIv.copyOf(16))
    private val cipher: Cipher = Cipher.getInstance("AES/CBC/NoPadding")

    init {
        val derivedKey = if (ecdhSecret != null) {
            AirPlayCrypto.sha512Trunc16(aesKey, ecdhSecret)
        } else {
            aesKey.copyOf(16)
        }
        keySpec = SecretKeySpec(derivedKey, "AES")
    }

    @Synchronized
    fun decryptPacket(encrypted: ByteArray, offset: Int = 0, length: Int = encrypted.size - offset): ByteArray {
        val out = ByteArray(length)
        val fullBlocksLen = (length / 16) * 16
        if (fullBlocksLen > 0) {
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec)
            val dec = cipher.doFinal(encrypted, offset, fullBlocksLen)
            System.arraycopy(dec, 0, out, 0, fullBlocksLen)
        }
        val remainder = length - fullBlocksLen
        if (remainder > 0) {
            System.arraycopy(encrypted, offset + fullBlocksLen, out, fullBlocksLen, remainder)
        }
        return out
    }
}

object AirPlayCrypto {
    fun sha512Trunc16(part1: ByteArray, part2: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        md.update(part1)
        md.update(part2)
        return md.digest().copyOf(16)
    }

    fun md5Hex(input: String): String {
        val md = MessageDigest.getInstance("MD5")
        return md.digest(input.toByteArray(Charsets.UTF_8)).toHex()
    }

    fun randomNonceHex(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return bytes.toHex()
    }

    /**
     * Verifies an HTTP/RTSP RFC 2617 Digest Authorization header against the configured passcode.
     */
    fun verifyDigestAuth(
        authorizationHeader: String?,
        method: String,
        expectedPassword: String,
        expectedNonce: String,
        realm: String = "raop"
    ): Boolean {
        if (authorizationHeader == null || !authorizationHeader.startsWith("Digest ", ignoreCase = true)) {
            return false
        }
        val params = parseDigestParams(authorizationHeader.substring(7))
        val username = params["username"] ?: ""
        val nonce = params["nonce"] ?: return false
        val uri = params["uri"] ?: return false
        val response = params["response"] ?: return false
        if (nonce != expectedNonce) return false

        val ha1 = md5Hex("$username:$realm:$expectedPassword")
        val ha2 = md5Hex("$method:$uri")
        val expected = md5Hex("$ha1:$nonce:$ha2")
        return response.equals(expected, ignoreCase = true)
    }

    private fun parseDigestParams(raw: String): Map<String, String> {
        val result = mutableMapOf<String, String>()
        val regex = Regex("""(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]*))""")
        for (match in regex.findAll(raw)) {
            val key = match.groupValues[1].lowercase()
            val value = match.groupValues[2].ifEmpty { match.groupValues[3] }
            result[key] = value
        }
        return result
    }
}
