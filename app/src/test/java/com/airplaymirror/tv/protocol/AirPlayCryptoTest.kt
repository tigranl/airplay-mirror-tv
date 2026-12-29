package com.airplaymirror.tv.protocol

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class AirPlayCryptoTest {

    @Test
    fun pairVerifyFullTwoStageHandshakeSucceeds() {
        val serverSeed = ByteArray(32) { (it + 1).toByte() }
        val serverIdentity = AirPlayIdentity(serverSeed)
        val session = PairVerifySession(serverIdentity)

        val rng = SecureRandom()
        val clientCurvePriv = X25519PrivateKeyParameters(rng)
        val clientCurvePub = clientCurvePriv.generatePublicKey().encoded
        val clientEdPriv = Ed25519PrivateKeyParameters(rng)
        val clientEdPub = clientEdPriv.generatePublicKey().encoded

        // Stage 1: flag=1 + 3 zero bytes + clientCurvePub(32) + clientEdPub(32)
        val stage1Req = byteArrayOf(1, 0, 0, 0) + clientCurvePub + clientEdPub
        val stage1Resp = session.handlePairVerify(stage1Req)
        assertNotNull(stage1Resp)
        assertEquals(96, stage1Resp!!.size)

        val serverCurvePub = stage1Resp.copyOfRange(0, 32)
        val encryptedServerSig = stage1Resp.copyOfRange(32, 96)

        // Client derives shared secret and AES-CTR stream
        val agreement = X25519Agreement()
        agreement.init(clientCurvePriv)
        val shared = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(serverCurvePub, 0), shared, 0)

        val aesKey = AirPlayCrypto.sha512Trunc16("Pair-Verify-AES-Key".toByteArray(), shared)
        val aesIv = AirPlayCrypto.sha512Trunc16("Pair-Verify-AES-IV".toByteArray(), shared)
        val clientCipher = Cipher.getInstance("AES/CTR/NoPadding")
        clientCipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), IvParameterSpec(aesIv))

        val serverSig = clientCipher.update(encryptedServerSig)
        assertTrue(AirPlayIdentity.verifyEd25519(serverIdentity.publicKeyBytes, serverCurvePub + clientCurvePub, serverSig))

        // Stage 2: client signs (clientCurvePub || serverCurvePub) and encrypts with SAME continuous CTR stream
        val signer = Ed25519Signer()
        signer.init(true, clientEdPriv)
        val msg = clientCurvePub + serverCurvePub
        signer.update(msg, 0, msg.size)
        val clientSig = signer.generateSignature()
        val encryptedClientSig = clientCipher.update(clientSig)

        val stage2Req = byteArrayOf(0, 0, 0, 0) + encryptedClientSig
        val stage2Resp = session.handlePairVerify(stage2Req)
        assertNotNull(stage2Resp)
        assertEquals(0, stage2Resp!!.size)
        assertArrayEquals(shared, session.ecdhSecret)
    }

    @Test
    fun videoDecryptorMaintainsContinuousCtrStreamAcrossUnalignedPackets() {
        val aesKey = ByteArray(16) { (it * 7).toByte() }
        val streamId = 123456789012345L
        val plaintext1 = ByteArray(23) { (it + 10).toByte() } // Not a multiple of 16!
        val plaintext2 = ByteArray(37) { (it + 50).toByte() }

        val key = AirPlayVideoDecryptor.sha512Key(aesKey, streamId)
        val iv = AirPlayVideoDecryptor.sha512Iv(aesKey, streamId)
        val enc = Cipher.getInstance("AES/CTR/NoPadding")
        enc.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val ct1 = enc.update(plaintext1)
        val ct2 = enc.update(plaintext2)

        val decryptor = AirPlayVideoDecryptor(aesKey, streamId)
        assertArrayEquals(plaintext1, decryptor.decrypt(ct1))
        assertArrayEquals(plaintext2, decryptor.decrypt(ct2))

        // With pair-verify ECDH secret, baseKey = SHA-512(aesKey || ecdhSecret)[0..15]
        val ecdh = ByteArray(32) { (it + 19).toByte() }
        val baseKey = AirPlayCrypto.sha512Trunc16(aesKey, ecdh)
        val ecdhKey = AirPlayVideoDecryptor.sha512Key(baseKey, streamId)
        val ecdhIv = AirPlayVideoDecryptor.sha512Iv(baseKey, streamId)
        val encEcdh = Cipher.getInstance("AES/CTR/NoPadding")
        encEcdh.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ecdhKey, "AES"), IvParameterSpec(ecdhIv))
        val ecdhCt = encEcdh.update(plaintext1)

        val ecdhDecryptor = AirPlayVideoDecryptor(aesKey, streamId, ecdh)
        assertArrayEquals(plaintext1, ecdhDecryptor.decrypt(ecdhCt))
    }

    @Test
    fun audioDecryptorLeavesTrailingPartialBlockUnencrypted() {
        val aesKey = ByteArray(16) { (it + 3).toByte() }
        val ecdh = ByteArray(32) { (it + 9).toByte() }
        val iv = ByteArray(16) { (it + 1).toByte() }

        val derived = AirPlayCrypto.sha512Trunc16(aesKey, ecdh)
        val plain = ByteArray(37) { (it * 3).toByte() } // 32 bytes encrypted + 5 trailing clear bytes

        val encCipher = Cipher.getInstance("AES/CBC/NoPadding")
        encCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(derived, "AES"), IvParameterSpec(iv))
        val encryptedPrefix = encCipher.doFinal(plain, 0, 32)
        val wirePacket = encryptedPrefix + plain.copyOfRange(32, 37)

        val decryptor = AirPlayAudioDecryptor(aesKey, ecdh, iv)
        assertArrayEquals(plain, decryptor.decryptPacket(wirePacket))
    }

    @Test
    fun digestAuthVerifiesPasscodeAndRejectsWrongCode() {
        val nonce = "0123456789abcdef0123456789abcdef"
        val uri = "rtsp://192.168.1.50/12345"
        val ha1 = AirPlayCrypto.md5Hex("AirPlay:raop:4321")
        val ha2 = AirPlayCrypto.md5Hex("SETUP:$uri")
        val response = AirPlayCrypto.md5Hex("$ha1:$nonce:$ha2")
        val header = """Digest username="AirPlay", realm="raop", nonce="$nonce", uri="$uri", response="$response""""

        assertTrue(AirPlayCrypto.verifyDigestAuth(header, "SETUP", "4321", nonce))
        assertFalse(AirPlayCrypto.verifyDigestAuth(header, "SETUP", "9999", nonce))
        assertFalse(AirPlayCrypto.verifyDigestAuth(header, "SETUP", "4321", "wrong-nonce"))
        assertNull(PairVerifySession(AirPlayIdentity(ByteArray(32))).handlePairVerify(ByteArray(10)))
    }
}
