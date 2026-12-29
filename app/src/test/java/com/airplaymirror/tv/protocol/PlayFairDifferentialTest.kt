package com.airplaymirror.tv.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies pure-JVM PlayFairEngine matches the reference C playfair_decrypt()
 * byte-for-byte across 20 vectors covering all 4 FairPlay SAP v3 modes (0..3).
 */
class PlayFairDifferentialTest {

    @Test
    fun matchesReferenceCImplementationAcrossAllFourModes() {
        val stream = javaClass.getResourceAsStream("/playfair_vectors.txt")
        assertNotNull("Missing /playfair_vectors.txt", stream)
        val lines = stream!!.bufferedReader().readLines().filter { it.isNotBlank() }
        assertEquals(20, lines.size)

        for ((idx, line) in lines.withIndex()) {
            val parts = line.split(':')
            assertEquals(3, parts.size)
            val msg3 = parts[0].hexToBytes()
            val ekey = parts[1].hexToBytes()
            val expectedKey = parts[2].hexToBytes()

            FairPlay().use { fp ->
                // Stage 1 (/fp-setup 16B)
                val stage1 = ByteArray(16)
                stage1[0] = 'F'.code.toByte()
                stage1[1] = 'P'.code.toByte()
                stage1[2] = 'L'.code.toByte()
                stage1[3] = 'Y'.code.toByte()
                stage1[4] = 0x03
                stage1[14] = (idx % 4).toByte()
                val r1 = fp.setup(stage1)
                assertNotNull(r1)
                assertEquals(142, r1!!.size)

                // Stage 2 (/fp-setup 164B)
                val r2 = fp.setup(msg3)
                assertNotNull(r2)
                assertEquals(32, r2!!.size)
                assertArrayEquals(msg3.copyOfRange(144, 164), r2.copyOfRange(12, 32))

                // Key decryption (72B ekey -> 16B aeskey)
                val actualKey = fp.decryptKey(ekey)
                assertNotNull(actualKey)
                assertArrayEquals("Vector $idx (mode ${idx % 4}) mismatch", expectedKey, actualKey)
            }
        }
        assertTrue(true)
    }
}
