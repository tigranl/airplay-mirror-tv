package com.airplaymirror.tv.protocol;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

/**
 * Pure Java implementation of FairPlay SAP v3 (PlayFair) session key decryption,
 * verified bit-for-bit against the upstream C reference implementation.
 */
final class PlayFairEngine {

    private static final byte[][] FP_REPLY_MSG = {
        hexToBytes("46504c59030102000000008202000f9f3f9e0a2521dbdf312ab2bfb29e8d232b6376a8c818701d22ae93d82737feaf9db4fdf41c2dba9d1f49caaabf6591ac1f7bc6f7e0663d21afe01565953eab81f418ceed095adb7c3d0e254909a79831d49c3982973434facb42c63a1cd911a6fe941a8a6d4a743b46c3a7649e44c78955e49d8155009549c4e2f7a3f6d5ba"),
        hexToBytes("46504c5903010200000000820201cf32a25714b2524f8aa0ad7af164e37bcf4424e200047efc0ad67afcd95ded1c2730bb591b962ed63a9c4ded88ba8fc78de64d91ccfd5c7b56da88e31f5cceafc7431995a01665a54e1939d25b94db64b9e45d8d063e1e6af07e9656162b0efa404275ea5a44d9591c7256b9fbe6513898b80227721988571650942ad946688a"),
        hexToBytes("46504c5903010200000000820202c169a352eeed35b18cdd9c58d64f16c1519a89eb5317bd0d4336cd68f638ff9d016a5b52b7fa9216b2b65482c78444118121a2c7fed83db7119e9182aad7d18c7063e2a457555910af9e0efc76347d164043807f581ee4fbe42ca9dedc1b5eb2a3aa3d2ecd59e7eee70b3629f22afd161d877353ddb99adc8e07006e56f850ce"),
        hexToBytes("46504c59030102000000008202039001e1727e0f57f9f5880db104a6257a23f5cfff1abbe1e93045251afb97eb9fc0011ebe0f3a81df5b691d76acb2f7a5c708e3d328f56bb39dbde5f29c8a17f481487e3ae863c678325422e6f78e166d18aa7fd636258bce28726f661f738893ce44311e4be6c0535193e5ef72e8686233729c227d820c999445d89246c8c359")
    };

    private static final byte[] FP_STAGE2_HEADER =
        hexToBytes("46504c590301040000000014");

    private static final int[] INDEX_MANGLE = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C
    };

    private static final int[] INITIAL_SESSION_KEY = {
        0xDC, 0xDC, 0xF3, 0xB9, 0x0B, 0x74, 0xDC, 0xFB,
        0x86, 0x7F, 0xF7, 0x60, 0x16, 0x72, 0x90, 0x51
    };

    private static final int[] STATIC_SOURCE_1 = {
        0xFA, 0x9C, 0xAD, 0x4D, 0x4B, 0x68, 0x26, 0x8C,
        0x7F, 0xF3, 0x88, 0x99, 0xDE, 0x92, 0x2E, 0x95, 0x1E
    };

    private static final int[] STATIC_SOURCE_2 = {
        0xEC, 0x4E, 0x27, 0x5E, 0xFD, 0xF2, 0xE8, 0x30,
        0x97, 0xAE, 0x70, 0xFB, 0xE0, 0x00, 0x3F, 0x1C,
        0x39, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    private static final int[] DEFAULT_SAP = {
        0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79,
        0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79,
        0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79,
        0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79, 0x79,
        0x79, 0x79, 0x79, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x02, 0x53,
        0x00, 0x01, 0xcc, 0x34, 0x2a, 0x5e, 0x5b, 0x1a, 0x67, 0x73, 0xc2, 0x0e, 0x21, 0xb8, 0x22, 0x4d,
        0xf8, 0x62, 0x48, 0x18, 0x64, 0xef, 0x81, 0x0a, 0xae, 0x2e, 0x37, 0x03, 0xc8, 0x81, 0x9c, 0x23,
        0x53, 0x9d, 0xe5, 0xf5, 0xd7, 0x49, 0xbc, 0x5b, 0x7a, 0x26, 0x6c, 0x49, 0x62, 0x83, 0xce, 0x7f,
        0x03, 0x93, 0x7a, 0xe1, 0xf6, 0x16, 0xde, 0x0c, 0x15, 0xff, 0x33, 0x8c, 0xca, 0xff, 0xb0, 0x9e,
        0xaa, 0xbb, 0xe4, 0x0f, 0x5d, 0x5f, 0x55, 0x8f, 0xb9, 0x7f, 0x17, 0x31, 0xf8, 0xf7, 0xda, 0x60,
        0xa0, 0xec, 0x65, 0x79, 0xc3, 0x3e, 0xa9, 0x83, 0x12, 0xc3, 0xb6, 0x71, 0x35, 0xa6, 0x69, 0x4f,
        0xf8, 0x23, 0x05, 0xd9, 0xba, 0x5c, 0x61, 0x5f, 0xa2, 0x54, 0xd2, 0xb1, 0x83, 0x45, 0x83, 0xce,
        0xe4, 0x2d, 0x44, 0x26, 0xc8, 0x35, 0xa7, 0xa5, 0xf6, 0xc8, 0x42, 0x1c, 0x0d, 0xa3, 0xf1, 0xc7,
        0x00, 0x50, 0xf2, 0xe5, 0x17, 0xf8, 0xd0, 0xfa, 0x77, 0x8d, 0xfb, 0x82, 0x8d, 0x40, 0xc7, 0x8e,
        0x94, 0x1e, 0x1e, 0x1e
    };

    private static final int[] MD5_SHIFT = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };

    private static final int[] MD5_K = new int[64];
    static {
        for (int i = 0; i < 64; i++) {
            MD5_K[i] = (int) ((long) ((1L << 32) * Math.abs(Math.sin(i + 1))));
        }
    }

    private static final class Tables {
        final byte[][] messageKey = new byte[4][144];
        final byte[][] messageIv = new byte[4][16];
        final byte[] zKey = new byte[16];
        final byte[] xKey = new byte[16];
        final byte[] tKey = new byte[16];
        final int[] tableS5 = new int[256];
        final int[] tableS6 = new int[256];
        final int[] tableS7 = new int[256];
        final int[] tableS8 = new int[256];
        final int[] tableS9 = new int[1024];
        final byte[] tableS1 = new byte[10240];
        final byte[] tableS2 = new byte[36864];
        final byte[] tableS3 = new byte[4096];
        final byte[] tableS4 = new byte[36864];
        final byte[] tableS10 = new byte[4096];

        Tables() {
            try (InputStream raw = PlayFairEngine.class.getResourceAsStream("/playfair_tables.bin")) {
                if (raw == null) {
                    throw new IllegalStateException("Missing /playfair_tables.bin resource");
                }
                DataInputStream in = new DataInputStream(raw);
                for (int m = 0; m < 4; m++) in.readFully(messageKey[m]);
                for (int m = 0; m < 4; m++) in.readFully(messageIv[m]);
                in.readFully(zKey);
                in.readFully(xKey);
                in.readFully(tKey);
                for (int i = 0; i < 256; i++) tableS5[i] = in.readInt();
                for (int i = 0; i < 256; i++) tableS6[i] = in.readInt();
                for (int i = 0; i < 256; i++) tableS7[i] = in.readInt();
                for (int i = 0; i < 256; i++) tableS8[i] = in.readInt();
                for (int i = 0; i < 1024; i++) tableS9[i] = in.readInt();
                in.readFully(tableS1);
                in.readFully(tableS2);
                in.readFully(tableS3);
                in.readFully(tableS4);
                in.readFully(tableS10);
            } catch (IOException e) {
                throw new IllegalStateException("Failed to load PlayFair tables", e);
            }
        }
    }

    private static volatile Tables cachedTables;

    private static Tables tables() {
        Tables t = cachedTables;
        if (t == null) {
            synchronized (PlayFairEngine.class) {
                t = cachedTables;
                if (t == null) {
                    t = new Tables();
                    cachedTables = t;
                }
            }
        }
        return t;
    }

    private byte[] keyMsg;

    byte[] setup(byte[] req) {
        if (req == null) return null;
        if (req.length == 16 && (req[4] & 0xFF) == 0x03 && (req[14] & 0xFF) < 4) {
            int mode = req[14] & 0xFF;
            keyMsg = null;
            return FP_REPLY_MSG[mode].clone();
        }
        if (req.length == 164 && (req[4] & 0xFF) == 0x03 && (req[12] & 0xFF) < 4) {
            keyMsg = req.clone();
            byte[] resp = new byte[32];
            System.arraycopy(FP_STAGE2_HEADER, 0, resp, 0, 12);
            System.arraycopy(req, 144, resp, 12, 20);
            return resp;
        }
        return null;
    }

    byte[] decryptKey(byte[] ekey) {
        if (keyMsg == null || ekey == null || ekey.length != 72) return null;
        return decrypt(keyMsg, ekey);
    }

    void close() {
        if (keyMsg != null) {
            Arrays.fill(keyMsg, (byte) 0);
            keyMsg = null;
        }
    }

    static byte[] decrypt(byte[] message3, byte[] cipherText) {
        Tables t = tables();
        int[] msg3 = toUnsignedInts(message3);
        int[] ct = toUnsignedInts(cipherText);

        int[] chunk1 = Arrays.copyOfRange(ct, 16, 32);
        int[] chunk2 = Arrays.copyOfRange(ct, 56, 72);
        int[] sapKey = new int[16];
        int[][] keySchedule = new int[11][4];
        int[] blockIn = new int[16];

        generateSessionKey(t, DEFAULT_SAP, msg3, sapKey);
        generateKeySchedule(t, sapKey, keySchedule);
        zXor(t, chunk2, blockIn);
        cycle(t, blockIn, keySchedule);

        int[] keyOut = new int[16];
        for (int i = 0; i < 16; i++) {
            keyOut[i] = (blockIn[i] ^ chunk1[i]) & 0xFF;
        }
        xXor(t, keyOut, keyOut);
        zXor(t, keyOut, keyOut);

        byte[] res = new byte[16];
        for (int i = 0; i < 16; i++) res[i] = (byte) keyOut[i];
        return res;
    }

    private static void zXor(Tables t, int[] in, int[] out) {
        for (int i = 0; i < 16; i++) out[i] = (in[i] ^ (t.zKey[i] & 0xFF)) & 0xFF;
    }

    private static void xXor(Tables t, int[] in, int[] out) {
        for (int i = 0; i < 16; i++) out[i] = (in[i] ^ (t.xKey[i] & 0xFF)) & 0xFF;
    }

    private static void tXor(Tables t, int[] in, int[] out) {
        for (int i = 0; i < 16; i++) out[i] = (in[i] ^ (t.tKey[i] & 0xFF)) & 0xFF;
    }

    private static void xorBlocks(int[] a, int[] b, int bOff, int[] out, int outOff) {
        for (int i = 0; i < 16; i++) {
            out[outOff + i] = (a[i] ^ b[bOff + i]) & 0xFF;
        }
    }

    private static void xorBlocksBytes(int[] a, byte[] b, int[] out, int outOff) {
        for (int i = 0; i < 16; i++) {
            out[outOff + i] = (a[i] ^ (b[i] & 0xFF)) & 0xFF;
        }
    }

    private static int getLe32(int[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static void putLe32(int[] b, int off, int v) {
        b[off] = v & 0xFF;
        b[off + 1] = (v >>> 8) & 0xFF;
        b[off + 2] = (v >>> 16) & 0xFF;
        b[off + 3] = (v >>> 24) & 0xFF;
    }

    private static int tableS1At(Tables t, int i, int idx) {
        int base = ((31 * i) % 0x28) << 8;
        return t.tableS1[base + (idx & 0xFF)] & 0xFF;
    }

    private static int tableS2At(Tables t, int i, int idx) {
        int base = ((97 * i) % 144) << 8;
        return t.tableS2[base + (idx & 0xFF)] & 0xFF;
    }

    private static int tableS4At(Tables t, int i, int idx) {
        int base = ((71 * i) % 144) << 8;
        return t.tableS4[base + (idx & 0xFF)] & 0xFF;
    }

    private static void permuteBlock1(Tables t, int[] block) {
        block[0] = t.tableS3[block[0]] & 0xFF;
        block[4] = t.tableS3[0x400 + block[4]] & 0xFF;
        block[8] = t.tableS3[0x800 + block[8]] & 0xFF;
        block[12] = t.tableS3[0xc00 + block[12]] & 0xFF;

        int tmp = block[13];
        block[13] = t.tableS3[0x100 + block[9]] & 0xFF;
        block[9] = t.tableS3[0xd00 + block[5]] & 0xFF;
        block[5] = t.tableS3[0x900 + block[1]] & 0xFF;
        block[1] = t.tableS3[0x500 + tmp] & 0xFF;

        tmp = block[2];
        block[2] = t.tableS3[0xa00 + block[10]] & 0xFF;
        block[10] = t.tableS3[0x200 + tmp] & 0xFF;
        tmp = block[6];
        block[6] = t.tableS3[0xe00 + block[14]] & 0xFF;
        block[14] = t.tableS3[0x600 + tmp] & 0xFF;

        tmp = block[3];
        block[3] = t.tableS3[0xf00 + block[7]] & 0xFF;
        block[7] = t.tableS3[0x300 + block[11]] & 0xFF;
        block[11] = t.tableS3[0x700 + block[15]] & 0xFF;
        block[15] = t.tableS3[0xb00 + tmp] & 0xFF;
    }

    private static void permuteBlock2(Tables t, int[] block, int round) {
        int r = round * 16;
        block[0] = tableS4At(t, r + 0, block[0]);
        block[4] = tableS4At(t, r + 4, block[4]);
        block[8] = tableS4At(t, r + 8, block[8]);
        block[12] = tableS4At(t, r + 12, block[12]);

        int tmp = block[13];
        block[13] = tableS4At(t, r + 13, block[9]);
        block[9] = tableS4At(t, r + 9, block[5]);
        block[5] = tableS4At(t, r + 5, block[1]);
        block[1] = tableS4At(t, r + 1, tmp);

        tmp = block[2];
        block[2] = tableS4At(t, r + 2, block[10]);
        block[10] = tableS4At(t, r + 10, tmp);
        tmp = block[6];
        block[6] = tableS4At(t, r + 6, block[14]);
        block[14] = tableS4At(t, r + 14, tmp);

        tmp = block[3];
        block[3] = tableS4At(t, r + 3, block[7]);
        block[7] = tableS4At(t, r + 7, block[11]);
        block[11] = tableS4At(t, r + 11, block[15]);
        block[15] = tableS4At(t, r + 15, tmp);
    }

    private static void generateKeySchedule(Tables t, int[] keyMaterial, int[][] keySchedule) {
        int[] buffer = new int[16];
        tXor(t, keyMaterial, buffer);
        int ti = 0;

        for (int round = 0; round < 11; round++) {
            keySchedule[round][0] = getLe32(buffer, 0);

            buffer[0] = (buffer[0] ^ tableS1At(t, ti, buffer[0x0d]) ^ INDEX_MANGLE[round]) & 0xFF;
            buffer[1] = (buffer[1] ^ tableS1At(t, ti + 1, buffer[0x0e])) & 0xFF;
            buffer[2] = (buffer[2] ^ tableS1At(t, ti + 2, buffer[0x0f])) & 0xFF;
            buffer[3] = (buffer[3] ^ tableS1At(t, ti + 3, buffer[0x0c])) & 0xFF;
            ti += 4;

            int kd0 = getLe32(buffer, 0);
            int kd1 = getLe32(buffer, 4);
            keySchedule[round][1] = kd1;
            kd1 ^= kd0;
            putLe32(buffer, 4, kd1);

            int kd2 = getLe32(buffer, 8);
            keySchedule[round][2] = kd2;
            kd2 ^= kd1;
            putLe32(buffer, 8, kd2);

            int kd3 = getLe32(buffer, 12);
            keySchedule[round][3] = kd3;
            kd3 ^= kd2;
            putLe32(buffer, 12, kd3);
        }
    }

    private static void cycle(Tables t, int[] block, int[][] keySchedule) {
        for (int k = 0; k < 4; k++) {
            putLe32(block, k * 4, getLe32(block, k * 4) ^ keySchedule[10][k]);
        }
        permuteBlock1(t, block);

        for (int round = 0; round < 9; round++) {
            int k0 = keySchedule[9 - round][0];
            int ab0 = t.tableS5[block[3] ^ ((k0 >>> 24) & 0xFF)]
                ^ t.tableS6[block[2] ^ ((k0 >>> 16) & 0xFF)]
                ^ t.tableS8[block[0] ^ (k0 & 0xFF)]
                ^ t.tableS7[block[1] ^ ((k0 >>> 8) & 0xFF)];
            putLe32(block, 0, ab0);

            int k1 = keySchedule[9 - round][1];
            int ab1 = t.tableS5[block[7] ^ ((k1 >>> 24) & 0xFF)]
                ^ t.tableS6[block[6] ^ ((k1 >>> 16) & 0xFF)]
                ^ t.tableS7[block[5] ^ ((k1 >>> 8) & 0xFF)]
                ^ t.tableS8[block[4] ^ (k1 & 0xFF)];
            putLe32(block, 4, ab1);

            int k2 = keySchedule[9 - round][2];
            int ab2 = t.tableS5[block[11] ^ ((k2 >>> 24) & 0xFF)]
                ^ t.tableS6[block[10] ^ ((k2 >>> 16) & 0xFF)]
                ^ t.tableS7[block[9] ^ ((k2 >>> 8) & 0xFF)]
                ^ t.tableS8[block[8] ^ (k2 & 0xFF)];
            putLe32(block, 8, ab2);

            int k3 = keySchedule[9 - round][3];
            int ab3 = t.tableS5[block[15] ^ ((k3 >>> 24) & 0xFF)]
                ^ t.tableS6[block[14] ^ ((k3 >>> 16) & 0xFF)]
                ^ t.tableS7[block[13] ^ ((k3 >>> 8) & 0xFF)]
                ^ t.tableS8[block[12] ^ (k3 & 0xFF)];
            putLe32(block, 12, ab3);

            permuteBlock2(t, block, 8 - round);
        }

        for (int k = 0; k < 4; k++) {
            putLe32(block, k * 4, getLe32(block, k * 4) ^ keySchedule[0][k]);
        }
    }

    private static void decryptMessage(Tables t, int[] messageIn, int[] decryptedMessage) {
        int[] buffer = new int[16];
        int mode = messageIn[12];

        for (int i = 0; i < 8; i++) {
            for (int j = 0; j < 16; j++) {
                if (mode == 3) {
                    buffer[j] = messageIn[(0x80 - 0x10 * i) + j];
                } else {
                    buffer[j] = messageIn[(0x10 * (i + 1)) + j];
                }
            }

            byte[] mk = t.messageKey[mode];
            for (int j = 0; j < 9; j++) {
                int base = 0x80 - 0x10 * j;
                buffer[0x0] = (tableS2At(t, base + 0x0, buffer[0x0]) ^ (mk[base + 0x0] & 0xFF)) & 0xFF;
                buffer[0x4] = (tableS2At(t, base + 0x4, buffer[0x4]) ^ (mk[base + 0x4] & 0xFF)) & 0xFF;
                buffer[0x8] = (tableS2At(t, base + 0x8, buffer[0x8]) ^ (mk[base + 0x8] & 0xFF)) & 0xFF;
                buffer[0xc] = (tableS2At(t, base + 0xc, buffer[0xc]) ^ (mk[base + 0xc] & 0xFF)) & 0xFF;

                int tmp = buffer[0x0d];
                buffer[0xd] = (tableS2At(t, base + 0xd, buffer[0x9]) ^ (mk[base + 0xd] & 0xFF)) & 0xFF;
                buffer[0x9] = (tableS2At(t, base + 0x9, buffer[0x5]) ^ (mk[base + 0x9] & 0xFF)) & 0xFF;
                buffer[0x5] = (tableS2At(t, base + 0x5, buffer[0x1]) ^ (mk[base + 0x5] & 0xFF)) & 0xFF;
                buffer[0x1] = (tableS2At(t, base + 0x1, tmp) ^ (mk[base + 0x1] & 0xFF)) & 0xFF;

                tmp = buffer[0x02];
                buffer[0x2] = (tableS2At(t, base + 0x2, buffer[0xa]) ^ (mk[base + 0x2] & 0xFF)) & 0xFF;
                buffer[0xa] = (tableS2At(t, base + 0xa, tmp) ^ (mk[base + 0xa] & 0xFF)) & 0xFF;
                tmp = buffer[0x06];
                buffer[0x6] = (tableS2At(t, base + 0x6, buffer[0xe]) ^ (mk[base + 0x6] & 0xFF)) & 0xFF;
                buffer[0xe] = (tableS2At(t, base + 0xe, tmp) ^ (mk[base + 0xe] & 0xFF)) & 0xFF;

                tmp = buffer[0x3];
                buffer[0x3] = (tableS2At(t, base + 0x3, buffer[0x7]) ^ (mk[base + 0x3] & 0xFF)) & 0xFF;
                buffer[0x7] = (tableS2At(t, base + 0x7, buffer[0xb]) ^ (mk[base + 0x7] & 0xFF)) & 0xFF;
                buffer[0xb] = (tableS2At(t, base + 0xb, buffer[0xf]) ^ (mk[base + 0xb] & 0xFF)) & 0xFF;
                buffer[0xf] = (tableS2At(t, base + 0xf, tmp) ^ (mk[base + 0xf] & 0xFF)) & 0xFF;

                int w0 = t.tableS9[0x000 + buffer[0x0]] ^ t.tableS9[0x100 + buffer[0x1]]
                    ^ t.tableS9[0x200 + buffer[0x2]] ^ t.tableS9[0x300 + buffer[0x3]];
                int w1 = t.tableS9[0x000 + buffer[0x4]] ^ t.tableS9[0x100 + buffer[0x5]]
                    ^ t.tableS9[0x200 + buffer[0x6]] ^ t.tableS9[0x300 + buffer[0x7]];
                int w2 = t.tableS9[0x000 + buffer[0x8]] ^ t.tableS9[0x100 + buffer[0x9]]
                    ^ t.tableS9[0x200 + buffer[0xa]] ^ t.tableS9[0x300 + buffer[0xb]];
                int w3 = t.tableS9[0x000 + buffer[0xc]] ^ t.tableS9[0x100 + buffer[0xd]]
                    ^ t.tableS9[0x200 + buffer[0xe]] ^ t.tableS9[0x300 + buffer[0xf]];
                putLe32(buffer, 0, w0);
                putLe32(buffer, 4, w1);
                putLe32(buffer, 8, w2);
                putLe32(buffer, 12, w3);
            }

            buffer[0x0] = t.tableS10[(0x0 << 8) + buffer[0x0]] & 0xFF;
            buffer[0x4] = t.tableS10[(0x4 << 8) + buffer[0x4]] & 0xFF;
            buffer[0x8] = t.tableS10[(0x8 << 8) + buffer[0x8]] & 0xFF;
            buffer[0xc] = t.tableS10[(0xc << 8) + buffer[0xc]] & 0xFF;

            int tmp = buffer[0x0d];
            buffer[0xd] = t.tableS10[(0xd << 8) + buffer[0x9]] & 0xFF;
            buffer[0x9] = t.tableS10[(0x9 << 8) + buffer[0x5]] & 0xFF;
            buffer[0x5] = t.tableS10[(0x5 << 8) + buffer[0x1]] & 0xFF;
            buffer[0x1] = t.tableS10[(0x1 << 8) + tmp] & 0xFF;

            tmp = buffer[0x02];
            buffer[0x2] = t.tableS10[(0x2 << 8) + buffer[0xa]] & 0xFF;
            buffer[0xa] = t.tableS10[(0xa << 8) + tmp] & 0xFF;
            tmp = buffer[0x06];
            buffer[0x6] = t.tableS10[(0x6 << 8) + buffer[0xe]] & 0xFF;
            buffer[0xe] = t.tableS10[(0xe << 8) + tmp] & 0xFF;

            tmp = buffer[0x3];
            buffer[0x3] = t.tableS10[(0x3 << 8) + buffer[0x7]] & 0xFF;
            buffer[0x7] = t.tableS10[(0x7 << 8) + buffer[0xb]] & 0xFF;
            buffer[0xb] = t.tableS10[(0xb << 8) + buffer[0xf]] & 0xFF;
            buffer[0xf] = t.tableS10[(0xf << 8) + tmp] & 0xFF;

            if (mode != 3) {
                if (i > 0) {
                    xorBlocks(buffer, messageIn, 0x10 * i, decryptedMessage, 0x10 * i);
                } else {
                    xorBlocksBytes(buffer, t.messageIv[mode], decryptedMessage, 0x10 * i);
                }
            } else {
                if (i < 7) {
                    xorBlocks(buffer, messageIn, 0x70 - 0x10 * i, decryptedMessage, 0x70 - 0x10 * i);
                } else {
                    xorBlocksBytes(buffer, t.messageIv[mode], decryptedMessage, 0x70 - 0x10 * i);
                }
            }
        }
    }

    private static void generateSessionKey(Tables t, int[] oldSap, int[] messageIn, int[] sessionKey) {
        int[] decryptedMessage = new int[128];
        int[] newSap = new int[320];
        int[] md5 = new int[16];

        decryptMessage(t, messageIn, decryptedMessage);

        System.arraycopy(STATIC_SOURCE_1, 0, newSap, 0x000, 0x11);
        System.arraycopy(decryptedMessage, 0, newSap, 0x011, 0x80);
        System.arraycopy(oldSap, 0x80, newSap, 0x091, 0x80);
        System.arraycopy(STATIC_SOURCE_2, 0, newSap, 0x111, 0x2f);
        System.arraycopy(INITIAL_SESSION_KEY, 0, sessionKey, 0, 16);

        for (int round = 0; round < 5; round++) {
            int base = round * 64;
            modifiedMd5(newSap, base, sessionKey, md5);
            sapHash(newSap, base, sessionKey);
            for (int k = 0; k < 4; k++) {
                putLe32(sessionKey, k * 4, getLe32(sessionKey, k * 4) + getLe32(md5, k * 4));
            }
        }

        for (int i = 0; i < 16; i += 4) {
            int a = sessionKey[i];
            sessionKey[i] = sessionKey[i + 3];
            sessionKey[i + 3] = a;
            int b = sessionKey[i + 1];
            sessionKey[i + 1] = sessionKey[i + 2];
            sessionKey[i + 2] = b;
        }
        for (int i = 0; i < 16; i++) {
            sessionKey[i] = (sessionKey[i] ^ 121) & 0xFF;
        }
    }

    private static void modifiedMd5(int[] src, int srcOff, int[] keyIn, int[] keyOut) {
        int[] blockIn = new int[64];
        System.arraycopy(src, srcOff, blockIn, 0, 64);

        int k0 = getLe32(keyIn, 0);
        int k1 = getLe32(keyIn, 4);
        int k2 = getLe32(keyIn, 8);
        int k3 = getLe32(keyIn, 12);

        int A = k0;
        int B = k1;
        int C = k2;
        int D = k3;

        for (int i = 0; i < 64; i++) {
            int j;
            if (i < 16) j = i;
            else if (i < 32) j = (5 * i + 1) % 16;
            else if (i < 48) j = (3 * i + 5) % 16;
            else j = (7 * i) % 16;

            int input = (blockIn[4 * j] << 24)
                | (blockIn[4 * j + 1] << 16)
                | (blockIn[4 * j + 2] << 8)
                | blockIn[4 * j + 3];

            int Z = A + input + MD5_K[i];
            if (i < 16) Z = Integer.rotateLeft(Z + ((B & C) | (~B & D)), MD5_SHIFT[i]);
            else if (i < 32) Z = Integer.rotateLeft(Z + ((B & D) | (C & ~D)), MD5_SHIFT[i]);
            else if (i < 48) Z = Integer.rotateLeft(Z + (B ^ C ^ D), MD5_SHIFT[i]);
            else Z = Integer.rotateLeft(Z + (C ^ (B | ~D)), MD5_SHIFT[i]);

            Z += B;
            int tmp = D;
            D = C;
            C = B;
            B = Z;
            A = tmp;

            if (i == 31) {
                swapWord(blockIn, A & 15, B & 15);
                swapWord(blockIn, C & 15, D & 15);
                swapWord(blockIn, (A >>> 4) & 15, (B >>> 4) & 15);
                swapWord(blockIn, (A >>> 8) & 15, (B >>> 8) & 15);
                swapWord(blockIn, (A >>> 12) & 15, (B >>> 12) & 15);
            }
        }

        putLe32(keyOut, 0, k0 + A);
        putLe32(keyOut, 4, k1 + B);
        putLe32(keyOut, 8, k2 + C);
        putLe32(keyOut, 12, k3 + D);
    }

    private static void swapWord(int[] block, int idxA, int idxB) {
        int a = getLe32(block, idxA * 4);
        int b = getLe32(block, idxB * 4);
        putLe32(block, idxA * 4, b);
        putLe32(block, idxB * 4, a);
    }

    private static int rol8(int input, int count) {
        int u = input & 0xFF;
        return ((u << count) & 0xFF) | (u >>> (8 - count));
    }

    private static long rol8x(int input, int count) {
        long u = input & 0xFFL;
        return ((u << count) | (u >>> (8 - count))) & 0xFFFFFFFFL;
    }

    private static long weirdRor8(int input, int count) {
        if (count == 0) return 0L;
        long u = input & 0xFFL;
        return (((u >>> count) & 0xFFL) | (u << (8 - count))) & 0xFFFFFFFFL;
    }

    private static long weirdRol8(int input, int count) {
        if (count == 0) return 0L;
        long u = input & 0xFFL;
        return (((u << count) & 0xFFL) | (u >>> (8 - count))) & 0xFFFFFFFFL;
    }

    private static long weirdRol32(long input, int count) {
        if (count == 0) return 0L;
        long u = input & 0xFFL;
        return ((u << count) ^ (u >>> (8 - count))) & 0xFFFFFFFFL;
    }

    private static void sapHash(int[] src, int srcOff, int[] keyOut) {
        int[] buffer0 = {0x96, 0x5F, 0xC6, 0x53, 0xF8, 0x46, 0xCC, 0x18, 0xDF, 0xBE, 0xB2, 0xF8, 0x38, 0xD7, 0xEC, 0x22, 0x03, 0xD1, 0x20, 0x8F};
        int[] buffer1 = new int[210];
        int[] buffer2 = {0x43, 0x54, 0x62, 0x7A, 0x18, 0xC3, 0xD6, 0xB3, 0x9A, 0x56, 0xF6, 0x1C, 0x14, 0x3F, 0x0C, 0x1D, 0x3B, 0x36, 0x83, 0xB1, 0x39, 0x51, 0x4A, 0xAA, 0x09, 0x3E, 0xFE, 0x44, 0xAF, 0xDE, 0xC3, 0x20, 0x9D, 0x42, 0x3A};
        int[] buffer3 = new int[132];
        int[] buffer4 = {0xED, 0x25, 0xD1, 0xBB, 0xBC, 0x27, 0x9F, 0x02, 0xA2, 0xA9, 0x11, 0x00, 0x0C, 0xB3, 0x52, 0xC0, 0xBD, 0xE3, 0x1B, 0x49, 0xC7};
        int[] i0Index = {18, 22, 23, 0, 5, 19, 32, 31, 10, 21, 30};

        for (int i = 0; i < 210; i++) {
            int inWord = getLe32(src, srcOff + (((i % 64) >>> 2) * 4));
            buffer1[i] = (inWord >>> ((3 - (i % 4)) << 3)) & 0xFF;
        }

        for (int i = 0; i < 840; i++) {
            int x = buffer1[(int) (((i - 155L) & 0xFFFFFFFFL) % 210L)];
            int y = buffer1[(int) (((i - 57L) & 0xFFFFFFFFL) % 210L)];
            int z = buffer1[(int) (((i - 13L) & 0xFFFFFFFFL) % 210L)];
            int w = buffer1[i % 210];
            buffer1[i % 210] = (rol8(y, 5) + (rol8(z, 3) ^ w) - rol8(x, 7)) & 0xFF;
        }

        garble(buffer0, buffer1, buffer2, buffer3, buffer4);

        Arrays.fill(keyOut, 0xE1);

        for (int i = 0; i < 11; i++) {
            if (i == 3) {
                keyOut[i] = 0x3d;
            } else {
                keyOut[i] = (keyOut[i] + buffer3[i0Index[i] * 4]) & 0xFF;
            }
        }
        for (int i = 0; i < 20; i++) keyOut[i % 16] = (keyOut[i % 16] ^ buffer0[i]) & 0xFF;
        for (int i = 0; i < 35; i++) keyOut[i % 16] = (keyOut[i % 16] ^ buffer2[i]) & 0xFF;
        for (int i = 0; i < 210; i++) keyOut[i % 16] = (keyOut[i % 16] ^ buffer1[i]) & 0xFF;

        for (int j = 0; j < 16; j++) {
            for (int i = 0; i < 16; i++) {
                int x = keyOut[(int) (((i - 7L) & 0xFFFFFFFFL) % 16L)];
                int y = keyOut[i % 16];
                int z = keyOut[(int) (((i - 37L) & 0xFFFFFFFFL) % 16L)];
                int w = keyOut[(int) (((i - 177L) & 0xFFFFFFFFL) % 16L)];
                keyOut[i] = (rol8(x, 1) ^ y ^ rol8(z, 6) ^ rol8(w, 5)) & 0xFF;
            }
        }
    }

    private static long u32(long v) {
        return v & 0xFFFFFFFFL;
    }

    private static void garble(int[] b0, int[] b1, int[] b2, int[] b3, int[] b4) {
        long tmp, tmp2, tmp3;
        long A, B, C, D, E, M, J, G, F, H, K, R, S, T, U, V, W, X, Y, Z;

        b2[12] = (int) ((0x14 + (((b1[64] & 92) | ((b1[99] / 3) & 35)) & b4[(int) (rol8x(b4[b1[206] % 21], 4) % 21)])) & 0xFF);
        b1[4] = ((b1[99] / 5) * (b1[99] / 5) * 2) & 0xFF;
        b2[34] = 0xb8;
        b1[153] = (b1[153] ^ (b2[b1[203] % 35] * b2[b1[203] % 35] * b1[190])) & 0xFF;
        b0[3] = (b0[3] - (((b4[b1[205] % 21] >>> 1) & 80) | 0xe6440)) & 0xFF;
        b0[16] = 0x93;
        b0[13] = 0x62;
        b1[33] = (b1[33] - (b4[b1[36] % 21] & 0xf6)) & 0xFF;

        tmp2 = b2[b1[67] % 35];
        b2[12] = 0x07;

        tmp = b0[b1[181] % 20];
        b1[2] = (b1[2] - 3136) & 0xFF;

        b0[19] = b4[b1[58] % 21] & 0xFF;
        b3[0] = (92 - b2[b1[32] % 35]) & 0xFF;
        b3[4] = (b2[b1[15] % 35] + 0x9e) & 0xFF;
        b1[34] = (b1[34] + (b4[((b2[b1[15] % 35] + 0x9e) & 0xFF) % 21] / 5)) & 0xFF;
        b0[19] = (int) ((b0[19] + 0xfffffee6L - ((b0[b3[4] % 20] >>> 1) & 102)) & 0xFF);

        // Matches C operator precedence: (7 - (b4[...] - 1)) & 7
        int shiftR = b4[b1[190] % 21] & 7;
        int shiftL = (7 - (b4[b1[190] % 21] - 1)) & 7;
        b1[15] = ((3 * (((b1[72] >>> shiftR) ^ (b1[72] << shiftL)) - (3 * b4[b1[126] % 21]))) ^ b1[15]) & 0xFF;

        int t181 = b2[b1[181] % 35];
        b0[15] = (b0[15] ^ (t181 * t181 * t181)) & 0xFF;
        b2[4] = (b2[4] ^ (b1[202] / 3)) & 0xFF;

        A = u32(92L - b0[b3[0] % 20]);
        E = u32((A & 0xc6L) | (u32(~b1[105]) & 0xc6L) | (A & u32(~b1[105])));
        b2[1] = (int) ((b2[1] + u32(u32(E * E) * E)) & 0xFF);

        b0[19] = (b0[19] ^ (((224 | (b4[b1[92] % 21] & 27)) * b2[b1[41] % 35]) / 3)) & 0xFF;
        b1[140] = (int) ((b1[140] + weirdRor8(92, b1[5] & 7)) & 0xFF);

        long nb4 = u32(~b1[4]);
        long x12 = u32(nb4 ^ b2[b1[12] % 35]);
        b2[12] = (int) ((b2[12] + (((x12 | b1[182]) & 192L) | (x12 & b1[182]))) & 0xFF);

        b1[36] = (b1[36] + 125) & 0xFF;

        int c74 = (74 & b1[138]) | ((74 | b1[138]) & b0[15]);
        int m43 = b0[b1[43] % 20];
        b1[124] = (int) (rol8x((c74 & m43) | ((c74 | m43) & 95), 4) & 0xFF);

        b3[8] = ((((b0[b3[4] % 20] & 95) & ((b4[b1[68] % 21] & 46) << 1)) | 16) ^ 92) & 0xFF;

        A = u32(b1[177] + b4[b1[79] % 21]);
        long t148 = (3L * b1[148]) / 5L;
        D = u32((((A >>> 1) | t148) & b2[1]) | ((A >>> 1) & t148));
        b3[12] = (int) ((-34L - D) & 0xFF);

        A = u32(8L - (b2[22] & 7));
        B = u32(b1[33] >>> (int) (A & 7));
        C = u32(b1[33] << (b2[22] & 7));
        b2[16] = (int) ((b2[16] + ((b2[b3[0] % 35] & 159) | b0[b3[4] % 20] | 8) - ((B ^ C) | 128L)) & 0xFF);

        b0[14] = (b0[14] ^ b2[b3[12] % 35]) & 0xFF;

        A = weirdRol8(b4[b0[b1[201] % 20] % 21], (b2[b1[112] % 35] << 1) & 7);
        D = u32((b0[b1[208] % 20] & 131) | (b0[b1[164] % 20] & 124));
        long d5 = D / 5L;
        b1[19] = (int) ((b1[19] + ((A & d5) | ((A | d5) & 37L))) & 0xFF);

        int p45 = b4[b1[45] % 21] + 92;
        b2[8] = (int) (weirdRor8(140, (p45 * p45) & 7) & 0xFF);
        b1[190] = 56;
        b2[8] = (b2[8] ^ b3[0]) & 0xFF;
        b1[53] = (~((b0[b1[83] % 20] | 204) / 5)) & 0xFF;
        b0[13] = (b0[13] + b0[b1[41] % 20]) & 0xFF;
        b0[10] = (((b2[b3[0] % 35] & b1[2]) | ((b2[b3[0] % 35] | b1[2]) & b3[12])) / 15) & 0xFF;

        int t56 = 56 | (b4[b1[2] % 21] & 68);
        int t8 = b2[b3[8] % 35];
        A = u32(((t56 | t8) & 42) | (t56 & t8));
        b3[16] = (int) ((u32(A * A) + 110L) & 0xFF);
        b3[20] = (202 - b3[16]) & 0xFF;
        b3[24] = b1[151] & 0xFF;
        b2[13] = (b2[13] ^ b4[b3[0] % 21]) & 0xFF;

        long m179 = u32(b2[b1[179] % 35] - 38L);
        B = u32((m179 & 177L) | (b3[12] & 177L));
        C = u32(m179 & b3[12]);
        long bc = u32(B | C);
        b3[28] = (int) ((30L + u32(bc * bc)) & 0xFF);
        b3[32] = (b3[28] + 62) & 0xFF;

        long b20p = u32(b3[20] + (b3[0] & 74));
        long nb40 = u32(~b4[b3[0] % 21]);
        A = u32((b20p | nb40) & 121L);
        B = u32(b20p & nb40);
        tmp3 = u32(A | B);
        long abXor = u32(tmp3 ^ 0xffffffa6L);
        C = u32(((abXor | b3[0]) & 4L) | (abXor & b3[0]));
        b1[47] = (int) (((b2[b1[89] % 35] + C) ^ b1[47]) & 0xFF);

        b3[36] = (int) ((((rol8((int) ((tmp & 179L) + 68L), 2) & b0[3]) | (tmp2 & u32(~b0[3]))) - 15L) & 0xFF);
        b1[123] = (b1[123] ^ 221) & 0xFF;

        A = u32((b4[b3[0] % 21] / 3L) - b2[b3[4] % 35]);
        C = u32((((b3[0] & 163) + 92) & 246) | (b3[0] & 92));
        E = u32(((C | b3[24]) & 54L) | (C & b3[24]));
        b3[40] = (int) ((A - E) & 0xFF);
        b3[44] = (int) ((tmp3 ^ 81L ^ (((b3[0] >>> 1) & 101) + 26)) & 0xFF);
        b3[48] = (b2[b3[4] % 35] & 27) & 0xFF;
        b3[52] = 27;
        b3[56] = 199;

        long p40_24 = u32(((b3[40] | b3[24]) & 177) | (b3[40] & b3[24]));
        long q1 = u32(((b4[b3[0] % 20] & 177) | 176) | (b4[b3[0] % 21] & u32(~3)));
        long q2 = u32((((b4[b3[0] % 21] & 1) + 176) | (b4[b3[0] % 21] & u32(~3))) & b3[56]);
        b3[64] = (int) ((b3[4] + ((((p40_24 & q1) | ((p40_24 & 199L) | q2)) & u32(~b3[52])) | b3[48])) & 0xFF);

        b2[33] = (b2[33] ^ b1[26]) & 0xFF;
        b1[106] = (b1[106] ^ b3[20] ^ 133) & 0xFF;
        b2[30] = (((b3[64] / 3) - (275 | (b3[0] & 247))) ^ b0[b1[122] % 20]) & 0xFF;
        b1[22] = ((b2[b1[90] % 35] & 95) | 68) & 0xFF;

        A = u32((b4[b3[36] % 21] & 184) | (b2[b3[44] % 35] & u32(~184)));
        b2[18] = (int) ((b2[18] + (u32(u32(A * A) * A) >>> 1)) & 0xFF);
        b2[5] = (b2[5] - b4[b1[92] % 21]) & 0xFF;

        A = u32((((b1[41] & u32(~24)) | (b2[b1[183] % 35] & 24)) & (b3[16] + 53)) | (b3[20] & b2[b3[20] % 35]));
        B = u32((b1[17] & u32(~b3[44])) | (b0[b1[59] % 20] & b3[44]));
        b2[18] = (int) ((b2[18] ^ u32(A * B)) & 0xFF);

        A = weirdRor8(b1[11], b2[b1[28] % 35] & 7) & 7L;
        B = u32((((b0[b1[93] % 20] & u32(~b0[14])) | (b0[14] & 150)) & u32(~28)) | (b1[7] & 28));
        long wrA = weirdRol8(b2[b3[0] % 35], (int) A);
        b2[22] = (int) ((((((B | wrA) & b2[33]) | (B & wrA)) + 74L)) & 0xFF);

        A = b4[(b0[b1[39] % 20] ^ 217) % 21];
        long m20_0 = u32(((b3[20] | b3[0]) & 214) | (b3[20] & b3[0]));
        b0[15] = (int) ((b0[15] - ((m20_0 & A) | ((m20_0 | A) & b3[32]))) & 0xFF);

        int b2_57 = b2[b1[57] % 35];
        int b0_64 = b0[b3[64] % 20];
        long m57_64 = (b2_57 & b0_64) | ((b0_64 | b2_57) & 95);
        B = u32((m57_64 | (b3[64] & 45) | 82) & 32);
        C = u32(m57_64 & ((b3[64] & 45) | 82));
        D = u32(((b3[0] / 3L) - (b3[64] | b1[22])) ^ (b3[28] + 62) ^ (B | C));
        T = b0[(int) ((D & 0xFFL) % 20L)];

        long p99 = b0[b1[99] % 20];
        b3[68] = (int) ((u32(u32(u32(p99 * p99) * p99) * p99) | b2[b3[64] % 35]) & 0xFF);

        U = b0[b1[50] % 20];
        W = b2[b1[138] % 35];
        X = b4[b1[39] % 21];
        Y = b0[b1[4] % 20];
        Z = b4[b1[202] % 21];
        V = b0[b1[151] % 20];
        S = b2[b1[14] % 35];
        R = b0[b1[145] % 20];

        int b2_68 = b2[b3[68] % 35];
        int b0_209 = b0[b1[209] % 20];
        A = u32((b2_68 & b0_209) | ((b2_68 | b0_209) & 24));
        B = weirdRol8(b4[b1[127] % 21], b2_68 & 7);
        C = u32((A & b0[10]) | (B & u32(~b0[10])));
        D = u32(7L ^ ((long) b4[b2[b3[36] % 35] % 21] << 1));
        b3[72] = (int) (((C & 71L) | (D & u32(~71))) & 0xFF);

        long lhs2 = (((b0[b3[20] % 20] << 1) & 159) | (b4[b1[190] % 21] & u32(~159)));
        long rhs2 = ((((b4[b3[64] % 21] & 110) | (b0[b1[25] % 20] & u32(~110))) & u32(~150)) | (b1[25] & 150));
        b2[2] = (int) ((b2[2] + (lhs2 & rhs2)) & 0xFF);

        b2[14] = (int) ((b2[14] - (((b2[b3[20] % 35] & (b3[72] ^ b2[b1[100] % 35])) & u32(~34)) | (b1[97] & 34))) & 0xFF);
        b0[17] = 115;

        long m17_20 = ((b4[b1[17] % 21] | b0[b3[20] % 20]) & b3[72]) | (b4[b1[17] % 21] & b0[b3[20] % 20]);
        long b50_3 = b1[50] / 3L;
        b1[23] = (int) ((b1[23] ^ (((m17_20 & b50_3) | ((m17_20 | b50_3) & 246L)) << 1)) & 0xFF);

        long m40_10 = ((b0[b3[40] % 20] | b1[10]) & 82) | (b0[b3[40] % 20] & b1[10]);
        b0[13] = (int) ((((m40_10 & 209L) | ((b0[b1[39] % 20] << 1) & 46)) >>> 1) & 0xFF);

        b2[33] = (b2[33] - (b1[113] & 9)) & 0xFF;
        b2[28] = (int) ((b2[28] - ((((2 | (b1[110] & 222)) >>> 1) & u32(~223)) | (b3[20] & 223))) & 0xFF);

        J = weirdRol8((int) (V | Z), (int) (U & 7));
        A = u32((b2[16] & T) | (W & u32(~b2[16])));
        B = u32((b1[33] & 17) | (X & u32(~17)));
        long ab5 = u32(A + B) / 5L;
        E = u32(((Y | ab5) & 147L) | (Y & ab5));
        int idxJE = (int) (u32(b3[8] + J + E) & 0xFFL);
        int b4JE = b4[idxJE % 21];
        M = u32((b3[40] & b4JE) | ((b3[40] | b4JE) & b2[23]));

        long b420m48 = u32(b4[b3[20] % 21] - 48L);
        long nb184 = u32(~b1[184]);
        b0[15] = (int) ((((b420m48 & nb184) | (b420m48 & 189L) | (189L & nb184)) & u32(u32(M * M) * M)) & 0xFF);

        b2[22] = (b2[22] + b1[183]) & 0xFF;
        b3[76] = ((3 * b4[b1[1] % 21]) ^ b3[0]) & 0xFF;

        A = b2[idxJE % 35];
        int b4_178 = b4[b1[178] % 21];
        F = u32(u32((((b4_178 & A) | ((b4_178 | A) & 209L)) * b0[b1[13] % 20])) * (b4[b1[26] % 21] >>> 1));
        long fPlus = u32(F + 0x733ffff9L);
        G = u32(u32(fPlus * 198L) - (u32(u32(fPlus * 396L) + 212L) & 212L) + 85L);
        b3[80] = (int) ((b3[36] + (G ^ 148L) + ((G ^ 107L) << 1) - 127L) & 0xFF);

        b3[84] = ((b2[b3[64] % 35] & 245) | (b2[b3[20] % 35] & 10)) & 0xFF;

        A = b0[b3[68] % 20] | 81;
        b2[18] = (int) ((b2[18] - ((u32(u32(A * A) * A) & u32(~b0[15])) | ((b3[80] / 15) & b0[15]))) & 0xFF);

        b3[88] = (int) ((b3[8] + J + E - b0[b1[160] % 20] + (b4[b0[idxJE % 20] % 21] / 3)) & 0xFF);

        B = u32(((R ^ b3[72]) & u32(~198)) | (u32(S * S) & 198L));
        int b4_69 = b4[b1[69] % 21];
        F = u32((b4_69 & b1[172]) | ((b4_69 | b1[172]) & u32(b3[12] - B + 77L)));
        b0[16] = (int) ((147L - ((b3[72] & ((F & 251L) | 1L)) | (((F & 250L) | b3[72]) & 198L))) & 0xFF);

        int b4_168 = b4[b1[168] % 21];
        int b0_29 = b0[b1[29] % 20];
        C = u32((b4_168 & b0_29 & 7) | ((b4_168 | b0_29) & 6));
        int b4_155 = b4[b1[155] % 21];
        F = u32((b4_155 & b1[105]) | ((b4_155 | b1[105]) & 141));
        b0[3] = (int) ((b0[3] - b4[(int) (weirdRol32(F, (int) C) % 21L)]) & 0xFF);

        b1[5] = (int) ((weirdRor8(b0[12], (b0[b1[61] % 20] / 5) & 7) ^ (u32(~b2[b3[84] % 35]) / 5L)) & 0xFF);
        b1[198] = (b1[198] + b1[3]) & 0xFF;

        A = 162 | b2[b3[64] % 35];
        b1[164] = (int) ((b1[164] + (u32(A * A) / 5L)) & 0xFF);

        G = weirdRor8(139, b3[80] & 7);
        long b4_64 = b4[b3[64] % 21];
        C = u32((u32(u32(b4_64 * b4_64) * b4_64) & 95L) | (b0[b3[40] % 20] & u32(~95)));
        int b0_20 = b0[b3[20] % 20];
        b3[92] = (int) (((G & 12L) | (b0_20 & 12L) | (G & b0_20) | C) & 0xFF);

        b2[12] = (b2[12] + (((b1[103] & 32) | (b3[92] & (b1[103] | 60)) | 16) / 3)) & 0xFF;
        b3[96] = b1[143] & 0xFF;
        b3[100] = 27;

        long m40_35 = ((b3[40] & u32(~b2[8])) | (b1[35] & b2[8])) & b3[64];
        b3[104] = (int) ((m40_35 ^ 119L) & 0xFF);
        b3[108] = (int) ((238L & (m40_35 << 1)) & 0xFF);

        long n64_84 = u32(~b3[64]) & (b3[84] / 3);
        b3[112] = (int) ((n64_84 ^ 49L) & 0xFF);
        b3[116] = (int) ((98L & (n64_84 << 1)) & 0xFF);

        A = u32((b1[35] & b2[8]) | (b3[40] & u32(~b2[8])));
        B = u32((A & b3[64]) | ((b3[84] / 3) & u32(~b3[64])));
        long fin = (B & (86 + ((b1[172] & 64) >>> 1)))
            | (((((b1[172] & 65) >>> 1) ^ 86) | (n64_84 | m40_35)) & b3[100]);
        b1[143] = (int) ((b3[96] - fin) & 0xFF);

        b2[29] = 162;

        A = u32(((b4[b3[88] % 21] & 160) | (b0[b1[125] % 20] & 95)) >>> 1);
        B = u32(b2[b1[149] % 35] ^ (b1[43] * b1[43]));
        b0[15] = (int) ((b0[15] + ((B & A) | ((A | B) & 115L))) & 0xFF);

        b3[120] = (b3[64] - b0[b3[40] % 20]) & 0xFF;
        b1[95] = b4[b3[20] % 21] & 0xFF;

        int b2_17 = b2[b1[17] % 35];
        A = weirdRor8(b2[b3[80] % 35], (b2_17 * b2_17 * b2_17) & 7);
        b0[7] = (int) ((b0[7] - u32(A * A)) & 0xFF);

        int b4_202 = b4[b1[202] % 21];
        b2[8] = (b2[8] - b1[184] + (b4_202 * b4_202 * b4_202)) & 0xFF;
        b0[16] = ((b2[b1[102] % 35] << 1) & 132) & 0xFF;
        b3[124] = ((b4[b3[40] % 21] >>> 1) ^ b3[68]) & 0xFF;

        b0[7] = (int) ((b0[7] - (b0[b1[191] % 20] - (((b4[b1[80] % 21] << 1) & u32(~177)) | (b4[b4[b3[88] % 21] % 21] & 177)))) & 0xFF);
        b0[6] = b0[b1[119] % 20] & 0xFF;

        A = u32((b4[b1[190] % 21] & u32(~209)) | (b1[118] & 209));
        int b0_120 = b0[b3[120] % 20];
        B = u32((long) b0_120 * b0_120);
        b0[12] = (int) (((b0[b3[84] % 20] ^ (b2[b1[71] % 35] + b2[b1[15] % 35])) & ((A & B) | ((A | B) & 27L))) & 0xFF);

        int b2_88 = b2[b3[88] % 35];
        B = u32((b1[32] & b2_88) | ((b1[32] | b2_88) & 23));
        D = u32(((b4[b1[57] % 21] * 231L) & 169L) | (B & 86L));
        F = u32((((b0[b1[82] % 20] & u32(~29)) | (b4[b3[124] % 21] & 29)) & 190L) | (b4[(int) ((D / 5L) % 21L)] & u32(~190)));
        long b0_40 = b0[b3[40] % 20];
        H = u32(u32(b0_40 * b0_40) * b0_40);
        K = u32((H & b1[82]) | (H & 92L) | (b1[82] & 92L));
        b3[128] = (int) ((((F & K) | ((F | K) & 192L)) ^ (D / 5L)) & 0xFF);

        b2[25] = (int) ((b2[25] ^ (((b0[b3[120] % 20] << 1) * b1[5]) - (weirdRol8(b3[76], b4[b3[124] % 21] & 7) & (b3[20] + 110)))) & 0xFF);
    }

    private static int[] toUnsignedInts(byte[] src) {
        int[] out = new int[src.length];
        for (int i = 0; i < src.length; i++) out[i] = src[i] & 0xFF;
        return out;
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length() / 2;
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
