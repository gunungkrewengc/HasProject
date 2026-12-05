package com.hasproject.app;

import android.util.Base64;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Pure-Java Libsodium crypto_box_seal implementation for GitHub Actions Secrets API.
 * Matches libsodium crypto_box_seal (X25519 + BLAKE2b-24 nonce + XSalsa20-Poly1305) byte-for-byte.
 */
public final class SealedBox {
    private static final BigInteger P25519 = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger P25519_M2 = P25519.subtract(BigInteger.TWO);
    private static final BigInteger A24 = BigInteger.valueOf(121665);
    private static final BigInteger P1305 = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
    private static final BigInteger MOD128 = BigInteger.ONE.shiftLeft(128);
    private static final byte[] BASEPOINT = new byte[32];
    static {
        BASEPOINT[0] = 9;
    }

    private static final long[] BLAKE2B_IV = {
        0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL, 0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
        0x510e527fade682d1L, 0x9b05688c2b3e6c1fL, 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L
    };

    private static final byte[][] BLAKE2B_SIGMA = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
        { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
        { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
        { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
        { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
    };

    private SealedBox() {}

    public static String sealForGitHub(String secretValue, String base64PublicKey, SecureRandom rng) {
        byte[] recipientPk = Base64.decode(base64PublicKey.trim(), Base64.DEFAULT);
        if (recipientPk.length != 32) {
            throw new IllegalArgumentException("GitHub public key harus 32 byte");
        }
        byte[] msg = secretValue.getBytes(StandardCharsets.UTF_8);
        byte[] sealed = seal(msg, recipientPk, rng);
        return Base64.encodeToString(sealed, Base64.NO_WRAP);
    }

    public static byte[] seal(byte[] msg, byte[] recipientPk, SecureRandom rng) {
        byte[] esk = new byte[32];
        rng.nextBytes(esk);
        byte[] epk = x25519(esk, BASEPOINT);

        byte[] pkPair = new byte[64];
        System.arraycopy(epk, 0, pkPair, 0, 32);
        System.arraycopy(recipientPk, 0, pkPair, 32, 32);
        byte[] nonce = blake2b(pkPair, 24);

        byte[] box = cryptoBoxEasy(msg, nonce, recipientPk, esk);
        byte[] out = new byte[32 + box.length];
        System.arraycopy(epk, 0, out, 0, 32);
        System.arraycopy(box, 0, out, 32, box.length);
        return out;
    }

    private static byte[] cryptoBoxEasy(byte[] msg, byte[] nonce24, byte[] theirPk, byte[] mySk) {
        byte[] shared = x25519(mySk, theirPk);
        byte[] k = salsaCore(new byte[16], shared, true);
        byte[] nonce16 = Arrays.copyOfRange(nonce24, 0, 16);
        byte[] subkey = salsaCore(nonce16, k, true);

        int totalLen = 32 + msg.length;
        byte[] ks = new byte[((totalLen + 63) / 64) * 64];
        long ctr = 0L;
        int off = 0;
        byte[] blockIn = new byte[16];
        System.arraycopy(nonce24, 16, blockIn, 0, 8);
        while (off < totalLen) {
            packLE64(blockIn, 8, ctr);
            byte[] block = salsaCore(blockIn, subkey, false);
            System.arraycopy(block, 0, ks, off, 64);
            off += 64;
            ctr++;
        }

        byte[] polyKey = Arrays.copyOfRange(ks, 0, 32);
        byte[] ct = new byte[msg.length];
        for (int i = 0; i < msg.length; i++) {
            ct[i] = (byte) ((msg[i] & 0xFF) ^ (ks[32 + i] & 0xFF));
        }
        byte[] mac = poly1305(polyKey, ct);
        byte[] out = new byte[16 + ct.length];
        System.arraycopy(mac, 0, out, 0, 16);
        System.arraycopy(ct, 0, out, 16, ct.length);
        return out;
    }

    private static byte[] x25519(byte[] scalarBytes, byte[] uBytes) {
        byte[] k = Arrays.copyOf(scalarBytes, 32);
        k[0] = (byte) (k[0] & 248);
        k[31] = (byte) ((k[31] & 127) | 64);
        BigInteger scalar = fromLittleEndian(k);

        byte[] u = Arrays.copyOf(uBytes, 32);
        u[31] = (byte) (u[31] & 127);
        BigInteger x1 = fromLittleEndian(u).mod(P25519);

        BigInteger x2 = BigInteger.ONE;
        BigInteger z2 = BigInteger.ZERO;
        BigInteger x3 = x1;
        BigInteger z3 = BigInteger.ONE;
        int swap = 0;

        for (int t = 254; t >= 0; t--) {
            int kt = scalar.testBit(t) ? 1 : 0;
            swap ^= kt;
            if (swap != 0) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = kt;

            BigInteger a = x2.add(z2).mod(P25519);
            BigInteger aa = a.multiply(a).mod(P25519);
            BigInteger b = x2.subtract(z2).mod(P25519);
            BigInteger bb = b.multiply(b).mod(P25519);
            BigInteger e = aa.subtract(bb).mod(P25519);
            BigInteger c = x3.add(z3).mod(P25519);
            BigInteger d = x3.subtract(z3).mod(P25519);
            BigInteger da = d.multiply(a).mod(P25519);
            BigInteger cb = c.multiply(b).mod(P25519);

            BigInteger daPlusCb = da.add(cb).mod(P25519);
            BigInteger daMinusCb = da.subtract(cb).mod(P25519);
            x3 = daPlusCb.multiply(daPlusCb).mod(P25519);
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P25519)).mod(P25519);
            x2 = aa.multiply(bb).mod(P25519);
            z2 = e.multiply(aa.add(A24.multiply(e).mod(P25519)).mod(P25519)).mod(P25519);
        }

        if (swap != 0) {
            BigInteger tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }

        BigInteger res = x2.multiply(z2.modPow(P25519_M2, P25519)).mod(P25519);
        return toLittleEndian(res, 32);
    }

    private static byte[] blake2b(byte[] data, int outLen) {
        long[] h = Arrays.copyOf(BLAKE2B_IV, 8);
        h[0] ^= 0x01010000L ^ (outLen & 0xFFL);

        long t = 0L;
        int pos = 0;
        int n = data.length;
        long[] v = new long[16];
        long[] m = new long[16];
        byte[] block = new byte[128];

        while (true) {
            int rem = n - pos;
            boolean isLast = rem <= 128;
            int chunkLen = isLast ? rem : 128;
            Arrays.fill(block, (byte) 0);
            if (chunkLen > 0) {
                System.arraycopy(data, pos, block, 0, chunkLen);
            }
            t += chunkLen;
            pos += chunkLen;

            System.arraycopy(h, 0, v, 0, 8);
            System.arraycopy(BLAKE2B_IV, 0, v, 8, 8);
            v[12] ^= t;
            if (isLast) {
                v[14] ^= -1L;
            }
            for (int i = 0; i < 16; i++) {
                m[i] = unpackLE64(block, i * 8);
            }

            for (int r = 0; r < 12; r++) {
                byte[] s = BLAKE2B_SIGMA[r % 10];
                g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
                g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
                g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
                g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
            }

            for (int i = 0; i < 8; i++) {
                h[i] ^= v[i] ^ v[i + 8];
            }
            if (isLast) break;
        }

        byte[] full = new byte[64];
        for (int i = 0; i < 8; i++) {
            packLE64(full, i * 8, h[i]);
        }
        return Arrays.copyOf(full, outLen);
    }

    private static void g(long[] v, int a, int b, int c, int d, long x, long y) {
        v[a] = v[a] + v[b] + x;
        v[d] = Long.rotateRight(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = Long.rotateRight(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = Long.rotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = Long.rotateRight(v[b] ^ v[c], 63);
    }

    private static byte[] salsaCore(byte[] in16, byte[] key32, boolean isHsalsa) {
        int[] st = new int[16];
        st[0] = 0x61707865;
        st[1] = unpackLE32(key32, 0);
        st[2] = unpackLE32(key32, 4);
        st[3] = unpackLE32(key32, 8);
        st[4] = unpackLE32(key32, 12);
        st[5] = 0x3320646e;
        st[6] = unpackLE32(in16, 0);
        st[7] = unpackLE32(in16, 4);
        st[8] = unpackLE32(in16, 8);
        st[9] = unpackLE32(in16, 12);
        st[10] = 0x79622d32;
        st[11] = unpackLE32(key32, 16);
        st[12] = unpackLE32(key32, 20);
        st[13] = unpackLE32(key32, 24);
        st[14] = unpackLE32(key32, 28);
        st[15] = 0x6b206574;

        int[] x = Arrays.copyOf(st, 16);
        for (int i = 0; i < 10; i++) {
            x[4]  ^= Integer.rotateLeft(x[0]  + x[12], 7);
            x[8]  ^= Integer.rotateLeft(x[4]  + x[0],  9);
            x[12] ^= Integer.rotateLeft(x[8]  + x[4],  13);
            x[0]  ^= Integer.rotateLeft(x[12] + x[8],  18);

            x[9]  ^= Integer.rotateLeft(x[5]  + x[1],  7);
            x[13] ^= Integer.rotateLeft(x[9]  + x[5],  9);
            x[1]  ^= Integer.rotateLeft(x[13] + x[9],  13);
            x[5]  ^= Integer.rotateLeft(x[1]  + x[13], 18);

            x[14] ^= Integer.rotateLeft(x[10] + x[6],  7);
            x[2]  ^= Integer.rotateLeft(x[14] + x[10], 9);
            x[6]  ^= Integer.rotateLeft(x[2]  + x[14], 13);
            x[10] ^= Integer.rotateLeft(x[6]  + x[2],  18);

            x[3]  ^= Integer.rotateLeft(x[15] + x[11], 7);
            x[7]  ^= Integer.rotateLeft(x[3]  + x[15], 9);
            x[11] ^= Integer.rotateLeft(x[7]  + x[3],  13);
            x[15] ^= Integer.rotateLeft(x[11] + x[7],  18);

            x[1]  ^= Integer.rotateLeft(x[0]  + x[3],  7);
            x[2]  ^= Integer.rotateLeft(x[1]  + x[0],  9);
            x[3]  ^= Integer.rotateLeft(x[2]  + x[1],  13);
            x[0]  ^= Integer.rotateLeft(x[3]  + x[2],  18);

            x[6]  ^= Integer.rotateLeft(x[5]  + x[4],  7);
            x[7]  ^= Integer.rotateLeft(x[6]  + x[5],  9);
            x[4]  ^= Integer.rotateLeft(x[7]  + x[6],  13);
            x[5]  ^= Integer.rotateLeft(x[4]  + x[7],  18);

            x[11] ^= Integer.rotateLeft(x[10] + x[9],  7);
            x[8]  ^= Integer.rotateLeft(x[11] + x[10], 9);
            x[9]  ^= Integer.rotateLeft(x[8]  + x[11], 13);
            x[10] ^= Integer.rotateLeft(x[9]  + x[8],  18);

            x[12] ^= Integer.rotateLeft(x[15] + x[14], 7);
            x[13] ^= Integer.rotateLeft(x[12] + x[15], 9);
            x[14] ^= Integer.rotateLeft(x[13] + x[12], 13);
            x[15] ^= Integer.rotateLeft(x[14] + x[13], 18);
        }

        if (isHsalsa) {
            byte[] out = new byte[32];
            packLE32(out, 0, x[0]);
            packLE32(out, 4, x[5]);
            packLE32(out, 8, x[10]);
            packLE32(out, 12, x[15]);
            packLE32(out, 16, x[6]);
            packLE32(out, 20, x[7]);
            packLE32(out, 24, x[8]);
            packLE32(out, 28, x[9]);
            return out;
        }
        byte[] out = new byte[64];
        for (int i = 0; i < 16; i++) {
            packLE32(out, i * 4, x[i] + st[i]);
        }
        return out;
    }

    private static byte[] poly1305(byte[] key32, byte[] msg) {
        byte[] rb = Arrays.copyOfRange(key32, 0, 16);
        rb[3] &= 15; rb[7] &= 15; rb[11] &= 15; rb[15] &= 15;
        rb[4] &= (byte) 252; rb[8] &= (byte) 252; rb[12] &= (byte) 252;
        BigInteger r = fromLittleEndian(rb);
        BigInteger s = fromLittleEndian(Arrays.copyOfRange(key32, 16, 32));

        BigInteger acc = BigInteger.ZERO;
        for (int i = 0; i < msg.length; i += 16) {
            int len = Math.min(16, msg.length - i);
            byte[] chunk = new byte[len + 1];
            System.arraycopy(msg, i, chunk, 0, len);
            chunk[len] = 1;
            BigInteger n = fromLittleEndian(chunk);
            acc = acc.add(n).multiply(r).mod(P1305);
        }
        acc = acc.add(s).mod(MOD128);
        return toLittleEndian(acc, 16);
    }

    private static BigInteger fromLittleEndian(byte[] le) {
        byte[] be = new byte[le.length];
        for (int i = 0; i < le.length; i++) {
            be[i] = le[le.length - 1 - i];
        }
        return new BigInteger(1, be);
    }

    private static byte[] toLittleEndian(BigInteger val, int len) {
        byte[] be = val.toByteArray();
        byte[] le = new byte[len];
        int beIdx = be.length - 1;
        for (int i = 0; i < len && beIdx >= 0; i++, beIdx--) {
            le[i] = be[beIdx];
        }
        return le;
    }

    private static int unpackLE32(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static void packLE32(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xFF);
        b[off + 1] = (byte) ((v >>> 8) & 0xFF);
        b[off + 2] = (byte) ((v >>> 16) & 0xFF);
        b[off + 3] = (byte) ((v >>> 24) & 0xFF);
    }

    private static long unpackLE64(byte[] b, int off) {
        return ((long) b[off] & 0xFFL)
            | (((long) b[off + 1] & 0xFFL) << 8)
            | (((long) b[off + 2] & 0xFFL) << 16)
            | (((long) b[off + 3] & 0xFFL) << 24)
            | (((long) b[off + 4] & 0xFFL) << 32)
            | (((long) b[off + 5] & 0xFFL) << 40)
            | (((long) b[off + 6] & 0xFFL) << 48)
            | (((long) b[off + 7] & 0xFFL) << 56);
    }

    private static void packLE64(byte[] b, int off, long v) {
        b[off] = (byte) (v & 0xFFL);
        b[off + 1] = (byte) ((v >>> 8) & 0xFFL);
        b[off + 2] = (byte) ((v >>> 16) & 0xFFL);
        b[off + 3] = (byte) ((v >>> 24) & 0xFFL);
        b[off + 4] = (byte) ((v >>> 32) & 0xFFL);
        b[off + 5] = (byte) ((v >>> 40) & 0xFFL);
        b[off + 6] = (byte) ((v >>> 48) & 0xFFL);
        b[off + 7] = (byte) ((v >>> 56) & 0xFFL);
    }
}
