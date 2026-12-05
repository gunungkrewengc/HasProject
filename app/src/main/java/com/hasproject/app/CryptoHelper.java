package com.hasproject.app;

import android.util.Base64;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.engines.XSalsa20Engine;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoHelper {
    private static final SecureRandom RNG = new SecureRandom();

    public static String encryptAesGcm(String plaintext, String passphrase) throws Exception {
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        RNG.nextBytes(salt);
        RNG.nextBytes(iv);

        byte[] key = deriveKey(passphrase, salt);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        byte[] out = new byte[1 + 16 + 12 + ct.length];
        out[0] = 0x01;
        System.arraycopy(salt, 0, out, 1, 16);
        System.arraycopy(iv, 0, out, 17, 12);
        System.arraycopy(ct, 0, out, 29, ct.length);
        return Base64.encodeToString(out, Base64.NO_WRAP);
    }

    public static String decryptAesGcm(String b64, String passphrase) throws Exception {
        byte[] raw = Base64.decode(b64.trim(), Base64.DEFAULT);
        if (raw.length < 45 || raw[0] != 0x01) {
            throw new IllegalArgumentException("Payload terenkripsi tidak valid");
        }
        byte[] salt = Arrays.copyOfRange(raw, 1, 17);
        byte[] iv = Arrays.copyOfRange(raw, 17, 29);
        byte[] ct = Arrays.copyOfRange(raw, 29, raw.length);

        byte[] key = deriveKey(passphrase, salt);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        byte[] pt = cipher.doFinal(ct);
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static byte[] deriveKey(String passphrase, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase.toCharArray(), salt, 100000, 256);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return skf.generateSecret(spec).getEncoded();
    }

    /**
     * LibSodium crypto_box_seal (X25519 + Blake2b-192 nonce + HSalsa20 + XSalsa20Poly1305)
     * 100% pure Java untuk upload GitHub Actions Secrets langsung dari APK.
     */
    public static String encryptGithubSecret(String publicKeyB64, String secretValue) {
        byte[] recipientPkBytes = Base64.decode(publicKeyB64.trim(), Base64.DEFAULT);
        if (recipientPkBytes.length != 32) {
            throw new IllegalArgumentException("Public key GitHub harus 32 byte");
        }
        byte[] msg = secretValue.getBytes(StandardCharsets.UTF_8);

        // 1. Ephemeral X25519 keypair
        X25519KeyPairGenerator kpg = new X25519KeyPairGenerator();
        kpg.init(new X25519KeyGenerationParameters(RNG));
        AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
        X25519PrivateKeyParameters ephSk = (X25519PrivateKeyParameters) kp.getPrivate();
        X25519PublicKeyParameters ephPk = (X25519PublicKeyParameters) kp.getPublic();
        byte[] ephPkBytes = ephPk.getEncoded();

        // 2. Nonce = BLAKE2b-24(ephPk || recipientPk)
        Blake2bDigest b2 = new Blake2bDigest(192);
        b2.update(ephPkBytes, 0, 32);
        b2.update(recipientPkBytes, 0, 32);
        byte[] nonce = new byte[24];
        b2.doFinal(nonce, 0);

        // 3. Shared secret = X25519(ephSk, recipientPk)
        X25519Agreement agr = new X25519Agreement();
        agr.init(ephSk);
        byte[] shared = new byte[32];
        agr.calculateAgreement(new X25519PublicKeyParameters(recipientPkBytes, 0), shared, 0);

        // 4. Symmetric key = HSalsa20(shared, 16 zero bytes)
        byte[] symKey = hsalsa20(shared, new byte[16]);

        // 5. XSalsa20 keystream: 32-byte Poly1305 key + ciphertext
        XSalsa20Engine xsalsa = new XSalsa20Engine();
        xsalsa.init(true, new ParametersWithIV(new KeyParameter(symKey), nonce));
        byte[] inputBuf = new byte[32 + msg.length];
        System.arraycopy(msg, 0, inputBuf, 32, msg.length);
        byte[] outBuf = new byte[32 + msg.length];
        xsalsa.processBytes(inputBuf, 0, inputBuf.length, outBuf, 0);

        byte[] polyKey = Arrays.copyOfRange(outBuf, 0, 32);
        byte[] ct = Arrays.copyOfRange(outBuf, 32, outBuf.length);

        Poly1305 poly = new Poly1305();
        poly.init(new KeyParameter(polyKey));
        poly.update(ct, 0, ct.length);
        byte[] tag = new byte[16];
        poly.doFinal(tag, 0);

        // 6. Output = ephPk (32) || tag (16) || ct
        byte[] sealed = new byte[32 + 16 + ct.length];
        System.arraycopy(ephPkBytes, 0, sealed, 0, 32);
        System.arraycopy(tag, 0, sealed, 32, 16);
        System.arraycopy(ct, 0, sealed, 48, ct.length);
        return Base64.encodeToString(sealed, Base64.NO_WRAP);
    }

    private static byte[] hsalsa20(byte[] key, byte[] in16) {
        int[] x = new int[16];
        x[0] = 0x61707865;
        x[1] = loadLE(key, 0);
        x[2] = loadLE(key, 4);
        x[3] = loadLE(key, 8);
        x[4] = loadLE(key, 12);
        x[5] = 0x3320646e;
        x[6] = loadLE(in16, 0);
        x[7] = loadLE(in16, 4);
        x[8] = loadLE(in16, 8);
        x[9] = loadLE(in16, 12);
        x[10] = 0x79622d32;
        x[11] = loadLE(key, 16);
        x[12] = loadLE(key, 20);
        x[13] = loadLE(key, 24);
        x[14] = loadLE(key, 28);
        x[15] = 0x6b206574;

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

        byte[] out = new byte[32];
        storeLE(x[0], out, 0);
        storeLE(x[5], out, 4);
        storeLE(x[10], out, 8);
        storeLE(x[15], out, 12);
        storeLE(x[6], out, 16);
        storeLE(x[7], out, 20);
        storeLE(x[8], out, 24);
        storeLE(x[9], out, 28);
        return out;
    }

    private static int loadLE(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static void storeLE(int v, byte[] b, int off) {
        b[off] = (byte) (v & 0xFF);
        b[off + 1] = (byte) ((v >>> 8) & 0xFF);
        b[off + 2] = (byte) ((v >>> 16) & 0xFF);
        b[off + 3] = (byte) ((v >>> 24) & 0xFF);
    }
}
