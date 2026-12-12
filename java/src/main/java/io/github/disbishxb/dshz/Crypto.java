package io.github.disbishxb.dshz;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Argon2id key derivation (Bouncy Castle, pure Java) and
 * XChaCha20-Poly1305 authenticated encryption (HChaCha20 hand-rolled per
 * draft-irtf-cfrg-xchacha, ChaCha20/Poly1305 per RFC 8439).
 */
final class Crypto {

    static final int KEY_LEN = 32;
    static final int NONCE_LEN = 24;
    static final int TAG_LEN = 16;

    private static final byte[] ZEROS = new byte[16];

    private Crypto() {}

    static byte[] random(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    static byte[] deriveKey(char[] password, byte[] salt, long mKib, long iters, long par)
            throws DshzException {
        try {
            Argon2Parameters.Builder builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withSalt(salt)
                    .withParallelism((int) par)
                    .withMemoryAsKB((int) mKib)
                    .withIterations((int) iters);
            Argon2BytesGenerator gen = new Argon2BytesGenerator();
            gen.init(builder.build());
            byte[] out = new byte[KEY_LEN];
            gen.generateBytes(password, out);
            return out;
        } catch (IllegalArgumentException e) {
            throw new DshzException("bad Argon2id parameters: " + e.getMessage(), e);
        }
    }

    /** HChaCha20: derive a 32-byte subkey from key + first 16 nonce bytes. */
    static byte[] hChaCha20(byte[] key32, byte[] nonce16) {
        int[] s = new int[16];
        s[0] = 0x61707865; // "expa"
        s[1] = 0x3320646e; // "nd 3"
        s[2] = 0x79622d32; // "2-by"
        s[3] = 0x6b206574; // "te k"
        for (int i = 0; i < 8; i++) {
            s[4 + i] = LE.i32(key32, i * 4);
        }
        for (int i = 0; i < 4; i++) {
            s[12 + i] = LE.i32(nonce16, i * 4);
        }
        for (int i = 0; i < 10; i++) {
            qr(s, 0, 4, 8, 12);
            qr(s, 1, 5, 9, 13);
            qr(s, 2, 6, 10, 14);
            qr(s, 3, 7, 11, 15);
            qr(s, 0, 5, 10, 15);
            qr(s, 1, 6, 11, 12);
            qr(s, 2, 7, 8, 13);
            qr(s, 3, 4, 9, 14);
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 4; i++) {
            LE.write32(out, i * 4, s[i]);
            LE.write32(out, 16 + i * 4, s[12 + i]);
        }
        return out;
    }

    private static void qr(int[] s, int a, int b, int c, int d) {
        s[a] += s[b];
        s[d] ^= s[a];
        s[d] = Integer.rotateLeft(s[d], 16);
        s[c] += s[d];
        s[b] ^= s[c];
        s[b] = Integer.rotateLeft(s[b], 12);
        s[a] += s[b];
        s[d] ^= s[a];
        s[d] = Integer.rotateLeft(s[d], 8);
        s[c] += s[d];
        s[b] ^= s[c];
        s[b] = Integer.rotateLeft(s[b], 7);
    }

    private static void poly1305Update(Poly1305 mac, byte[] data, int off, int len) {
        if (len > 0) {
            mac.update(data, off, len);
        }
    }

    private static byte[] poly1305Mac(byte[] otk, byte[] aad, byte[] ct) {
        Poly1305 mac = new Poly1305();
        mac.init(new KeyParameter(otk));
        poly1305Update(mac, aad, 0, aad.length);
        if (aad.length % 16 != 0) {
            poly1305Update(mac, ZEROS, 0, 16 - aad.length % 16);
        }
        poly1305Update(mac, ct, 0, ct.length);
        if (ct.length % 16 != 0) {
            poly1305Update(mac, ZEROS, 0, 16 - ct.length % 16);
        }
        byte[] lens = new byte[16];
        LE.write64(lens, 0, aad.length);
        LE.write64(lens, 8, ct.length);
        poly1305Update(mac, lens, 0, 16);
        byte[] out = new byte[16];
        mac.doFinal(out, 0);
        return out;
    }

    /** ChaCha20 block function (RFC 8439 §2.3): 64-byte keystream block. */
    private static void chacha20Block(int[] state, byte[] out) {
        int[] x = state.clone();
        for (int i = 0; i < 10; i++) {
            qr(x, 0, 4, 8, 12);
            qr(x, 1, 5, 9, 13);
            qr(x, 2, 6, 10, 14);
            qr(x, 3, 7, 11, 15);
            qr(x, 0, 5, 10, 15);
            qr(x, 1, 6, 11, 12);
            qr(x, 2, 7, 8, 13);
            qr(x, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            LE.write32(out, i * 4, x[i] + state[i]);
        }
    }

    private static int[] chachaState(byte[] key32, int counter, byte[] nonce12) {
        int[] s = new int[16];
        s[0] = 0x61707865; // "expa"
        s[1] = 0x3320646e; // "nd 3"
        s[2] = 0x79622d32; // "2-by"
        s[3] = 0x6b206574; // "te k"
        for (int i = 0; i < 8; i++) {
            s[4 + i] = LE.i32(key32, i * 4);
        }
        s[12] = counter;
        for (int i = 0; i < 3; i++) {
            s[13 + i] = LE.i32(nonce12, i * 4);
        }
        return s;
    }

    /** ChaCha20 (IETF, 12-byte nonce) keystream starting at `counter`. */
    static byte[] chacha20Stream(byte[] key32, int counter, byte[] nonce12, int len) {
        byte[] out = new byte[len];
        byte[] block = new byte[64];
        int c = counter;
        int off = 0;
        while (off < len) {
            chacha20Block(chachaState(key32, c, nonce12), block);
            int n = Math.min(64, len - off);
            System.arraycopy(block, 0, out, off, n);
            off += n;
            c++;
        }
        return out;
    }

    /** XChaCha20-Poly1305 encrypt: returns ciphertext || 16-byte tag. */
    static byte[] encrypt(byte[] key, byte[] nonce24, byte[] plain) throws DshzException {
        byte[] subkey = hChaCha20(key, nonce24);
        byte[] iv12 = new byte[12]; // 4 zero bytes || nonce[16..24] (libsodium/RustCrypto)
        System.arraycopy(nonce24, 16, iv12, 4, 8);
        byte[] otk = chacha20Stream(subkey, 0, iv12, 32);
        byte[] ks = chacha20Stream(subkey, 1, iv12, plain.length);
        byte[] ct = new byte[plain.length];
        for (int i = 0; i < plain.length; i++) {
            ct[i] = (byte) (plain[i] ^ ks[i]);
        }
        byte[] tag = poly1305Mac(otk, new byte[0], ct);
        byte[] out = new byte[ct.length + TAG_LEN];
        System.arraycopy(ct, 0, out, 0, ct.length);
        System.arraycopy(tag, 0, out, ct.length, TAG_LEN);
        return out;
    }

    /** XChaCha20-Poly1305 decrypt (input = ciphertext || tag). */
    static byte[] decrypt(byte[] key, byte[] nonce24, byte[] in) throws DshzException {
        if (in.length < TAG_LEN) {
            throw DshzException.corrupt("ciphertext shorter than tag");
        }
        int ctLen = in.length - TAG_LEN;
        byte[] subkey = hChaCha20(key, nonce24);
        byte[] iv12 = new byte[12]; // 4 zero bytes || nonce[16..24] (libsodium/RustCrypto)
        System.arraycopy(nonce24, 16, iv12, 4, 8);
        byte[] otk = chacha20Stream(subkey, 0, iv12, 32);
        byte[] ct = Arrays.copyOfRange(in, 0, ctLen);
        byte[] tag = Arrays.copyOfRange(in, ctLen, in.length);
        byte[] expect = poly1305Mac(otk, new byte[0], ct);
        if (!MessageDigest.isEqual(tag, expect)) {
            throw new DshzException("wrong password or corrupt ciphertext");
        }
        byte[] ks = chacha20Stream(subkey, 1, iv12, ctLen);
        byte[] plain = new byte[ctLen];
        for (int i = 0; i < ctLen; i++) {
            plain[i] = (byte) (ct[i] ^ ks[i]);
        }
        return plain;
    }
}
