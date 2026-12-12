package io.github.disbishxb.dshz;

/**
 * XXH3 64-bit hash (seed 0, default secret), bit-compatible with the xxHash
 * reference implementation as used by the DSHZ Rust tooling
 * (xxhash-rust 0.8.x, xxh3_64).
 *
 * Ported from the public-domain xxHash algorithm; the structure follows
 * xxhash-rust 0.8.21 (BSD-2-Clause, (c) Yann Collet / Douman).
 */
final class Xxh3 {

    private static final long P32_1 = 0x9E3779B1L;
    private static final long P32_2 = 0x85EBCA77L;
    private static final long P32_3 = 0xC2B2AE3DL;
    private static final long P64_1 = 0x9E3779B185EBCA87L;
    private static final long P64_2 = 0xC2B2AE3D27D4EB4FL;
    private static final long P64_3 = 0x165667B19E3779F9L;
    private static final long P64_4 = 0x85EBCA77C2B2AE63L;
    private static final long P64_5 = 0x27D4EB2F165667C5L;
    private static final long MX2 = 0x165667919E3779F9L;
    private static final long MX1 = 0x9FB21C651E98DF25L;

    private static final int STRIPE_LEN = 64;
    private static final int SECRET_CONSUME_RATE = 8;
    private static final int ACC_NB = 8;
    private static final int SECRET_MERGEACCS_START = 11;
    private static final int SECRET_LASTACC_START = 7;
    private static final int MID_SIZE_MAX = 240;

    private static final byte[] DEFAULT_SECRET = {
            (byte) 0xb8, (byte) 0xfe, (byte) 0x6c, (byte) 0x39, (byte) 0x23, (byte) 0xa4, (byte) 0x4b, (byte) 0xbe,
            (byte) 0x7c, (byte) 0x01, (byte) 0x81, (byte) 0x2c, (byte) 0xf7, (byte) 0x21, (byte) 0xad, (byte) 0x1c,
            (byte) 0xde, (byte) 0xd4, (byte) 0x6d, (byte) 0xe9, (byte) 0x83, (byte) 0x90, (byte) 0x97, (byte) 0xdb,
            (byte) 0x72, (byte) 0x40, (byte) 0xa4, (byte) 0xa4, (byte) 0xb7, (byte) 0xb3, (byte) 0x67, (byte) 0x1f,
            (byte) 0xcb, (byte) 0x79, (byte) 0xe6, (byte) 0x4e, (byte) 0xcc, (byte) 0xc0, (byte) 0xe5, (byte) 0x78,
            (byte) 0x82, (byte) 0x5a, (byte) 0xd0, (byte) 0x7d, (byte) 0xcc, (byte) 0xff, (byte) 0x72, (byte) 0x21,
            (byte) 0xb8, (byte) 0x08, (byte) 0x46, (byte) 0x74, (byte) 0xf7, (byte) 0x43, (byte) 0x24, (byte) 0x8e,
            (byte) 0xe0, (byte) 0x35, (byte) 0x90, (byte) 0xe6, (byte) 0x81, (byte) 0x3a, (byte) 0x26, (byte) 0x4c,
            (byte) 0x3c, (byte) 0x28, (byte) 0x52, (byte) 0xbb, (byte) 0x91, (byte) 0xc3, (byte) 0x00, (byte) 0xcb,
            (byte) 0x88, (byte) 0xd0, (byte) 0x65, (byte) 0x8b, (byte) 0x1b, (byte) 0x53, (byte) 0x2e, (byte) 0xa3,
            (byte) 0x71, (byte) 0x64, (byte) 0x48, (byte) 0x97, (byte) 0xa2, (byte) 0x0d, (byte) 0xf9, (byte) 0x4e,
            (byte) 0x38, (byte) 0x19, (byte) 0xef, (byte) 0x46, (byte) 0xa9, (byte) 0xde, (byte) 0xac, (byte) 0xd8,
            (byte) 0xa8, (byte) 0xfa, (byte) 0x76, (byte) 0x3f, (byte) 0xe3, (byte) 0x9c, (byte) 0x34, (byte) 0x3f,
            (byte) 0xf9, (byte) 0xdc, (byte) 0xbb, (byte) 0xc7, (byte) 0xc7, (byte) 0x0b, (byte) 0x4f, (byte) 0x1d,
            (byte) 0x8a, (byte) 0x51, (byte) 0xe0, (byte) 0x4b, (byte) 0xcd, (byte) 0xb4, (byte) 0x59, (byte) 0x31,
            (byte) 0xc8, (byte) 0x9f, (byte) 0x7e, (byte) 0xc9, (byte) 0xd9, (byte) 0x78, (byte) 0x73, (byte) 0x64,
            (byte) 0xea, (byte) 0xc5, (byte) 0xac, (byte) 0x83, (byte) 0x34, (byte) 0xd3, (byte) 0xeb, (byte) 0xc3,
            (byte) 0xc5, (byte) 0x81, (byte) 0xa0, (byte) 0xff, (byte) 0xfa, (byte) 0x13, (byte) 0x63, (byte) 0xeb,
            (byte) 0x17, (byte) 0x0d, (byte) 0xdd, (byte) 0x51, (byte) 0xb7, (byte) 0xf0, (byte) 0xda, (byte) 0x49,
            (byte) 0xd3, (byte) 0x16, (byte) 0x55, (byte) 0x26, (byte) 0x29, (byte) 0xd4, (byte) 0x68, (byte) 0x9e,
            (byte) 0x2b, (byte) 0x16, (byte) 0xbe, (byte) 0x58, (byte) 0x7d, (byte) 0x47, (byte) 0xa1, (byte) 0xfc,
            (byte) 0x8f, (byte) 0xf8, (byte) 0xb8, (byte) 0xd1, (byte) 0x7a, (byte) 0xd0, (byte) 0x31, (byte) 0xce,
            (byte) 0x45, (byte) 0xcb, (byte) 0x3a, (byte) 0x8f, (byte) 0x95, (byte) 0x16, (byte) 0x04, (byte) 0x28,
            (byte) 0xaf, (byte) 0xd7, (byte) 0xfb, (byte) 0xca, (byte) 0xbb, (byte) 0x4b, (byte) 0x40, (byte) 0x7e,
    };

    private Xxh3() {}

    static byte[] defaultSecret() {
        return DEFAULT_SECRET.clone();
    }

    private static long read64le(byte[] b, int off) {
        return (b[off] & 0xFFL)
                | (b[off + 1] & 0xFFL) << 8
                | (b[off + 2] & 0xFFL) << 16
                | (b[off + 3] & 0xFFL) << 24
                | (b[off + 4] & 0xFFL) << 32
                | (b[off + 5] & 0xFFL) << 40
                | (b[off + 6] & 0xFFL) << 48
                | (b[off + 7] & 0xFFL) << 56;
    }

    private static long read32le(byte[] b, int off) {
        return (b[off] & 0xFFL)
                | (b[off + 1] & 0xFFL) << 8
                | (b[off + 2] & 0xFFL) << 16
                | (b[off + 3] & 0xFFL) << 24;
    }

    private static long rotl64(long v, int r) {
        return Long.rotateLeft(v, r);
    }

    private static long xorshift64(long v, int shift) {
        return v ^ (v >>> shift);
    }

    private static long avalanche(long v) {
        v = xorshift64(v, 37);
        v *= MX2;
        return xorshift64(v, 32);
    }

    private static long avalanche64(long v) { // xxh64 style avalanche
        v ^= v >>> 33;
        v *= P64_2;
        v ^= v >>> 29;
        v *= P64_3;
        v ^= v >>> 32;
        return v;
    }

    private static long strongAvalanche(long v, long len) {
        v ^= rotl64(v, 49) ^ rotl64(v, 24);
        v *= MX1;
        v ^= (v >>> 35) + len;
        v *= MX1;
        return xorshift64(v, 28);
    }

    private static long mul128Fold64(long a, long b) {
        // low 64 bits of a*b
        long a0 = a & 0xFFFFFFFFL, a1 = a >>> 32;
        long b0 = b & 0xFFFFFFFFL, b1 = b >>> 32;
        long p11 = a1 * b1;
        long p01 = a0 * b1;
        long p10 = a1 * b0;
        long p00 = a0 * b0;
        // overflow into high 32 bits of p00 can be ignored? No: use full math.
        // Use BigInteger-free 128-bit multiply:
        long w0 = p00;
        long w1 = (w0 >>> 32) + (p01 & 0xFFFFFFFFL) + (p10 & 0xFFFFFFFFL);
        long lo = (w1 << 32) | (w0 & 0xFFFFFFFFL);
        // high part not needed for fold? fold = lo ^ hi; compute hi:
        long hi = p11 + (p01 >>> 32) + (p10 >>> 32) + (w1 >>> 32);
        return lo ^ hi;
    }

    private static long mix16b(byte[] input, int inputOff, byte[] secret, int secretOff, long seed) {
        long inputLo = read64le(input, inputOff);
        long inputHi = read64le(input, inputOff + 8);
        inputLo ^= read64le(secret, secretOff) + seed;
        inputHi ^= read64le(secret, secretOff + 8) - seed;
        return mul128Fold64(inputLo, inputHi);
    }

    private static long xxh3_1to3(byte[] input, int len, long seed, byte[] secret) {
        long c1 = input[0] & 0xFFL;
        long c2 = input[len >>> 1] & 0xFFL;
        long c3 = input[len - 1] & 0xFFL;
        long combo = (c1 << 16) | (c2 << 24) | c3 | ((long) len << 8);
        long flip = ((read32le(secret, 0) ^ read32le(secret, 4)) & 0xFFFFFFFFL) + seed;
        return avalanche64(combo ^ flip);
    }

    private static long xxh3_4to8(byte[] input, int len, long seed, byte[] secret) {
        seed ^= (Integer.reverseBytes((int) seed) & 0xFFFFFFFFL) << 32;
        long input1 = read32le(input, 0);
        long input2 = read32le(input, len - 4);
        long flip = (read64le(secret, 8) ^ read64le(secret, 16)) - seed;
        long input64 = input2 + (input1 << 32);
        long keyed = input64 ^ flip;
        return strongAvalanche(keyed, len);
    }

    private static long xxh3_9to16(byte[] input, int len, long seed, byte[] secret) {
        long flip1 = (read64le(secret, 24) ^ read64le(secret, 32)) + seed;
        long flip2 = (read64le(secret, 40) ^ read64le(secret, 48)) - seed;
        long inputLo = read64le(input, 0) ^ flip1;
        long inputHi = read64le(input, len - 8) ^ flip2;
        long acc = (long) len + Long.reverseBytes(inputLo) + inputHi + mul128Fold64(inputLo, inputHi);
        return avalanche(acc);
    }

    private static long xxh3_0to16(byte[] input, int len, long seed, byte[] secret) {
        if (len > 8) {
            return xxh3_9to16(input, len, seed, secret);
        } else if (len >= 4) {
            return xxh3_4to8(input, len, seed, secret);
        } else if (len > 0) {
            return xxh3_1to3(input, len, seed, secret);
        }
        return avalanche64(seed ^ (read64le(secret, 56) ^ read64le(secret, 64)));
    }

    private static long xxh3_7to128(byte[] input, int len, long seed, byte[] secret) {
        long acc = (long) len * P64_1;
        if (len > 32) {
            if (len > 64) {
                if (len > 96) {
                    acc += mix16b(input, 48, secret, 96, seed);
                    acc += mix16b(input, len - 64, secret, 112, seed);
                }
                acc += mix16b(input, 32, secret, 64, seed);
                acc += mix16b(input, len - 48, secret, 80, seed);
            }
            acc += mix16b(input, 16, secret, 32, seed);
            acc += mix16b(input, len - 32, secret, 48, seed);
        }
        acc += mix16b(input, 0, secret, 0, seed);
        acc += mix16b(input, len - 16, secret, 16, seed);
        return avalanche(acc);
    }

    private static long xxh3_129to240(byte[] input, int len, long seed, byte[] secret) {
        long acc = (long) len * P64_1;
        int nbRounds = len / 16;
        int idx = 0;
        while (idx < 8) {
            acc += mix16b(input, 16 * idx, secret, 16 * idx, seed);
            idx++;
        }
        acc = avalanche(acc);
        while (idx < nbRounds) {
            acc += mix16b(input, 16 * idx, secret, 16 * (idx - 8) + 3, seed);
            idx++;
        }
        acc += mix16b(input, len - 16, secret, 136 - 17, seed);
        return avalanche(acc);
    }

    private static void accumulate512(long[] acc, byte[] input, int inputOff, byte[] secret, int secretOff) {
        for (int idx = 0; idx < ACC_NB; idx++) {
            long dataVal = read64le(input, inputOff + idx * 8);
            long dataKey = dataVal ^ read64le(secret, secretOff + idx * 8);
            acc[idx ^ 1] += dataVal;
            acc[idx] += (dataKey & 0xFFFFFFFFL) * (dataKey >>> 32);
        }
    }

    private static void scrambleAcc(long[] acc, byte[] secret, int secretOff) {
        for (int idx = 0; idx < ACC_NB; idx++) {
            long key = read64le(secret, secretOff + idx * 8);
            long accVal = xorshift64(acc[idx], 47);
            accVal ^= key;
            acc[idx] = accVal * P32_1;
        }
    }

    private static void accumulateLoop(long[] acc, byte[] input, int inputOff, byte[] secret, int secretOff, int nbStripes) {
        for (int idx = 0; idx < nbStripes; idx++) {
            accumulate512(acc, input, inputOff + idx * STRIPE_LEN, secret, secretOff + idx * SECRET_CONSUME_RATE);
        }
    }

    private static void hashLongInternalLoop(long[] acc, byte[] input, byte[] secret) {
        int len = input.length;
        int nbStripes = (secret.length - STRIPE_LEN) / SECRET_CONSUME_RATE;
        int blockLen = STRIPE_LEN * nbStripes;
        int nbBlocks = (len - 1) / blockLen;
        for (int idx = 0; idx < nbBlocks; idx++) {
            accumulateLoop(acc, input, idx * blockLen, secret, 0, nbStripes);
            scrambleAcc(acc, secret, secret.length - STRIPE_LEN);
        }
        nbStripes = ((len - 1) - blockLen * nbBlocks) / STRIPE_LEN;
        accumulateLoop(acc, input, nbBlocks * blockLen, secret, 0, nbStripes);
        accumulate512(acc, input, len - STRIPE_LEN, secret, secret.length - STRIPE_LEN - SECRET_LASTACC_START);
    }

    private static long mergeAccs(long[] acc, byte[] secret, int secretOff, long result) {
        for (int idx = 0; idx < 4; idx++) {
            result += mul128Fold64(
                    acc[idx * 2] ^ read64le(secret, secretOff + idx * 16),
                    acc[idx * 2 + 1] ^ read64le(secret, secretOff + idx * 16 + 8));
        }
        return avalanche(result);
    }

    /** xxh3_64(input, seed = 0). */
    public static long hash(byte[] input) {
        int len = input.length;
        if (len <= 16) {
            return xxh3_0to16(input, len, 0, DEFAULT_SECRET);
        } else if (len <= 128) {
            return xxh3_7to128(input, len, 0, DEFAULT_SECRET);
        } else if (len <= MID_SIZE_MAX) {
            return xxh3_129to240(input, len, 0, DEFAULT_SECRET);
        }
        long[] acc = {
                P32_3, P64_1, P64_2, P64_3, P64_4, P32_2, P64_5, P32_1
        };
        hashLongInternalLoop(acc, input, DEFAULT_SECRET);
        return mergeAccs(acc, DEFAULT_SECRET, SECRET_MERGEACCS_START, (long) len * P64_1);
    }
}
