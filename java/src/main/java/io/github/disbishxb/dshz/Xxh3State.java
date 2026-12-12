package io.github.disbishxb.dshz;

import java.util.Arrays;

/**
 * Streaming XXH3-64 (seed 0, default secret). Ported from xxhash-rust
 * 0.8.21's stateful path (BSD-2-Clause, (c) Yann Collet / Douman).
 */
final class Xxh3State {

    private static final int INTERNAL_BUFFER_SIZE = 256;
    private static final int STRIPE_LEN = 64;
    private static final int ACC_NB = 8;
    private static final int STRIPES_PER_BLOCK = (192 - STRIPE_LEN) / 8; // 16
    private static final int SECRET_MERGEACCS_START = 11;
    private static final int SECRET_LASTACC_START = 7;
    private static final int MID_SIZE_MAX = 240;
    private static final long P32_1 = 0x9E3779B1L;
    private static final long P64_1 = 0x9E3779B185EBCA87L;

    private final long[] acc = {
            0xC2B2AE3DL, 0x9E3779B185EBCA87L, 0xC2B2AE3D27D4EB4FL, 0x165667B19E3779F9L,
            0x85EBCA77C2B2AE63L, 0x85EBCA77L, 0x27D4EB2F165667C5L, 0x9E3779B1L
    };
    private byte[] buffer = new byte[INTERNAL_BUFFER_SIZE];
    private int bufferedSize;
    private int nbStripesAcc;
    private long totalLen;

    Xxh3State() {}

    void reset() {
        System.arraycopy(INITIAL_ACC, 0, acc, 0, ACC_NB);
        Arrays.fill(buffer, (byte) 0);
        bufferedSize = 0;
        nbStripesAcc = 0;
        totalLen = 0;
    }

    private static final long[] INITIAL_ACC = {
            0xC2B2AE3DL, 0x9E3779B185EBCA87L, 0xC2B2AE3D27D4EB4FL, 0x165667B19E3779F9L,
            0x85EBCA77C2B2AE63L, 0x85EBCA77L, 0x27D4EB2F165667C5L, 0x9E3779B1L
    };

    void update(byte[] input) {
        update(input, 0, input.length);
    }

    void update(byte[] input, int off, int len) {
        totalLen += len;
        int inputPtr = off;
        int inputLen = len;

        if (inputLen + bufferedSize <= INTERNAL_BUFFER_SIZE) {
            System.arraycopy(input, inputPtr, buffer, bufferedSize, inputLen);
            bufferedSize += inputLen;
            return;
        }

        if (bufferedSize > 0) {
            int fillLen = INTERNAL_BUFFER_SIZE - bufferedSize;
            System.arraycopy(input, inputPtr, buffer, bufferedSize, fillLen);
            inputPtr += fillLen;
            inputLen -= fillLen;
            nbStripesAcc = consumeStripes(INTERNAL_BUFFER_SIZE / STRIPE_LEN, nbStripesAcc, buffer, 0);
            bufferedSize = 0;
        }

        if (inputLen > INTERNAL_BUFFER_SIZE) {
            while (true) {
                nbStripesAcc = consumeStripes(INTERNAL_BUFFER_SIZE / STRIPE_LEN, nbStripesAcc, input, inputPtr);
                inputPtr += INTERNAL_BUFFER_SIZE;
                inputLen -= INTERNAL_BUFFER_SIZE;
                if (inputLen <= INTERNAL_BUFFER_SIZE) {
                    break;
                }
            }
            // keep the last 64 processed bytes as context at the buffer tail
            System.arraycopy(input, inputPtr - STRIPE_LEN, buffer, INTERNAL_BUFFER_SIZE - STRIPE_LEN, STRIPE_LEN);
        }

        System.arraycopy(input, inputPtr, buffer, 0, inputLen);
        bufferedSize = inputLen;
    }

    private int consumeStripes(int nbStripes, int nbStripesAcc, byte[] input, int inputOff) {
        if (STRIPES_PER_BLOCK - nbStripesAcc <= nbStripes) {
            int stripesToEnd = STRIPES_PER_BLOCK - nbStripesAcc;
            int stripesAfterEnd = nbStripes - stripesToEnd;
            accumulateLoop(input, inputOff, Secret.get(), nbStripesAcc * 8, stripesToEnd);
            scrambleAcc(Secret.get(), Secret.LEN - STRIPE_LEN);
            accumulateLoop(input, inputOff + stripesToEnd * STRIPE_LEN, Secret.get(), 0, stripesAfterEnd);
            return stripesAfterEnd;
        }
        accumulateLoop(input, inputOff, Secret.get(), nbStripesAcc * 8, nbStripes);
        return nbStripesAcc + nbStripes;
    }

    private void accumulateLoop(byte[] input, int inputOff, byte[] secret, int secretOff, int nbStripes) {
        for (int idx = 0; idx < nbStripes; idx++) {
            accumulate512(input, inputOff + idx * STRIPE_LEN, secret, secretOff + idx * 8);
        }
    }

    private void accumulate512(byte[] input, int inputOff, byte[] secret, int secretOff) {
        for (int idx = 0; idx < ACC_NB; idx++) {
            long dataVal = LE.u64(input, inputOff + idx * 8);
            long dataKey = dataVal ^ LE.u64(secret, secretOff + idx * 8);
            acc[idx ^ 1] += dataVal;
            acc[idx] += (dataKey & 0xFFFFFFFFL) * (dataKey >>> 32);
        }
    }

    private void scrambleAcc(byte[] secret, int secretOff) {
        for (int idx = 0; idx < ACC_NB; idx++) {
            long key = LE.u64(secret, secretOff + idx * 8);
            long accVal = (acc[idx] ^ (acc[idx] >>> 47)) ^ key;
            acc[idx] = accVal * P32_1;
        }
    }

    private long mergeAccs(long[] accs, byte[] secret, int secretOff, long result) {
        for (int idx = 0; idx < 4; idx++) {
            result += fold(
                    accs[idx * 2] ^ LE.u64(secret, secretOff + idx * 16),
                    accs[idx * 2 + 1] ^ LE.u64(secret, secretOff + idx * 16 + 8));
        }
        long v = result;
        v ^= v >>> 37;
        v *= 0x165667919E3779F9L;
        v ^= v >>> 32;
        return v;
    }

    private static long fold(long a, long b) {
        long a0 = a & 0xFFFFFFFFL, a1 = a >>> 32;
        long b0 = b & 0xFFFFFFFFL, b1 = b >>> 32;
        long p00 = a0 * b0;
        long p01 = a0 * b1;
        long p10 = a1 * b0;
        long p11 = a1 * b1;
        long w1 = (p00 >>> 32) + (p01 & 0xFFFFFFFFL) + (p10 & 0xFFFFFFFFL);
        long lo = (w1 << 32) | (p00 & 0xFFFFFFFFL);
        long hi = p11 + (p01 >>> 32) + (p10 >>> 32) + (w1 >>> 32);
        return lo ^ hi;
    }

    long digest() {
        if (totalLen > MID_SIZE_MAX) {
            if (bufferedSize >= STRIPE_LEN) {
                int nbStripes = (bufferedSize - 1) / STRIPE_LEN;
                nbStripesAcc = consumeStripes(nbStripes, nbStripesAcc, buffer, 0);
                accumulate512(buffer, bufferedSize - STRIPE_LEN, Secret.get(), Secret.LEN - STRIPE_LEN - SECRET_LASTACC_START);
            } else {
                // reconstruct the last 64-byte stripe from the buffered tail
                // and the kept context in buffer[bufferedSize .. 256]
                byte[] last = new byte[STRIPE_LEN];
                int catchup = STRIPE_LEN - bufferedSize;
                int ctxOff = INTERNAL_BUFFER_SIZE - catchup; // start of kept context
                System.arraycopy(buffer, ctxOff, last, 0, catchup);
                System.arraycopy(buffer, 0, last, catchup, bufferedSize);
                accumulate512(last, 0, Secret.get(), Secret.LEN - STRIPE_LEN - SECRET_LASTACC_START);
            }
            return mergeAccs(acc, Secret.get(), SECRET_MERGEACCS_START, totalLen * P64_1);
        }
        return Xxh3.hash(Arrays.copyOf(buffer, (int) totalLen));
    }

    long length() {
        return totalLen;
    }

    /** Default secret (192 bytes). */
    private static final class Secret {
        static final int LEN = 192;
        private static byte[] sec;

        static byte[] get() {
            if (sec == null) {
                sec = Xxh3.defaultSecret();
            }
            return sec;
        }
    }
}
