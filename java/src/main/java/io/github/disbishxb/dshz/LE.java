package io.github.disbishxb.dshz;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/** Little-endian helpers. */
final class LE {

    private LE() {}

    static int u16(byte[] b, int off) {
        return (b[off] & 0xFF) | (b[off + 1] & 0xFF) << 8;
    }

    static long u32(byte[] b, int off) {
        return (b[off] & 0xFFL)
                | (b[off + 1] & 0xFFL) << 8
                | (b[off + 2] & 0xFFL) << 16
                | (b[off + 3] & 0xFFL) << 24;
    }

    static int i32(byte[] b, int off) {
        return (int) u32(b, off);
    }

    static long u64(byte[] b, int off) {
        return (b[off] & 0xFFL)
                | (b[off + 1] & 0xFFL) << 8
                | (b[off + 2] & 0xFFL) << 16
                | (b[off + 3] & 0xFFL) << 24
                | (b[off + 4] & 0xFFL) << 32
                | (b[off + 5] & 0xFFL) << 40
                | (b[off + 6] & 0xFFL) << 48
                | (b[off + 7] & 0xFFL) << 56;
    }

    static void write16(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
    }

    static void write32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    static void write64(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) (v >>> (8 * i));
        }
    }

    static void write64(OutputStream out, long v) throws IOException {
        byte[] b = new byte[8];
        write64(b, 0, v);
        out.write(b);
    }

    static byte[] bytes64(long v) {
        byte[] b = new byte[8];
        write64(b, 0, v);
        return b;
    }

    static void readFully(InputStream in, byte[] buf, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(buf, off + got, len - got);
            if (n < 0) {
                throw new EOFException("unexpected end of stream");
            }
            got += n;
        }
    }

    static void readFully(InputStream in, byte[] buf) throws IOException {
        readFully(in, buf, 0, buf.length);
    }

    static byte[] readN(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        readFully(in, b);
        return b;
    }

    static int readU16(InputStream in) throws IOException {
        byte[] b = readN(in, 2);
        return u16(b, 0);
    }

    static long readU32(InputStream in) throws IOException {
        byte[] b = readN(in, 4);
        return u32(b, 0);
    }

    static long readU64(InputStream in) throws IOException {
        byte[] b = readN(in, 8);
        return u64(b, 0);
    }

    /** 0xffff...ffff for unsigned long comparisons. */
    static final long U32_MASK = 0xFFFFFFFFL;
}
