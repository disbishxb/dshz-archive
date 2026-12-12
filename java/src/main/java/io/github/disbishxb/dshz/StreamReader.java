package io.github.disbishxb.dshz;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.List;

/** One opened data volume. */
final class Vol implements Closeable {
    final File path;
    final RandomAccessFile raf;
    final long payloadOff;   // 64 normally, 0 for raw stream files
    final long payloadLen;
    final byte[] uuid = new byte[16];
    final boolean hashChecked;
    final long hashPayload;  // expected xxh3 of the payload (0 = no self-check)
    int volIndex;
    long streamOff;

    Vol(File path, RandomAccessFile raf, long payloadOff, long payloadLen,
        byte[] uuid, boolean hashChecked, long hashPayload, int volIndex) {
        this.path = path;
        this.raf = raf;
        this.payloadOff = payloadOff;
        this.payloadLen = payloadLen;
        System.arraycopy(uuid, 0, this.uuid, 0, 16);
        this.hashChecked = hashChecked;
        this.hashPayload = hashPayload;
        this.volIndex = volIndex;
    }

    @Override
    public void close() throws IOException {
        raf.close();
    }
}

/**
 * Sequential / random access over the concatenated payloads of a volume set.
 * Not thread-safe; each reader has its own cursor.
 */
final class StreamReader {

    final List<Vol> vols;
    final long totalLen;
    int cur;
    long pos;

    StreamReader(List<Vol> vols, long totalLen) {
        this.vols = vols;
        this.totalLen = totalLen;
    }

    void seek(long off) throws IOException {
        if (off > totalLen) {
            throw DshzException.corrupt("seek " + off + " beyond stream " + totalLen);
        }
        int c = 0;
        while (c + 1 < vols.size() && vols.get(c + 1).streamOff <= off) {
            c++;
        }
        Vol v = vols.get(c);
        v.raf.seek(v.payloadOff + (off - v.streamOff));
        cur = c;
        pos = off;
    }

    void readFully(byte[] buf, int off, int len) throws IOException {
        int filled = 0;
        while (filled < len) {
            if (cur >= vols.size()) {
                throw DshzException.corrupt("unexpected end of stream");
            }
            Vol v = vols.get(cur);
            long volEnd = v.streamOff + v.payloadLen;
            if (pos >= volEnd) {
                if (cur + 1 >= vols.size()) {
                    throw DshzException.corrupt("unexpected end of stream");
                }
                cur++;
                vols.get(cur).raf.seek(vols.get(cur).payloadOff);
                continue;
            }
            int avail = (int) Math.min(volEnd - pos, len - filled);
            vols.get(cur).raf.readFully(buf, off + filled, avail);
            filled += avail;
            pos += avail;
        }
    }

    byte[] readN(int n) throws IOException {
        byte[] b = new byte[n];
        readFully(b, 0, n);
        return b;
    }
}
