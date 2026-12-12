package io.github.disbishxb.dshz;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** DSHZ binary structures (docs/FORMAT.md). Little-endian. */
final class Fmt {

    static final byte[] MAGIC_VOLUME = "DSHZVOL1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC_RECOVERY = "DSHZREV1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC_STREAM = "DSHZARC1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC_CD = "DSHZCDR1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC_FOOTER = "DSHZFOT1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MAGIC_END = "DSHZEND1".getBytes(StandardCharsets.US_ASCII);

    static final int VOLUME_HEADER_SIZE = 64;
    static final int RECOVERY_HEADER_SIZE = 64;
    static final int STREAM_HEADER_SIZE = 128;
    static final int FRAME_HEADER_SIZE = 48;
    static final int FOOTER_SIZE = 106;

    static final int FRAME_DATA = 1;
    static final int FRAME_END = 2;
    static final int FRAME_PAD = 3;

    static final int FLAG_NAMES_ENCRYPTED = 0b0001;
    static final int FLAG_HAS_ECC = 0b0010;
    static final int FLAG_STREAM_MODE = 0b0100;

    static final int ENTRY_DIR = 0b0001;
    static final int ENTRY_SYMLINK = 0b0010;

    static final int METHOD_STORE = 0;
    static final int METHOD_ZSTD = 1;

    static final int KDF_NONE = 0;
    static final int KDF_ARGON2ID = 1;

    static final long DEFAULT_BLOCK = 4L << 20;

    private Fmt() {}

    static boolean matches(byte[] buf, int off, byte[] magic) {
        if (buf.length - off < magic.length) {
            return false;
        }
        for (int i = 0; i < magic.length; i++) {
            if (buf[off + i] != magic[i]) {
                return false;
            }
        }
        return true;
    }

    static long blockSize(int exp) {
        return 1L << 20 << exp;
    }

    // ---------------- volume header ----------------

    static final class VolumeHeader {
        int volIndex;
        int volCount;
        long payloadLen;
        long payloadXxh3;
        byte[] uuid = new byte[16];

        static VolumeHeader parse(byte[] b, int off) throws DshzException {
            if (!matches(b, off, MAGIC_VOLUME)) {
                throw DshzException.corrupt("bad volume header magic");
            }
            VolumeHeader h = new VolumeHeader();
            h.volIndex = (int) LE.u32(b, off + 8);
            h.volCount = (int) LE.u32(b, off + 12);
            h.payloadLen = LE.u64(b, off + 16);
            h.payloadXxh3 = LE.u64(b, off + 24);
            System.arraycopy(b, off + 32, h.uuid, 0, 16);
            return h;
        }

        byte[] encode() {
            byte[] b = new byte[VOLUME_HEADER_SIZE];
            System.arraycopy(MAGIC_VOLUME, 0, b, 0, 8);
            LE.write32(b, 8, volIndex);
            LE.write32(b, 12, volCount);
            LE.write64(b, 16, payloadLen);
            LE.write64(b, 24, payloadXxh3);
            System.arraycopy(uuid, 0, b, 32, 16);
            return b;
        }
    }

    // ---------------- stream header ----------------

    static final class StreamHeader {
        int flags;
        int method;
        int level;
        int kdf;
        int blockExp;
        long payloadLen;
        byte[] uuid = new byte[16];
        byte[] salt = new byte[16];
        long kdfMKib;
        long kdfIters;
        long kdfPar;
        int recoveryPct;
        int recoveryVols;

        boolean namesEncrypted() {
            return (flags & FLAG_NAMES_ENCRYPTED) != 0;
        }

        boolean hasEcc() {
            return (flags & FLAG_HAS_ECC) != 0;
        }

        boolean streamMode() {
            return (flags & FLAG_STREAM_MODE) != 0;
        }

        static StreamHeader parse(byte[] b, int off) throws DshzException {
            if (!matches(b, off, MAGIC_STREAM)) {
                throw DshzException.corrupt("bad stream header magic");
            }
            if (LE.u16(b, off + 8) != 1) {
                throw new DshzException("unsupported format version " + LE.u16(b, off + 8));
            }
            if (Xxh3.hash(sub(b, off, 120)) != LE.u64(b, off + 120)) {
                throw DshzException.corrupt("stream header checksum mismatch");
            }
            StreamHeader h = new StreamHeader();
            h.flags = LE.u16(b, off + 10);
            h.method = b[off + 12] & 0xFF;
            h.level = b[off + 13] & 0xFF;
            h.kdf = b[off + 14] & 0xFF;
            h.blockExp = b[off + 15] & 0xFF;
            h.payloadLen = LE.u64(b, off + 16);
            System.arraycopy(b, off + 24, h.uuid, 0, 16);
            System.arraycopy(b, off + 40, h.salt, 0, 16);
            h.kdfMKib = LE.u32(b, off + 56);
            h.kdfIters = LE.u32(b, off + 60);
            h.kdfPar = LE.u32(b, off + 64);
            h.recoveryPct = b[off + 68] & 0xFF;
            h.recoveryVols = b[off + 69] & 0xFF;
            return h;
        }

        byte[] encode() {
            byte[] b = new byte[STREAM_HEADER_SIZE];
            System.arraycopy(MAGIC_STREAM, 0, b, 0, 8);
            LE.write16(b, 8, 1);
            LE.write16(b, 10, flags);
            b[12] = (byte) method;
            b[13] = (byte) level;
            b[14] = (byte) kdf;
            b[15] = (byte) blockExp;
            LE.write64(b, 16, payloadLen);
            System.arraycopy(uuid, 0, b, 24, 16);
            System.arraycopy(salt, 0, b, 40, 16);
            LE.write32(b, 56, (int) kdfMKib);
            LE.write32(b, 60, (int) kdfIters);
            LE.write32(b, 64, (int) kdfPar);
            b[68] = (byte) recoveryPct;
            b[69] = (byte) recoveryVols;
            LE.write64(b, 120, Xxh3.hash(sub(b, 0, 120)));
            return b;
        }
    }

    // ---------------- frame header ----------------

    static final class FrameHeader {
        int type;
        boolean encrypted;
        long storedLen;
        long rawLen;
        long payloadXxh3;
        byte[] nonce = new byte[24];

        static FrameHeader parse(byte[] b, int off) throws DshzException {
            FrameHeader h = new FrameHeader();
            h.type = b[off] & 0xFF;
            if (h.type != FRAME_DATA && h.type != FRAME_END && h.type != FRAME_PAD) {
                throw DshzException.corrupt("bad frame type " + h.type);
            }
            h.encrypted = (b[off + 1] & 1) != 0;
            h.storedLen = LE.u32(b, off + 4);
            h.rawLen = LE.u32(b, off + 8);
            h.payloadXxh3 = LE.u64(b, off + 12);
            System.arraycopy(b, off + 20, h.nonce, 0, 24);
            return h;
        }

        byte[] encode() {
            byte[] b = new byte[FRAME_HEADER_SIZE];
            b[0] = (byte) type;
            b[1] = (byte) (encrypted ? 1 : 0);
            LE.write32(b, 4, (int) storedLen);
            LE.write32(b, 8, (int) rawLen);
            LE.write64(b, 12, payloadXxh3);
            System.arraycopy(nonce, 0, b, 20, 24);
            return b;
        }
    }

    // ---------------- central directory / entries ----------------

    static final class Cd {
        boolean encrypted;
        byte[] nonce = new byte[24];
        byte[] blob; // ciphertext+tag, or count+records
        long xxh3;

        static Cd parse(byte[] b) throws DshzException {
            if (b.length < 20 || !matches(b, 0, MAGIC_CD)) {
                throw DshzException.corrupt("bad central directory magic");
            }
            if (Xxh3.hash(sub(b, 0, b.length - 8)) != LE.u64(b, b.length - 8)) {
                throw DshzException.corrupt("central directory checksum mismatch");
            }
            Cd cd = new Cd();
            cd.encrypted = (b[8] & 1) != 0;
            int blobStart;
            if (cd.encrypted) {
                if (b.length < 12 + 24 + 8) {
                    throw DshzException.corrupt("central directory too short (encrypted)");
                }
                System.arraycopy(b, 12, cd.nonce, 0, 24);
                blobStart = 12 + 24;
            } else {
                blobStart = 12;
            }
            cd.blob = sub(b, blobStart, b.length - 8 - blobStart);
            cd.xxh3 = LE.u64(b, b.length - 8);
            return cd;
        }

        static Cd plain(List<Entry> entries) {
            byte[] blob = encodeRecords(entries);
            Cd cd = new Cd();
            cd.encrypted = false;
            cd.blob = blob;
            cd.xxh3 = Xxh3.hash(join(MAGIC_CD, new byte[]{0, 0, 0, 0}, blob));
            return cd;
        }

        static Cd encrypted(List<Entry> entries, byte[] key) throws DshzException {
            byte[] plain = encodeRecords(entries);
            byte[] nonce = Crypto.random(Crypto.NONCE_LEN);
            byte[] ct = Crypto.encrypt(key, nonce, plain);
            Cd cd = new Cd();
            cd.encrypted = true;
            cd.nonce = nonce;
            cd.blob = ct;
            cd.xxh3 = Xxh3.hash(join(MAGIC_CD, new byte[]{1, 0, 0, 0}, nonce, ct));
            return cd;
        }

        byte[] encode() {
            byte[] head = new byte[]{'D', 'S', 'H', 'Z', 'C', 'D', 'R', '1', (byte) (encrypted ? 1 : 0), 0, 0, 0};
            byte[] out = encrypted ? join(head, nonce, blob) : join(head, blob);
            return join(out, LE.bytes64(xx3h()));
        }

        long xx3h() {
            byte[] head = new byte[]{'D', 'S', 'H', 'Z', 'C', 'D', 'R', '1', (byte) (encrypted ? 1 : 0), 0, 0, 0};
            return Xxh3.hash(encrypted ? join(head, nonce, blob) : join(head, blob));
        }

        List<Entry> entries(byte[] key) throws DshzException {
            byte[] plain;
            if (encrypted) {
                if (key == null) {
                    throw new DshzException("a password is required but none was provided");
                }
                plain = Crypto.decrypt(key, nonce, blob);
            } else {
                plain = blob;
            }
            if (plain.length < 4) {
                throw DshzException.corrupt("central directory too short");
            }
            int count = (int) LE.u32(plain, 0);
            if (count > 65535) {
                throw DshzException.corrupt("entry count out of range");
            }
            List<Entry> entries = new ArrayList<>(count);
            int off = 4;
            for (int i = 0; i < count; i++) {
                int pathLen = LE.u16(plain, off);
                off += 2;
                String path = new String(plain, off, pathLen, StandardCharsets.UTF_8);
                off += pathLen;
                int flags = LE.u16(plain, off);
                off += 2;
                long mode = LE.u32(plain, off);
                off += 4;
                long mtime = LE.u64(plain, off);
                off += 8;
                long dataOffset = LE.u64(plain, off);
                off += 8;
                long storedSize = LE.u64(plain, off);
                off += 8;
                long rawSize = LE.u64(plain, off);
                off += 8;
                int method = plain[off] & 0xFF;
                int level = plain[off + 1] & 0xFF;
                off += 4;
                int linkLen = LE.u16(plain, off);
                off += 2;
                String linkTarget = null;
                if (linkLen > 0) {
                    linkTarget = new String(plain, off, linkLen, StandardCharsets.UTF_8);
                    off += linkLen;
                }
                entries.add(new Entry(path, flags, (int) mode, mtime, dataOffset, rawSize,
                        storedSize, method, level, linkTarget));
            }
            return entries;
        }

        private static byte[] encodeRecords(List<Entry> entries) {
            ByteArrayOut out = new ByteArrayOut();
            try {
                LE.write32(out.buf(), 0, entries.size());
                out.skip(4);
                for (Entry e : entries) {
                    e.encodeTo(out);
                }
            } catch (IOException impossible) {
                throw new AssertionError(impossible);
            }
            return out.toByteArray();
        }
    }

    // ---------------- footer ----------------

    static final class Footer {
        boolean namesEncrypted;
        long cdOffset;
        long cdSize;
        long cdXxh3;
        byte[] uuid = new byte[16];
        boolean hasEcc;
        long eccOffset;
        long eccSize;
        long eccXxh3;
        long payloadLen;

        static Footer parse(byte[] b, int off) throws DshzException {
            if (!matches(b, off, MAGIC_FOOTER) || !matches(b, off + 98, MAGIC_END)) {
                throw DshzException.corrupt("bad footer");
            }
            if (Xxh3.hash(sub(b, off, 86)) != LE.u64(b, off + 86)) {
                throw DshzException.corrupt("footer checksum mismatch");
            }
            if (LE.u32(b, off + 94) != FOOTER_SIZE) {
                throw DshzException.corrupt("bad footer length");
            }
            Footer f = new Footer();
            f.namesEncrypted = (LE.u16(b, off + 8) & 1) != 0;
            f.cdOffset = LE.u64(b, off + 12);
            f.cdSize = LE.u64(b, off + 20);
            f.cdXxh3 = LE.u64(b, off + 28);
            System.arraycopy(b, off + 36, f.uuid, 0, 16);
            f.hasEcc = b[off + 52] != 0;
            f.eccOffset = LE.u64(b, off + 54);
            f.eccSize = LE.u64(b, off + 62);
            f.eccXxh3 = LE.u64(b, off + 70);
            f.payloadLen = LE.u64(b, off + 78);
            return f;
        }

        byte[] encode() {
            byte[] b = new byte[FOOTER_SIZE];
            System.arraycopy(MAGIC_FOOTER, 0, b, 0, 8);
            LE.write16(b, 8, namesEncrypted ? 1 : 0);
            LE.write64(b, 12, cdOffset);
            LE.write64(b, 20, cdSize);
            LE.write64(b, 28, cdXxh3);
            System.arraycopy(uuid, 0, b, 36, 16);
            b[52] = (byte) (hasEcc ? 1 : 0);
            LE.write64(b, 54, eccOffset);
            LE.write64(b, 62, eccSize);
            LE.write64(b, 70, eccXxh3);
            LE.write64(b, 78, payloadLen);
            LE.write64(b, 86, Xxh3.hash(sub(b, 0, 86)));
            LE.write32(b, 94, FOOTER_SIZE);
            System.arraycopy(MAGIC_END, 0, b, 98, 8);
            return b;
        }
    }

    // ---------------- small helpers ----------------

    static byte[] sub(byte[] b, int off, int len) {
        byte[] out = new byte[len];
        System.arraycopy(b, off, out, 0, len);
        return out;
    }

    static byte[] join(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) {
            len += p.length;
        }
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    /** Growable byte buffer with absolute writes. */
    static final class ByteArrayOut extends OutputStream {
        private byte[] buf = new byte[64];
        private int len;

        @Override
        public void write(int b) {
            ensure(1);
            buf[len++] = (byte) b;
        }

        @Override
        public void write(byte[] b, int off, int l) {
            ensure(l);
            System.arraycopy(b, off, buf, len, l);
            len += l;
        }

        byte[] buf() {
            return buf;
        }

        void skip(int n) {
            ensure(n);
            len += n;
        }

        void ensure(int n) {
            while (len + n > buf.length) {
                buf = java.util.Arrays.copyOf(buf, buf.length * 2);
            }
        }

        byte[] toByteArray() {
            return java.util.Arrays.copyOf(buf, len);
        }

        int len() {
            return len;
        }
    }
}
