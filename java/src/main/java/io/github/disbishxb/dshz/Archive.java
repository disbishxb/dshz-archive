package io.github.disbishxb.dshz;

import java.io.Closeable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * An opened DSHZ archive. Reading is single-threaded (share externally if
 * needed); each entry stream has its own cursor.
 */
public final class Archive implements Closeable {

    final List<Vol> vols;
    final long totalLen;
    final Fmt.StreamHeader streamHeader;
    final Fmt.Footer footer;
    final Fmt.Cd cd;
    final byte[] key; // null = none
    final List<Entry> entries;
    final boolean cdLocked;

    private Archive(List<Vol> vols, long totalLen, Fmt.StreamHeader sh, Fmt.Footer footer,
                    Fmt.Cd cd, byte[] key, List<Entry> entries, boolean cdLocked) {
        this.vols = vols;
        this.totalLen = totalLen;
        this.streamHeader = sh;
        this.footer = footer;
        this.cd = cd;
        this.key = key;
        this.entries = entries;
        this.cdLocked = cdLocked;
    }

    // ---------------- opening ----------------

    public static Archive open(File arg, String password) throws IOException {
        List<Vol> vols = discover(arg);
        StreamReader r = new StreamReader(vols, sum(vols));
        if (r.totalLen < Fmt.STREAM_HEADER_SIZE + Fmt.FOOTER_SIZE + 12) {
            throw DshzException.corrupt("archive too small");
        }
        r.seek(0);
        Fmt.StreamHeader sh = Fmt.StreamHeader.parse(r.readN(Fmt.STREAM_HEADER_SIZE), 0);
        if (!Arrays.equals(sh.uuid, vols.get(0).uuid)) {
            throw DshzException.corrupt("stream/volume uuid mismatch");
        }
        Fmt.Footer footer = locateFooter(r);
        if (!Arrays.equals(footer.uuid, sh.uuid)) {
            throw DshzException.corrupt("footer uuid mismatch");
        }
        if (footer.namesEncrypted != sh.namesEncrypted()) {
            throw DshzException.corrupt("footer/stream flags mismatch");
        }
        if (footer.cdOffset + footer.cdSize > footer.payloadLen || footer.payloadLen > r.totalLen) {
            throw DshzException.corrupt("footer offsets out of range");
        }
        r.seek(footer.cdOffset);
        Fmt.Cd cd = Fmt.Cd.parse(r.readN((int) footer.cdSize));
        if (cd.xxh3 != footer.cdXxh3) {
            throw DshzException.corrupt("cd/footer checksum mismatch");
        }
        byte[] key = null;
        if (sh.kdf == Fmt.KDF_ARGON2ID) {
            if (password != null) {
                key = Crypto.deriveKey(password.toCharArray(), sh.salt, sh.kdfMKib, sh.kdfIters, sh.kdfPar);
            }
        }
        List<Entry> entries;
        boolean locked;
        if (cd.encrypted && key == null) {
            entries = Collections.emptyList();
            locked = true;
        } else {
            entries = cd.entries(key);
            locked = false;
        }
        return new Archive(vols, r.totalLen, sh, footer, cd, key, entries, locked);
    }

    public static Archive open(File arg) throws IOException {
        return open(arg, null);
    }

    private static long sum(List<Vol> vols) {
        long t = 0;
        for (Vol v : vols) {
            t += v.payloadLen;
        }
        return t;
    }

    private static List<Vol> discover(File arg) throws IOException {
        String name = arg.getName();
        File parent = arg.getParentFile() != null ? arg.getParentFile() : new File(".");
        String base = null;
        int i = name.lastIndexOf(".dshz.");
        if (i >= 0) {
            String digits = name.substring(i + 6);
            if (digits.length() >= 3 && digits.chars().allMatch(Character::isDigit)) {
                base = name.substring(0, i);
            }
        }
        if (base == null) {
            i = name.lastIndexOf(".rev");
            if (i >= 0) {
                String digits = name.substring(i + 4);
                if (!digits.isEmpty() && digits.chars().allMatch(Character::isDigit)) {
                    base = name.substring(0, i);
                }
            }
        }
        if (base == null) {
            return Collections.singletonList(openVol(arg, null));
        }
        List<Vol> vols = new ArrayList<>();
        File[] files = parent.listFiles();
        if (files != null) {
            Map<Integer, File> cands = new TreeMap<>();
            String prefix = base + ".dshz.";
            for (File f : files) {
                String fn = f.getName();
                if (fn.startsWith(prefix)) {
                    String digits = fn.substring(prefix.length());
                    if (digits.length() >= 3 && digits.chars().allMatch(Character::isDigit)) {
                        int idx = Integer.parseInt(digits);
                        if (idx >= 1 && idx <= 65535) {
                            cands.put(idx, f);
                        }
                    }
                }
            }
            for (Map.Entry<Integer, File> e : cands.entrySet()) {
                vols.add(openVol(e.getValue(), e.getKey() - 1));
            }
        }
        if (vols.isEmpty()) {
            throw new DshzException("no data volumes found");
        }
        byte[] uuid = null;
        long off = 0;
        for (Vol v : vols) {
            if (uuid == null) {
                uuid = v.uuid;
            } else if (!Arrays.equals(uuid, v.uuid)) {
                throw DshzException.corrupt("volume uuid mismatch");
            }
            v.streamOff = off;
            off += v.payloadLen;
        }
        return vols;
    }

    private static Vol openVol(File f, Integer expectIndex) throws IOException {
        RandomAccessFile raf = new RandomAccessFile(f, "r");
        byte[] hb = new byte[Fmt.VOLUME_HEADER_SIZE];
        try {
            raf.readFully(hb);
            Fmt.VolumeHeader h = Fmt.VolumeHeader.parse(hb, 0);
            if (expectIndex != null && h.volIndex != expectIndex) {
                throw DshzException.corrupt("volume index mismatch");
            }
            if (raf.length() < 64 + h.payloadLen) {
                throw DshzException.corrupt("volume truncated");
            }
            return new Vol(f, raf, 64, h.payloadLen, h.uuid, true, h.payloadXxh3, h.volIndex);
        } catch (DshzException e) {
            // raw stream fallback (stream-mode output without volume header)
            if (expectIndex == null && raf.length() >= Fmt.STREAM_HEADER_SIZE) {
                raf.seek(0);
                byte[] shb = new byte[Fmt.STREAM_HEADER_SIZE];
                raf.readFully(shb);
                if (Fmt.matches(shb, 0, Fmt.MAGIC_STREAM)) {
                    byte[] uuid = Fmt.sub(shb, 24, 16);
                    return new Vol(f, raf, 0, raf.length(), uuid, false, 0, 0);
                }
            }
            throw e;
        }
    }

    private static Fmt.Footer locateFooter(StreamReader r) throws IOException {
        r.seek(r.totalLen - 12);
        byte[] tail = r.readN(12);
        if (Fmt.matches(tail, 4, Fmt.MAGIC_END)) {
            long flen = LE.u32(tail, 0);
            if (flen == Fmt.FOOTER_SIZE) {
                r.seek(r.totalLen - flen);
                byte[] fb = r.readN((int) flen);
                try {
                    return Fmt.Footer.parse(fb, 0);
                } catch (DshzException ignored) {
                    // fall through to backward scan
                }
            }
        }
        int window = (int) Math.min(1 << 20, r.totalLen);
        r.seek(r.totalLen - window);
        byte[] buf = r.readN(window);
        if (buf.length >= Fmt.FOOTER_SIZE) {
            for (int i = buf.length - Fmt.FOOTER_SIZE; i >= 0; i--) {
                if (Fmt.matches(buf, i, Fmt.MAGIC_FOOTER)) {
                    try {
                        return Fmt.Footer.parse(buf, i);
                    } catch (DshzException ignored) {
                        // keep scanning
                    }
                }
            }
        }
        throw DshzException.corrupt("footer not found");
    }

    // ---------------- accessors ----------------

    public List<Entry> entries() {
        return entries;
    }

    public boolean isNamesEncrypted() {
        return cd.encrypted;
    }

    public boolean isLocked() {
        return cdLocked;
    }

    public int method() {
        return streamHeader.method;
    }

    public int level() {
        return streamHeader.level;
    }

    public long blockSize() {
        return Fmt.blockSize(streamHeader.blockExp);
    }

    public boolean streamMode() {
        return streamHeader.streamMode();
    }

    public int volumeCount() {
        return vols.size();
    }

    public long totalStreamLen() {
        return totalLen;
    }

    public boolean hasRecoveryRecord() {
        return footer.hasEcc;
    }

    // ---------------- extraction ----------------

    /** Streaming, verified, decrypted, decompressed content of one entry. */
    public InputStream openEntry(Entry e) throws IOException {
        if (e.isDir() || e.isSymlink()) {
            return null;
        }
        if (cdLocked) {
            throw new DshzException("a password is required but none was provided");
        }
        return new EntryInput(e);
    }

    private final class EntryInput extends InputStream {
        private final StreamReader r = new StreamReader(vols, totalLen);
        private final Entry entry;
        private long remaining;
        private byte[] chunk;
        private int chunkPos;

        EntryInput(Entry e) throws IOException {
            this.entry = e;
            this.remaining = e.rawSize;
            r.seek(e.dataOffset);
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (chunk == null || chunkPos >= chunk.length) {
                if (!nextChunk()) {
                    return -1;
                }
            }
            int n = Math.min(len, chunk.length - chunkPos);
            System.arraycopy(chunk, chunkPos, b, off, n);
            chunkPos += n;
            remaining -= n;
            return n;
        }

        private boolean nextChunk() throws IOException {
            if (remaining == 0) {
                return false;
            }
            byte[] fh = r.readN(Fmt.FRAME_HEADER_SIZE);
            Fmt.FrameHeader h = Fmt.FrameHeader.parse(fh, 0);
            if (h.type != Fmt.FRAME_DATA) {
                throw DshzException.corrupt(
                        "entry " + entry.path + ": unexpected frame type " + h.type);
            }
            byte[] payload = r.readN((int) h.storedLen);
            if (Xxh3.hash(payload) != h.payloadXxh3) {
                throw DshzException.corrupt(
                        "entry " + entry.path + ": frame payload checksum mismatch");
            }
            byte[] plain;
            if (h.encrypted) {
                if (key == null) {
                    throw new DshzException("a password is required but none was provided");
                }
                plain = Crypto.decrypt(key, h.nonce, payload);
            } else {
                plain = payload;
            }
            if (entry.method == Fmt.METHOD_STORE) {
                if (plain.length != h.rawLen) {
                    throw DshzException.corrupt("stored chunk size mismatch");
                }
                chunk = plain;
            } else if (entry.method == Fmt.METHOD_ZSTD) {
                chunk = ZstdCodec.decompress(plain, (int) h.rawLen);
            } else {
                throw new DshzException("unsupported method " + entry.method);
            }
            chunkPos = 0;
            return true;
        }
    }

    public void extractAll(File dest, ProgressListener listener) throws IOException {
        if (cdLocked) {
            throw new DshzException("a password is required but none was provided");
        }
        if (!dest.exists() && !dest.mkdirs() && !dest.isDirectory()) {
            throw new DshzException("cannot create destination " + dest);
        }
        List<Entry> dirs = new ArrayList<>();
        for (Entry e : entries) {
            File out = safeJoin(dest, e.path);
            if (e.isDir()) {
                if (!out.exists() && !out.mkdirs() && !out.isDirectory()) {
                    throw new DshzException("cannot create directory " + out);
                }
                dirs.add(e);
                continue;
            }
            if (e.isSymlink()) {
                File p = out.getParentFile();
                if (p != null && !p.exists()) {
                    p.mkdirs();
                }
                String target = e.linkTarget == null ? "" : e.linkTarget;
                try {
                    if (out.exists()) {
                        Files.delete(out.toPath());
                    }
                    Files.createSymbolicLink(out.toPath(), java.nio.file.Paths.get(target));
                } catch (UnsupportedOperationException | IOException ex) {
                    // fall back to a text file containing the target
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        fos.write(target.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    }
                }
                if (listener != null) {
                    listener.onMessage("linked " + e.path);
                }
                continue;
            }
            File p = out.getParentFile();
            if (p != null && !p.exists()) {
                p.mkdirs();
            }
            try (InputStream in = openEntry(e);
                 OutputStream os = new FileOutputStream(out)) {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = in.read(buf)) > 0) {
                    os.write(buf, 0, n);
                }
            }
            if (e.mtime > 0) {
                out.setLastModified(e.mtime * 1000);
            }
            if (listener != null) {
                listener.onMessage("extracted " + e.path);
            }
        }
        // directory timestamps, deepest first
        dirs.sort((a, b) -> Integer.compare(b.path.length(), a.path.length()));
        for (Entry d : dirs) {
            if (d.mtime > 0) {
                safeJoin(dest, d.path).setLastModified(d.mtime * 1000);
            }
        }
    }

    private static File safeJoin(File dest, String rel) throws DshzException {
        File out = dest;
        for (String comp : rel.split("/")) {
            if (comp.isEmpty() || comp.equals(".") || comp.equals("..")
                    || comp.indexOf(':') >= 0 || comp.indexOf('\\') >= 0) {
                throw DshzException.corrupt("unsafe path component in " + rel);
            }
            out = new File(out, comp);
        }
        return out;
    }

    // ---------------- verification ----------------

    /** Result of {@link #test}. */
    public static final class TestResult {
        public long files;
        public long bytes;
        public final List<Integer> badVolumes = new ArrayList<>();
    }

    public TestResult test(ProgressListener listener) throws IOException {
        TestResult res = new TestResult();
        for (Vol v : vols) {
            if (!v.hashChecked) {
                continue;
            }
            long h = hashPayload(v);
            if (h != v.hashPayload) {
                res.badVolumes.add(v.volIndex);
                if (listener != null) {
                    listener.onMessage("volume " + v.path.getName() + " payload checksum MISMATCH");
                }
            }
        }
        if (cdLocked) {
            if (listener != null) {
                listener.onMessage("note: central directory is encrypted; content checks skipped");
            }
            return res;
        }
        for (Entry e : entries) {
            if (e.isDir() || e.isSymlink()) {
                continue;
            }
            long got = 0;
            try (InputStream in = openEntry(e)) {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = in.read(buf)) > 0) {
                    got += n;
                }
            }
            if (got != e.rawSize) {
                throw DshzException.corrupt("entry " + e.path + ": size mismatch");
            }
            res.files++;
            res.bytes += got;
            if (listener != null) {
                listener.onMessage("ok " + e.path);
            }
        }
        return res;
    }

    private static long hashPayload(Vol v) throws IOException {
        v.raf.seek(v.payloadOff);
        byte[] buf = new byte[1 << 20];
        Xxh3State h = new Xxh3State();
        long left = v.payloadLen;
        while (left > 0) {
            int n = v.raf.read(buf, 0, (int) Math.min(buf.length, left));
            if (n <= 0) {
                break;
            }
            h.update(buf, 0, n);
            left -= n;
        }
        return h.digest();
    }

    @Override
    public void close() throws IOException {
        for (Vol v : vols) {
            v.close();
        }
    }
}
