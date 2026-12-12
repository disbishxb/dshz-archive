package io.github.disbishxb.dshz;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** One archive entry (file, directory or symlink). */
public final class Entry {

    /** Archive-relative path, `/`-separated. */
    public final String path;
    /** bit0 = directory, bit1 = symlink. */
    public final int flags;
    public final int mode;
    /** Unix seconds. */
    public final long mtime;
    /** Uncompressed size. */
    public final long rawSize;
    /** Stored (possibly compressed+encrypted) size. */
    public long storedSize;
    /** 0 = store, 1 = zstd. */
    public int method;
    public int level;
    /** Symlink target (only when isSymlink()). */
    public final String linkTarget;

    long dataOffset; // stream offset of the first data frame (package-private)

    Entry(String path, int flags, int mode, long mtime, long dataOffset,
          long rawSize, long storedSize, int method, int level, String linkTarget) {
        this.path = path;
        this.flags = flags;
        this.mode = mode;
        this.mtime = mtime;
        this.dataOffset = dataOffset;
        this.rawSize = rawSize;
        this.storedSize = storedSize;
        this.method = method;
        this.level = level;
        this.linkTarget = linkTarget;
    }

    Entry() {
        this("", 0, 0, 0, 0, 0, 0, 0, 0, null);
    }

    public boolean isDir() {
        return (flags & Fmt.ENTRY_DIR) != 0;
    }

    public boolean isSymlink() {
        return (flags & Fmt.ENTRY_SYMLINK) != 0;
    }

    void encodeTo(Fmt.ByteArrayOut out) throws IOException {
        byte[] pathBytes = path.getBytes(StandardCharsets.UTF_8);
        byte[] link = linkTarget == null ? new byte[0] : linkTarget.getBytes(StandardCharsets.UTF_8);
        byte[] b2 = new byte[2];
        LE.write16(b2, 0, pathBytes.length);
        out.write(b2);
        out.write(pathBytes);
        LE.write16(b2, 0, flags);
        out.write(b2);
        byte[] b4 = new byte[4];
        LE.write32(b4, 0, mode);
        out.write(b4);
        out.write(LE8(mtime));
        out.write(LE8(dataOffset));
        out.write(LE8(storedSize));
        out.write(LE8(rawSize));
        out.write(new byte[]{(byte) method, (byte) level, 0, 0});
        LE.write16(b2, 0, link.length);
        out.write(b2);
        out.write(link);
    }

    private static byte[] LE8(long v) {
        byte[] b = new byte[8];
        LE.write64(b, 0, v);
        return b;
    }
}
