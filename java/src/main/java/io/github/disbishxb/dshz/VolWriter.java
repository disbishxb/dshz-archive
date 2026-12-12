package io.github.disbishxb.dshz;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Volume-aware writer. File-backed when created via {@link #file}; a plain
 * OutputStream sink is stream mode (no volume headers, no splitting).
 */
final class VolWriter implements Closeable {

    private RandomAccessFile raf;   // current file, null in stream mode
    private OutputStream sink;      // current sink
    private Path curPath;           // current volume path (null in stream mode)
    private final long volumeSize;  // 0 = never split
    private final byte[] uuid;
    private final List<Long> volLens = new ArrayList<>();
    private final List<Long> volHashes = new ArrayList<>();
    private final List<Path> volPaths = new ArrayList<>();
    private final Xxh3State hasher = new Xxh3State();
    private long bytesInVol;
    private long streamLen;
    private int volIndex;
    private final Path base;        // archive path, for naming subsequent volumes

    private VolWriter(RandomAccessFile raf, OutputStream sink, Path curPath, long volumeSize,
                      byte[] uuid, int firstIndex, Path base) {
        this.raf = raf;
        this.sink = sink;
        this.curPath = curPath;
        this.volumeSize = volumeSize;
        this.uuid = uuid;
        this.volIndex = firstIndex;
        this.base = base;
    }

    static VolWriter file(File archive, long volumeSize, byte[] uuid) throws IOException {
        Path p;
        int firstIndex;
        if (volumeSize == 0) {
            p = archive.toPath();
            firstIndex = 0;
        } else {
            p = new File(archive.getAbsolutePath() + ".001").toPath();
            firstIndex = 1;
        }
        RandomAccessFile raf = new RandomAccessFile(p.toFile(), "rw");
        raf.setLength(0);
        VolWriter w = new VolWriter(raf, rafOut(raf), p, volumeSize, uuid, firstIndex, archive.toPath());
        w.writeHeaderPlaceholder();
        return w;
    }

    private static OutputStream rafOut(final RandomAccessFile raf) {
        return new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                raf.write(b);
            }

            @Override
            public void write(byte[] b, int off, int len) throws IOException {
                raf.write(b, off, len);
            }
        };
    }

    static VolWriter stream(OutputStream out, byte[] uuid) {
        return new VolWriter(null, out, null, 0, uuid, 0, null);
    }

    boolean fileBacked() {
        return raf != null;
    }

    byte[] uuidCopy() {
        return uuid.clone();
    }

    long streamLen() {
        return streamLen;
    }

    /** The 64-byte volume header placeholder is not part of the payload. */
    private void writeHeaderPlaceholder() throws IOException {
        sink.write(new byte[Fmt.VOLUME_HEADER_SIZE]);
    }

    void writeAll(byte[] data) throws IOException {
        writeAll(data, 0, data.length);
    }

    void writeAll(byte[] data, int off, int len) throws IOException {
        streamLen += len;
        int rest = off;
        int remaining = len;
        if (volumeSize == 0) {
            hasher.update(data, rest, remaining);
            bytesInVol += remaining;
            sink.write(data, rest, remaining);
            return;
        }
        while (remaining > 0) {
            long space = volumeSize - bytesInVol;
            int take = (int) Math.min(space, remaining);
            hasher.update(data, rest, take);
            sink.write(data, rest, take);
            bytesInVol += take;
            rest += take;
            remaining -= take;
            if (remaining > 0) {
                roll();
            }
        }
    }

    private void roll() throws IOException {
        finalizeVol();
        volIndex++;
        Path p = new File(base.toFile().getAbsolutePath() + "." + String.format("%03d", volIndex)).toPath();
        RandomAccessFile next = new RandomAccessFile(p.toFile(), "rw");
        next.setLength(0);
        raf = next;
        sink = rafOut(next);
        curPath = p;
        bytesInVol = 0;
        hasher.reset();
        writeHeaderPlaceholder();
    }

    private void finalizeVol() {
        volLens.add(bytesInVol);
        volHashes.add(hasher.digest());
        volPaths.add(curPath);
    }

    /** Patch volume headers and return the volume paths. */
    List<Path> finish() throws IOException {
        finalizeVol();
        if (raf != null) {
            int count = volPaths.size();
            for (int i = 0; i < count; i++) {
                Fmt.VolumeHeader h = new Fmt.VolumeHeader();
                h.volIndex = i;
                h.volCount = count;
                h.payloadLen = volLens.get(i);
                h.payloadXxh3 = volHashes.get(i);
                System.arraycopy(uuid, 0, h.uuid, 0, 16);
                byte[] hb = h.encode();
                try (RandomAccessFile f = new RandomAccessFile(volPaths.get(i).toFile(), "rw")) {
                    f.seek(0);
                    f.write(hb);
                }
            }
        }
        return new ArrayList<>(volPaths);
    }

    @Override
    public void close() throws IOException {
        if (raf != null) {
            raf.close();
        } else {
            sink.close();
        }
    }
}
