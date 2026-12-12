package io.github.disbishxb.dshz;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class RoundtripTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private File makeTree() throws Exception {
        File src = tmp.newFolder("src");
        new File(src, "sub").mkdirs();
        new File(src, "empty_dir").mkdirs();
        write(new File(src, "a.txt"), "hello dshz\n".getBytes(StandardCharsets.UTF_8));
        write(new File(src, "sub/中文文件.txt"), "你好，世界".getBytes(StandardCharsets.UTF_8));
        write(new File(src, "empty.bin"), new byte[0]);
        byte[] big = new byte[3 << 20];
        int x = 12345;
        for (int i = 0; i < big.length / 4; i++) {
            x = x * 1664525 + 1013904223;
            big[4 * i] = (byte) x;
            big[4 * i + 1] = (byte) (x >>> 8);
            big[4 * i + 2] = (byte) (x >>> 16);
            big[4 * i + 3] = (byte) (x >>> 24);
        }
        write(new File(src, "sub/big.bin"), big);
        return src;
    }

    private static void write(File f, byte[] data) throws Exception {
        f.getParentFile().mkdirs();
        try (FileOutputStream os = new FileOutputStream(f)) {
            os.write(data);
        }
    }

    private static void cmpTrees(File a, File b) throws Exception {
        File[] kids = a.listFiles();
        assertTrue("missing dir " + b, b.isDirectory());
        for (File f : kids) {
            File other = new File(b, f.getName());
            if (f.isDirectory()) {
                cmpTrees(f, other);
            } else if (java.nio.file.Files.isSymbolicLink(f.toPath())) {
                String ta = java.nio.file.Files.readSymbolicLink(f.toPath()).toString();
                String tb = java.nio.file.Files.readSymbolicLink(other.toPath()).toString();
                assertEquals(ta, tb);
            } else {
                byte[] da = java.nio.file.Files.readAllBytes(f.toPath());
                byte[] db = java.nio.file.Files.readAllBytes(other.toPath());
                assertTrue("content mismatch at " + f, Arrays.equals(da, db));
            }
        }
    }

    @Test
    public void roundtripPlain() throws Exception {
        File src = makeTree();
        File archive = new File(tmp.getRoot(), "a.dshz");
        Dshz.create(archive, Collections.singletonList(src), new Dshz.CreateOptions(),
                ProgressListener.NONE);
        try (Archive a = Dshz.open(archive)) {
            assertEquals(7, a.entries().size()); // root dir + 2 dirs + 4 files
            File out = new File(tmp.getRoot(), "out");
            a.extractAll(out, ProgressListener.NONE);
            cmpTrees(src, new File(out, "src"));
            Archive.TestResult t = a.test(ProgressListener.NONE);
            assertTrue(t.badVolumes.isEmpty());
        }
    }

    @Test
    public void roundtripStoreMethod() throws Exception {
        File src = makeTree();
        File archive = new File(tmp.getRoot(), "s.dshz");
        Dshz.CreateOptions opts = new Dshz.CreateOptions();
        opts.method = Dshz.METHOD_STORE;
        Dshz.create(archive, Collections.singletonList(src), opts, ProgressListener.NONE);
        try (Archive a = Dshz.open(archive)) {
            File out = new File(tmp.getRoot(), "out");
            a.extractAll(out, ProgressListener.NONE);
            cmpTrees(src, new File(out, "src"));
        }
    }

    @Test
    public void roundtripEncrypted() throws Exception {
        File src = makeTree();
        File archive = new File(tmp.getRoot(), "e.dshz");
        Dshz.CreateOptions opts = new Dshz.CreateOptions();
        opts.password = "s3cret".toCharArray();
        Dshz.create(archive, Collections.singletonList(src), opts, ProgressListener.NONE);

        // wrong password
        assertThrows(DshzException.class, () -> Dshz.open(archive, "wrong"));
        // no password: locked listing
        try (Archive a0 = Dshz.open(archive)) {
            assertTrue(a0.isLocked());
            assertTrue(a0.entries().isEmpty());
        }
        // right password
        try (Archive a = Dshz.open(archive, "s3cret")) {
            assertFalse(a.isLocked());
            assertEquals(7, a.entries().size());
            File out = new File(tmp.getRoot(), "out");
            a.extractAll(out, ProgressListener.NONE);
            cmpTrees(src, new File(out, "src"));
            assertTrue(a.test(ProgressListener.NONE).badVolumes.isEmpty());
        }
    }

    @Test
    public void roundtripEncryptedNamesVisible() throws Exception {
        File src = makeTree();
        File archive = new File(tmp.getRoot(), "en.dshz");
        Dshz.CreateOptions opts = new Dshz.CreateOptions();
        opts.password = "pw".toCharArray();
        opts.encryptNames = false;
        Dshz.create(archive, Collections.singletonList(src), opts, ProgressListener.NONE);
        try (Archive a = Dshz.open(archive)) {
            assertFalse(a.isLocked());
            assertEquals(7, a.entries().size());
            // extraction without password must fail on the encrypted payload
            File out = new File(tmp.getRoot(), "out");
            assertThrows(DshzException.class, () -> a.extractAll(out, ProgressListener.NONE));
        }
    }

    @Test
    public void multiVolumeRoundtrip() throws Exception {
        File src = makeTree();
        // make the corpus clearly exceed the 5 MiB volume size
        byte[] extra = new byte[6 << 20];
        new java.util.Random(1).nextBytes(extra);
        write(new File(src, "extra.bin"), extra);
        File archive = new File(tmp.getRoot(), "mv.dshz");
        Dshz.CreateOptions opts = new Dshz.CreateOptions();
        opts.volumeSize = 5L << 20;
        Dshz.create(archive, Collections.singletonList(src), opts, ProgressListener.NONE);
        assertTrue(new File(tmp.getRoot(), "mv.dshz.001").exists());
        assertTrue(new File(tmp.getRoot(), "mv.dshz.002").exists());
        try (Archive a = Dshz.open(new File(tmp.getRoot(), "mv.dshz.001"))) {
            File out = new File(tmp.getRoot(), "out");
            a.extractAll(out, ProgressListener.NONE);
            cmpTrees(src, new File(out, "src"));
        }
    }

    @Test
    public void streamModeRoundtrip() throws Exception {
        File src = makeTree();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        Dshz.CreateOptions opts = new Dshz.CreateOptions();
        opts.stream = true;
        Dshz.create(bos, Collections.singletonList(src), opts, ProgressListener.NONE);
        File f = new File(tmp.getRoot(), "x.tar.dshz");
        try (OutputStream os = new FileOutputStream(f)) {
            os.write(bos.toByteArray());
        }
        try (Archive a = Dshz.open(f)) {
            assertTrue(a.streamMode());
            List<Entry> entries = a.entries();
            assertEquals(7, entries.size());
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            for (Entry e : entries) {
                if (e.isDir() || e.isSymlink()) {
                    continue;
                }
                try (InputStream in = a.openEntry(e)) {
                    byte[] buf = new byte[1 << 16];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        all.write(buf, 0, n);
                    }
                }
            }
            // sorted order: a.txt, empty.bin, sub/big.bin, sub/中文文件.txt
            ByteArrayOutputStream expect = new ByteArrayOutputStream();
            expect.write("hello dshz\n".getBytes(StandardCharsets.UTF_8));
            int x = 12345;
            byte[] b4 = new byte[4];
            for (int i = 0; i < (3 << 20) / 4; i++) {
                x = x * 1664525 + 1013904223;
                b4[0] = (byte) x;
                b4[1] = (byte) (x >>> 8);
                b4[2] = (byte) (x >>> 16);
                b4[3] = (byte) (x >>> 24);
                expect.write(b4);
            }
            expect.write("你好，世界".getBytes(StandardCharsets.UTF_8));
            assertTrue(Arrays.equals(expect.toByteArray(), all.toByteArray()));
        }
    }
}
