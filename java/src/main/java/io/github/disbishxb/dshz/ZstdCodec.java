package io.github.disbishxb.dshz;

import io.airlift.compress.MalformedInputException;
import io.airlift.compress.zstd.ZstdCompressor;
import io.airlift.compress.zstd.ZstdDecompressor;

import java.io.IOException;
import java.util.Arrays;

/** zstd codec via aircompressor (pure Java, block API). */
final class ZstdCodec {

    private ZstdCodec() {}

    static byte[] compress(byte[] data) {
        ZstdCompressor c = new ZstdCompressor();
        byte[] out = new byte[c.maxCompressedLength(data.length)];
        int n = c.compress(data, 0, data.length, out, 0, out.length);
        return Arrays.copyOf(out, n);
    }

    static byte[] decompress(byte[] data, int rawLen) throws IOException {
        ZstdDecompressor d = new ZstdDecompressor();
        byte[] out = new byte[rawLen];
        int n;
        try {
            n = d.decompress(data, 0, data.length, out, 0, rawLen);
        } catch (MalformedInputException e) {
            throw DshzException.corrupt("zstd: " + e.getMessage());
        }
        if (n != rawLen) {
            throw DshzException.corrupt(
                    "decompressed chunk size " + n + " != expected " + rawLen);
        }
        return out;
    }
}
