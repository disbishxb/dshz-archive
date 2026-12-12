# DSHZ Format Specification

**DSHZ — Deepseek Strata Hang Zip** · version 1

> "Strata" is the name of a project by the format's author; "Hang" is a character
> from the author's name. The format name also reads as "an archive developed by
> DSH".

This document specifies the DSHZ archive container format, version 1. It is a
container + compression + protection format designed around these goals:

1. Portable across Android and Windows (and any OS with a C/Rust toolchain).
2. Fast compression and decompression.
3. High compression ratio.
4. Directories are **not** compressed as objects; they exist only as structural
   metadata (index entries).
5. Multi-volume archives.
6. Encryption (including encrypted file names).
7. Recovery: Reed–Solomon recovery records (RAR-style *recovery record*) and
   recovery volumes (RAR-style `.rev`).
8. Corruption resistance: per-block checksums, duplicated critical headers,
   self-checking volumes.
9. General purpose.

---

## 1. Conventions

- All multi-byte integers are **little-endian**.
- `u8` / `u16` / `u32` / `u64` are unsigned integers of the given width.
- Byte offsets (`*_offset`, `*_len`) are byte counts in the **archive stream**
  (see §3), not file offsets of any single volume file.
- Paths are UTF-8, `/`-separated, no leading `/`, no `.` / `..` components,
  no drive letters or `:` characters. On Windows, `/` is translated to `\` on
  extraction. Path length ≤ 65535 bytes.
- A `xxh3-64` is the XXH3 64-bit hash as implemented by the reference
  xxHash library (used purely for **integrity**, never for security).
- Limits: ≤ 65535 volumes per archive, ≤ 65535 entries per central directory,
  block size 1 MiB … 64 MiB, recovery-record percentage 1 … 100,
  recovery volumes 1 … 255.

### 1.1 Magic values

| Magic     | Meaning                         |
|-----------|---------------------------------|
| `DSHZVOL1`| Data volume header              |
| `DSHZREV1`| Recovery volume header          |
| `DSHZARC1`| Archive stream header           |
| `DSHZCDR1`| Central directory header        |
| `DSHZFOT1`| Footer                          |
| `DSHZEND1`| End marker (last 8 bytes of stream) |

All magics are 8 bytes and are written literally as shown (ASCII).

---

## 2. Physical layout: volumes

An archive is stored in **one or more files**, called *volumes*.

- Single volume: the file has any name, conventionally `name.dshz`; its
  recovery volumes are named `name.dshz.rev01`, `name.dshz.rev02`, …
- Multi-volume: data volumes are named `name.dshz.001`, `name.dshz.002`, …;
  recovery volumes are named `name.rev01`, `name.rev02`, …
- A stream-mode archive written without a volume header (e.g. `--stream`
  output redirected to a file) is also readable: readers detect the missing
  volume header and treat the whole file as one volume payload.

Each data volume file consists of:

```
+------------------+--------------------------+
| VolumeHeader 64B | payload                  |
+------------------+--------------------------+
```

The concatenation of all data-volume **payloads**, in volume order, forms the
**archive stream** (§3). Volume payloads are byte-exact slices of that stream;
a frame (§4) may straddle a volume boundary.

### 2.1 Data volume header (64 bytes)

| Offset | Size | Field            | Notes                                  |
|-------:|-----:|------------------|----------------------------------------|
| 0      | 8    | magic            | `DSHZVOL1`                             |
| 8      | 4    | vol_index        | 0-based index of this volume           |
| 12     | 4    | vol_count        | total number of data volumes           |
| 16     | 8    | payload_len      | payload byte length of this volume     |
| 24     | 8    | payload_xxh3     | xxh3-64 of the payload; 0 means "no self-check" (raw stream volumes) |
| 32     | 16   | archive_uuid     | identifies the archive set             |
| 48     | 16   | reserved         | zero                                   |

`archive_uuid` is identical in every volume of one archive and in its recovery
volumes.

### 2.2 Recovery volume header (64 bytes)

| Offset | Size | Field            | Notes                                       |
|-------:|-----:|------------------|---------------------------------------------|
| 0      | 8    | magic            | `DSHZREV1`                                  |
| 8      | 4    | data_vols        | number of data volumes V                     |
| 12     | 4    | parity_vols      | number of recovery volumes P                 |
| 16     | 4    | parity_index     | 0-based index of this recovery volume (0..P-1) |
| 20     | 4    | slice_size       | SL, bytes; default 65536                     |
| 24     | 8    | protected_len    | padded protected length, M × SL (§7)         |
| 32     | 16   | archive_uuid     | as above                                     |
| 48     | 8    | payload_len      | payload length = M × SL                       |
| 56     | 8    | payload_xxh3     | xxh3-64 of the payload                       |

`protected_len = M × SL`, where `M` is the slice count (so `M` is recoverable
from the header alone even if some data volume is missing).

---

## 3. Archive stream

The archive stream is the concatenation of all data-volume payloads:

```
StreamHeader (128 B)
Frame*                      -- data section
CentralDirectory            -- index (directories live here)
ECC record?                 -- recovery record, optional
Footer                      -- written twice: once, then again as the last
                               bytes of the stream (the second copy's last
                               12 bytes are `footer_len u32` + `DSHZEND1`)
```

### 3.1 Stream header (128 bytes)

| Offset | Size | Field            | Notes                                   |
|-------:|-----:|------------------|-----------------------------------------|
| 0      | 8    | magic            | `DSHZARC1`                              |
| 8      | 2    | version          | = 1                                     |
| 10     | 2    | flags            | bit0 names_encrypted · bit1 has_ecc · bit2 stream_mode |
| 12     | 1    | method           | 0 = store, 1 = zstd                     |
| 13     | 1    | level            | zstd level 1..22 (0 when stored)        |
| 14     | 1    | kdf              | 0 = none, 1 = argon2id                  |
| 15     | 1    | block_exp        | block size = 1 MiB × 2^block_exp, 0..6  |
| 16     | 8    | payload_len      | total stream length; always 0 in v1 writers (readers derive the length from volume headers or the footer) |
| 24     | 16   | archive_uuid     |                                         |
| 40     | 16   | salt             | random; used when kdf != 0              |
| 56     | 4    | kdf_m_kib        | Argon2id memory cost (KiB), default 65536 |
| 60     | 4    | kdf_iters        | default 3                               |
| 64     | 4    | kdf_parallelism  | default 1                               |
| 68     | 1    | recovery_pct     | recovery record percentage, 0 = none    |
| 69     | 1    | recovery_vols    | recovery volume count, 0 = none         |
| 70     | 50   | reserved         | zero                                    |
| 120    | 8    | header_xxh3      | xxh3-64 of bytes 0..120                 |

`stream_mode` means the writer could not seek (e.g. stdout pipe): no volume
splitting, no ECC record, no recovery volumes, `payload_len` = 0.

### 3.2 Frames

The data section is a sequence of frames. Each frame:

```
Frame header (48 B)
payload (stored_len bytes)
```

Frame header:

| Offset | Size | Field            | Notes                                   |
|-------:|-----:|------------------|-----------------------------------------|
| 0      | 1    | type             | 1 = DATA, 2 = END, 3 = PAD              |
| 1      | 1    | flags            | bit0 encrypted                          |
| 2      | 2    | reserved         | zero                                    |
| 4      | 4    | stored_len       | payload byte length                      |
| 8      | 4    | raw_len          | uncompressed chunk length (0 for END/PAD) |
| 12     | 8    | payload_xxh3     | xxh3-64 of the payload (incl. AEAD tag)  |
| 20     | 24   | nonce            | XChaCha20 nonce (used iff encrypted)     |
| 44     | 4    | reserved         | zero                                    |

- **DATA** frames carry one chunk of one entry. Payload = zstd frame (method 1)
  or raw bytes (method 0); if encrypted, payload = XChaCha20-Poly1305
  ciphertext + 16-byte tag (`stored_len` includes the tag).
- **END** frame terminates the data section. Empty payload.
- **PAD** frames may be used for alignment; payload is ignored (but checksummed).

Each entry is stored as `ceil(raw_size / block_size)` consecutive DATA frames
(in whole-frame chunks; empty files have no DATA frames). Frames of one entry
are contiguous in the stream.

### 3.3 Central directory

```
+--------+-------+-------+------------------------+------------+
| CDR1   | flags | rsrv  | blob (count + records) | xxh3-64    |
| 8 B    | 1 B   | 3 B   | variable               | 8 B        |
+--------+-------+-------+------------------------+------------+
```

- `flags` bit0: blob is encrypted. When encrypted, the blob is preceded by a
  24-byte XChaCha20 nonce and is the XChaCha20-Poly1305 ciphertext (+tag) of
  `count u32 + records`.
- `blob` = `count u32` + `count` entry records (sorted by path).
- The trailing `xxh3-64` covers all preceding bytes (magic … end of blob).

Entry record:

| Field        | Size | Notes                                    |
|--------------|-----:|------------------------------------------|
| path_len     | 2    | UTF-8 path byte length                    |
| path         | var  |                                           |
| flags        | 2    | bit0 is_dir · bit1 is_symlink             |
| mode         | 4    | Unix permissions, 0 if n/a                |
| mtime        | 8    | Unix seconds                              |
| data_offset  | 8    | stream offset of the first DATA frame; 0 for dirs/symlinks |
| stored_size  | 8    | sum of DATA payload lengths (incl. tags)  |
| raw_size     | 8    | uncompressed entry size                   |
| method       | 1    | as stream header                          |
| level        | 1    |                                           |
| reserved     | 2    | zero                                      |
| link_len     | 2    | link target length (0 unless symlink)     |
| link_target  | var  | UTF-8 target (only if symlink)            |

**Directories** are recorded only here — no DATA frames, no compression, no
encryption of their content (their record *is* encrypted together with the rest
of the central directory when name encryption is on). Requirement: directories
are structure/index information, not compression units. ✓

### 3.4 Footer

| Offset | Size | Field            | Notes                                   |
|-------:|-----:|------------------|-----------------------------------------|
| 0      | 8    | magic            | `DSHZFOT1`                              |
| 8      | 2    | flags            | bit0 names_encrypted                    |
| 10     | 2    | reserved         | zero                                    |
| 12     | 8    | cd_offset        | stream offset of the central directory  |
| 20     | 8    | cd_size          | byte size of the central directory      |
| 28     | 8    | cd_xxh3          | xxh3-64 of the central directory        |
| 36     | 16   | archive_uuid     |                                         |
| 52     | 1    | has_ecc          | recovery record present                 |
| 53     | 1    | reserved         | zero                                    |
| 54     | 8    | ecc_offset       | stream offset of the ECC record         |
| 62     | 8    | ecc_size         | byte size of the ECC record             |
| 70     | 8    | ecc_xxh3         | xxh3-64 of the ECC record               |
| 78     | 8    | payload_len      | total stream length (0 if stream mode)  |
| 86     | 8    | footer_xxh3      | xxh3-64 of bytes 0..86                  |
| 94     | 4    | footer_len       | = 106                                   |
| 98     | 8    | end_magic        | `DSHZEND1`                              |

The footer is written **twice**: once after the (optional) ECC record, and once
more as the very last 106 bytes of the stream. The last 12 bytes of the stream
are therefore always `footer_len u32` (= 106) + `DSHZEND1`; a reader locates
the footer by reading the last 12 bytes. If that copy is damaged, the reader
scans backward for `DSHZFOT1`.

---

## 4. Compression

Method 1 is zstd (RFC 8878, BSD-licensed reference implementation). Each DATA
frame payload is one independent zstd frame. Default level 12; range 1..22.
Levels ≥ 19 enable long-distance matching with a 128 MB window (matching the
zstd CLI's high-level behavior), so a large block (`--block 64M`) can
deduplicate across the full extent of one file. Per-entry (non-solid)
compression keeps random access and recovery granularity; solid grouping is
reserved for a future version.

## 5. Encryption

- KDF: Argon2id (RFC 9106), parameters from the stream header
  (`kdf_m_kib`, `kdf_iters`, `kdf_parallelism`), 16-byte random salt →
  32-byte key. Defaults: m = 64 MiB, t = 3, p = 1.
- AEAD: XChaCha20-Poly1305 (RFC 8439 § + xchacha, IETF variant), random
  24-byte nonce per frame / central directory.
- When a password is set, every DATA frame payload is encrypted and, by
  default, the central directory blob too (`names_encrypted`). With
  `--no-encrypt-names`, the central directory stays plaintext so listings work
  without the password.
- The stream header and footer are always plaintext (they carry no file names
  or content, only structural information, UUIDs, salts and hashes).

## 6. Integrity / corruption resistance

1. Every DATA frame payload carries a xxh3-64 checksum; zstd frames carry their
   own content checksums as well.
2. The central directory carries a xxh3-64.
3. Each volume carries a payload xxh3-64.
4. The stream header carries a self-xxh3-64.
5. The footer is duplicated; the stream ends with a fixed 12-byte marker.
6. Optional Reed–Solomon recovery record / recovery volumes (§7).

## 7. Recovery

### 7.1 Recovery record (ECC record)

Protects the stream region `[0, cd_offset + cd_size)` (stream header, data
frames, central directory) — i.e. the archive bytes **as stored on disk**.

- The protected region is split into **symbols** of `SL = 524288` bytes
  (512 KiB).
- Let `D = ceil(region_len / SL)` (symbols), `k = floor(255 / (1 + P/100))`
  where `P = recovery_pct` (1..100), `p = 255 - k`. Default `P = 4`
  (parity ≈ 4% of the protected region).
- Symbols are arranged into rows of `k` data symbols; the last row is
  zero-padded. For each row, a Reed–Solomon code RS(255, k) over GF(2^16)
  produces `p` parity symbols of `SL` bytes.
- The ECC record is the concatenation of all parity symbols
  (size ≈ `D/k × p × SL` ≈ P% of the protected region).
- Corrupted symbols are located via the checksums of §6 (frame xxh3, CD xxh3,
  header xxh3); erasure decoding recovers up to `p` bad symbols per row.
  With the defaults (4 MiB blocks, 512 KiB symbols, P = 4 → p = 10), any
  single damaged block is always repairable.
- Not available in stream mode or with recovery volumes? No — it **is**
  available with recovery volumes (they protect different things); it is not
  available in stream mode (writer cannot re-read the stream).

### 7.2 Recovery volumes

Recover **whole missing or damaged volume files** (headers included).

- For each data volume `i`, the *protected content* is
  `VolumeHeader(64 B) + payload`, zero-padded to `M × SL` where
  `M = ceil(max_i(64 + payload_len_i) / SL)`.
- Slice `j` of recovery volume `q` is the RS parity symbol (over GF(2^16)) of
  slice `j` across the `V` data volumes, for the parity index `q` of an
  RS(V + P, V) code. Its payload is the concatenation of these `M` parity
  symbols, so `payload_len = M × SL`.
- To rebuild missing volumes, for each slice row collect the `V + P - missing`
  available shards (data slices + parity slices) and erasure-decode the missing
  data slices; this works whenever `missing ≤ P`.
- Recovery volume files are written alongside the data volumes
  (`name.rev01`, …).

## 8. Stream mode (tar.dshz)

When the output is not seekable (a pipe), `stream_mode` is set:

- Single volume only; no recovery record; no recovery volumes.
- Data is written frame-by-frame as it is produced; the central directory is
  appended after the END frame, then the duplicated footer.
- A reader can consume it like tar: read frames sequentially, stop at END,
  then (if it wants the index) read the central directory.

This makes `tar.dshz` a first-class citizen with almost no extra machinery:

```
tar -c … | dshz create --stream -o - > bundle.tar.dshz
dshz extract --stream bundle.tar.dshz | tar -x
```

A `.tar` file placed inside a normal (seekable) DSHZ archive is of course also
supported as an ordinary entry. The judgment call made here: stream mode costs
little (the format is already "data first, index at end"), and it covers the
tar pipeline use case, so it is included in v1.

## 9. Reading algorithm

1. From any volume path, discover sibling volumes (`*.dshz.NNN`) and recovery
   volumes (`*.revNN`) by naming convention.
2. Read and validate all present data volume headers (uuid consistency,
   index/volume count).
3. Read the last 12 bytes of the last volume's payload → footer copy; fall
   back to backward scanning for `DSHZFOT1`.
4. Validate `cd_xxh3`; if names are encrypted, derive the key and decrypt the
   central directory.
5. To extract an entry: map `data_offset` through the volume payload-length
   prefix sums, read frames until `raw_size` bytes are produced, verifying
   `payload_xxh3`, AEAD tag and decompression success for each frame.

## 10. Error handling / repair workflow

The `repair` command:

1. Verifies every volume payload checksum; notes missing volumes.
2. If recovery volumes exist and volumes are missing/damaged, rebuilds them
   from parity (§7.2) and rewrites the files.
3. If a recovery record exists, scans the protected region with the checksums
   of §6, marks bad symbols, and erasure-decodes row by row (§7.1), patching
   the stream in place.
4. Reports exactly what was damaged and what was recovered.

## 11. Licenses and references

- Container design, framing, volume layout, CLI and repair logic in this
  project are original code under the project license (MIT).
- Compression: zstd (BSD-3-Clause, Facebook/Meta) — linked as a library.
- Encryption/KDF: RustCrypto `chacha20poly1305`, `argon2`, `rand` crates
  (MIT / Apache-2.0); algorithms per RFC 8439 and RFC 9106.
- Hashing: xxHash (BSD-2-Clause).
- Reed–Solomon: `reed-solomon-erasure` (MIT).
- The *ideas* of recovery records and recovery volumes follow the well-known
  behavior of RAR's `-rr` / `-rv` features. RAR is proprietary; **no RAR
  source code is used**, only the publicly documented concepts. The parity
  layout here is an independent design.

## 12. Open questions for v2

- Solid grouping option (better ratio for many small files).
- Optional LZMA codec for maximum ratio.
- Hard links, xattrs, ACLs, sparse files.
- Per-entry dictionaries for zstd.
