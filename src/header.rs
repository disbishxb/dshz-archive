//! Binary structures of the DSHZ format: volume headers, stream header,
//! footer, frames and central-directory records.
//! Layouts follow docs/FORMAT.md. All integers are little-endian.

use crate::consts::*;
use crate::crypto;
use crate::error::{DshzError, Result};
use xxhash_rust::xxh3::xxh3_64;

// ---------- byte helpers ----------

#[inline]
fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
    ])
}
#[inline]
fn wr_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

// ============================================================
// Volume headers
// ============================================================

/// Header of a data volume file (64 bytes).
#[derive(Debug, Clone)]
pub struct VolumeHeader {
    pub vol_index: u32,
    pub vol_count: u32,
    pub payload_len: u64,
    pub payload_xxh3: u64,
    pub archive_uuid: [u8; 16],
}

impl VolumeHeader {
    /// Whether this header carries a payload checksum (raw streams don't).
    pub fn hash_checked(&self) -> bool {
        self.payload_xxh3 != 0
    }

    pub fn encode(&self) -> [u8; VOLUME_HEADER_SIZE] {
        let mut b = [0u8; VOLUME_HEADER_SIZE];
        b[0..8].copy_from_slice(MAGIC_VOLUME);
        wr_u32(&mut b, 8, self.vol_index);
        wr_u32(&mut b, 12, self.vol_count);
        wr_u64(&mut b, 16, self.payload_len);
        wr_u64(&mut b, 24, self.payload_xxh3);
        b[32..48].copy_from_slice(&self.archive_uuid);
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < VOLUME_HEADER_SIZE || &b[0..8] != MAGIC_VOLUME {
            return Err(DshzError::Corrupt("bad volume header magic".into()));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[32..48]);
        Ok(VolumeHeader {
            vol_index: rd_u32(b, 8),
            vol_count: rd_u32(b, 12),
            payload_len: rd_u64(b, 16),
            payload_xxh3: rd_u64(b, 24),
            archive_uuid: uuid,
        })
    }
}

/// Header of a recovery volume file (64 bytes).
#[derive(Debug, Clone)]
pub struct RecoveryVolumeHeader {
    pub data_vols: u32,
    pub parity_vols: u32,
    pub parity_index: u32,
    pub slice_size: u32,
    pub protected_len: u64, // M * slice_size
    pub archive_uuid: [u8; 16],
    pub payload_len: u64,
    pub payload_xxh3: u64,
}

impl RecoveryVolumeHeader {
    pub fn encode(&self) -> [u8; RECOVERY_HEADER_SIZE] {
        let mut b = [0u8; RECOVERY_HEADER_SIZE];
        b[0..8].copy_from_slice(MAGIC_RECOVERY);
        wr_u32(&mut b, 8, self.data_vols);
        wr_u32(&mut b, 12, self.parity_vols);
        wr_u32(&mut b, 16, self.parity_index);
        wr_u32(&mut b, 20, self.slice_size);
        wr_u64(&mut b, 24, self.protected_len);
        b[32..48].copy_from_slice(&self.archive_uuid);
        wr_u64(&mut b, 48, self.payload_len);
        wr_u64(&mut b, 56, self.payload_xxh3);
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < RECOVERY_HEADER_SIZE || &b[0..8] != MAGIC_RECOVERY {
            return Err(DshzError::Corrupt("bad recovery volume header magic".into()));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[32..48]);
        Ok(RecoveryVolumeHeader {
            data_vols: rd_u32(b, 8),
            parity_vols: rd_u32(b, 12),
            parity_index: rd_u32(b, 16),
            slice_size: rd_u32(b, 20),
            protected_len: rd_u64(b, 24),
            archive_uuid: uuid,
            payload_len: rd_u64(b, 48),
            payload_xxh3: rd_u64(b, 56),
        })
    }
}

// ============================================================
// Stream header
// ============================================================

/// Archive stream header (128 bytes), the first bytes of the stream.
#[derive(Debug, Clone)]
pub struct StreamHeader {
    pub flags: u16,
    pub method: u8,
    pub level: u8,
    pub kdf: u8,
    pub block_exp: u8,
    pub payload_len: u64, // 0 = unknown (stream mode)
    pub archive_uuid: [u8; 16],
    pub salt: [u8; SALT_LEN],
    pub kdf_m_kib: u32,
    pub kdf_iters: u32,
    pub kdf_par: u32,
    pub recovery_pct: u8,
    pub recovery_vols: u8,
}

impl StreamHeader {
    pub fn names_encrypted(&self) -> bool {
        self.flags & FLAG_NAMES_ENCRYPTED != 0
    }
    pub fn has_ecc(&self) -> bool {
        self.flags & FLAG_HAS_ECC != 0
    }
    pub fn stream_mode(&self) -> bool {
        self.flags & FLAG_STREAM_MODE != 0
    }

    pub fn encode(&self) -> [u8; STREAM_HEADER_SIZE] {
        let mut b = [0u8; STREAM_HEADER_SIZE];
        b[0..8].copy_from_slice(MAGIC_STREAM);
        wr_u16(&mut b, 8, FORMAT_VERSION);
        wr_u16(&mut b, 10, self.flags);
        b[12] = self.method;
        b[13] = self.level;
        b[14] = self.kdf;
        b[15] = self.block_exp;
        wr_u64(&mut b, 16, self.payload_len);
        b[24..40].copy_from_slice(&self.archive_uuid);
        b[40..56].copy_from_slice(&self.salt);
        wr_u32(&mut b, 56, self.kdf_m_kib);
        wr_u32(&mut b, 60, self.kdf_iters);
        wr_u32(&mut b, 64, self.kdf_par);
        b[68] = self.recovery_pct;
        b[69] = self.recovery_vols;
        let h = xxh3_64(&b[0..120]);
        wr_u64(&mut b, 120, h);
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < STREAM_HEADER_SIZE || &b[0..8] != MAGIC_STREAM {
            return Err(DshzError::Corrupt("bad stream header magic".into()));
        }
        if rd_u16(b, 8) != FORMAT_VERSION {
            return Err(DshzError::Unsupported(format!(
                "format version {}",
                rd_u16(b, 8)
            )));
        }
        if rd_u64(b, 120) != xxh3_64(&b[0..120]) {
            return Err(DshzError::Corrupt("stream header checksum mismatch".into()));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[24..40]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&b[40..56]);
        Ok(StreamHeader {
            flags: rd_u16(b, 10),
            method: b[12],
            level: b[13],
            kdf: b[14],
            block_exp: b[15],
            payload_len: rd_u64(b, 16),
            archive_uuid: uuid,
            salt,
            kdf_m_kib: rd_u32(b, 56),
            kdf_iters: rd_u32(b, 60),
            kdf_par: rd_u32(b, 64),
            recovery_pct: b[68],
            recovery_vols: b[69],
        })
    }
}

// ============================================================
// Frames
// ============================================================

/// One frame of the data section (header + payload).
#[derive(Debug, Clone)]
pub struct Frame {
    pub ftype: u8,
    pub encrypted: bool,
    pub stored_len: u32,
    pub raw_len: u32,
    pub payload_xxh3: u64,
    pub nonce: [u8; NONCE_LEN],
    pub payload: Vec<u8>,
}

impl Frame {
    /// Build a DATA frame; computes the payload checksum.
    pub fn data(payload: Vec<u8>, raw_len: u32, encrypted: bool, nonce: [u8; NONCE_LEN]) -> Self {
        let payload_xxh3 = xxh3_64(&payload);
        Frame {
            ftype: FRAME_DATA,
            encrypted,
            stored_len: payload.len() as u32,
            raw_len,
            payload_xxh3,
            nonce,
            payload,
        }
    }

    pub fn end() -> Self {
        let mut f = Self::data(Vec::new(), 0, false, [0u8; NONCE_LEN]);
        f.ftype = FRAME_END;
        f
    }

    pub fn pad(n: usize) -> Self {
        let mut f = Self::data(vec![0u8; n], 0, false, [0u8; NONCE_LEN]);
        f.ftype = FRAME_PAD;
        f
    }

    pub fn encode_header(&self) -> [u8; FRAME_HEADER_SIZE] {
        let mut b = [0u8; FRAME_HEADER_SIZE];
        b[0] = self.ftype;
        b[1] = if self.encrypted { 1 } else { 0 };
        wr_u32(&mut b, 4, self.stored_len);
        wr_u32(&mut b, 8, self.raw_len);
        wr_u64(&mut b, 12, self.payload_xxh3);
        b[20..44].copy_from_slice(&self.nonce);
        b
    }

    /// Decode a frame header; `payload` stays empty, the caller reads
    /// `stored_len` payload bytes afterwards.
    pub fn decode_header(b: &[u8]) -> Result<Self> {
        if b.len() < FRAME_HEADER_SIZE {
            return Err(DshzError::Corrupt("short frame header".into()));
        }
        let ftype = b[0];
        if ftype != FRAME_DATA && ftype != FRAME_END && ftype != FRAME_PAD {
            return Err(DshzError::Corrupt(format!("bad frame type {}", ftype)));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&b[20..44]);
        Ok(Frame {
            ftype,
            encrypted: b[1] & 1 != 0,
            stored_len: rd_u32(b, 4),
            raw_len: rd_u32(b, 8),
            payload_xxh3: rd_u64(b, 12),
            nonce,
            payload: Vec::new(),
        })
    }

    pub fn verify(&self) -> Result<()> {
        if self.payload.len() != self.stored_len as usize {
            return Err(DshzError::Corrupt(format!(
                "frame payload length {} != header {}",
                self.payload.len(),
                self.stored_len
            )));
        }
        if xxh3_64(&self.payload) != self.payload_xxh3 {
            return Err(DshzError::Corrupt("frame payload checksum mismatch".into()));
        }
        Ok(())
    }
}

// ============================================================
// Central directory
// ============================================================

/// One central-directory entry record.
#[derive(Debug, Clone)]
pub struct EntryRecord {
    pub path: String,
    pub flags: u16,
    pub mode: u32,
    pub mtime: u64,
    pub data_offset: u64,
    pub stored_size: u64,
    pub raw_size: u64,
    pub method: u8,
    pub level: u8,
    pub link_target: Option<String>,
}

impl EntryRecord {
    pub fn is_dir(&self) -> bool {
        self.flags & ENTRY_DIR != 0
    }
    pub fn is_symlink(&self) -> bool {
        self.flags & ENTRY_SYMLINK != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let path = self.path.as_bytes();
        if path.len() > MAX_PATH_LEN {
            return Err(DshzError::Invalid("path too long".into()));
        }
        let link = self.link_target.as_ref().map(|s| s.as_bytes()).unwrap_or(&[]);
        let mut out = Vec::with_capacity(2 + path.len() + 44 + 2 + link.len());
        out.extend_from_slice(&(path.len() as u16).to_le_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.mtime.to_le_bytes());
        out.extend_from_slice(&self.data_offset.to_le_bytes());
        out.extend_from_slice(&self.stored_size.to_le_bytes());
        out.extend_from_slice(&self.raw_size.to_le_bytes());
        out.push(self.method);
        out.push(self.level);
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&(link.len() as u16).to_le_bytes());
        out.extend_from_slice(link);
        Ok(out)
    }

    pub fn decode(b: &[u8]) -> Result<(Self, usize)> {
        if b.len() < 2 {
            return Err(DshzError::Corrupt("short entry record".into()));
        }
        let path_len = rd_u16(b, 0) as usize;
        let mut off = 2;
        if b.len() < off + path_len {
            return Err(DshzError::Corrupt("short entry path".into()));
        }
        let path = String::from_utf8(b[off..off + path_len].to_vec())
            .map_err(|_| DshzError::Corrupt("entry path not UTF-8".into()))?;
        off += path_len;
        if b.len() < off + 44 {
            return Err(DshzError::Corrupt("short entry record".into()));
        }
        let flags = rd_u16(b, off);
        off += 2;
        let mode = rd_u32(b, off);
        off += 4;
        let mtime = rd_u64(b, off);
        off += 8;
        let data_offset = rd_u64(b, off);
        off += 8;
        let stored_size = rd_u64(b, off);
        off += 8;
        let raw_size = rd_u64(b, off);
        off += 8;
        let method = b[off];
        let level = b[off + 1];
        off += 4;
        if b.len() < off + 2 {
            return Err(DshzError::Corrupt("short link length".into()));
        }
        let link_len = rd_u16(b, off) as usize;
        off += 2;
        if b.len() < off + link_len {
            return Err(DshzError::Corrupt("short link target".into()));
        }
        let link_target = if link_len > 0 {
            Some(
                String::from_utf8(b[off..off + link_len].to_vec())
                    .map_err(|_| DshzError::Corrupt("link target not UTF-8".into()))?,
            )
        } else {
            None
        };
        off += link_len;
        Ok((
            EntryRecord {
                path,
                flags,
                mode,
                mtime,
                data_offset,
                stored_size,
                raw_size,
                method,
                level,
                link_target,
            },
            off,
        ))
    }
}

/// Raw central directory blob (possibly encrypted) with its checksum.
#[derive(Debug, Clone)]
pub struct CdData {
    pub encrypted: bool,
    pub nonce: [u8; NONCE_LEN],
    /// ciphertext+tag when encrypted, else `count u32 + records`
    pub blob: Vec<u8>,
    pub xxh3: u64,
    /// full on-disk central directory bytes (magic … trailing xxh3)
    pub bytes: Vec<u8>,
}

impl CdData {
    pub fn plain(entries: &[EntryRecord]) -> Result<Self> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            blob.extend_from_slice(&e.encode()?);
        }
        let mut out = Vec::with_capacity(12 + blob.len() + 8);
        out.extend_from_slice(MAGIC_CD);
        out.push(0);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&blob);
        let h = xxh3_64(&out);
        out.extend_from_slice(&h.to_le_bytes());
        Ok(CdData {
            encrypted: false,
            nonce: [0u8; NONCE_LEN],
            blob,
            xxh3: h,
            bytes: out,
        })
    }

    pub fn encrypted(entries: &[EntryRecord], key: &[u8; KEY_LEN]) -> Result<Self> {
        let mut plain = Vec::new();
        plain.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            plain.extend_from_slice(&e.encode()?);
        }
        let nonce = crypto::random_array();
        let ct = crypto::encrypt(key, &nonce, &plain)?;
        let mut out = Vec::with_capacity(12 + NONCE_LEN + ct.len() + 8);
        out.extend_from_slice(MAGIC_CD);
        out.push(1);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        let h = xxh3_64(&out);
        out.extend_from_slice(&h.to_le_bytes());
        Ok(CdData {
            encrypted: true,
            nonce,
            blob: ct,
            xxh3: h,
            bytes: out,
        })
    }

    /// Parse an on-disk central directory, verifying its checksum.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 20 || &b[0..8] != MAGIC_CD {
            return Err(DshzError::Corrupt("bad central directory magic".into()));
        }
        let h = rd_u64(b, b.len() - 8);
        if xxh3_64(&b[0..b.len() - 8]) != h {
            return Err(DshzError::Corrupt("central directory checksum mismatch".into()));
        }
        let encrypted = b[8] & 1 != 0;
        if encrypted && b.len() < 12 + NONCE_LEN + 8 {
            return Err(DshzError::Corrupt(
                "central directory too short (encrypted)".into(),
            ));
        }
        let mut nonce = [0u8; NONCE_LEN];
        let blob_start;
        if encrypted {
            nonce.copy_from_slice(&b[12..12 + NONCE_LEN]);
            blob_start = 12 + NONCE_LEN;
        } else {
            blob_start = 12;
        }
        Ok(CdData {
            encrypted,
            nonce,
            blob: b[blob_start..b.len() - 8].to_vec(),
            xxh3: h,
            bytes: b.to_vec(),
        })
    }

    /// Decrypt (if needed) and parse the entry records.
    pub fn entries(&self, key: Option<&[u8; KEY_LEN]>) -> Result<Vec<EntryRecord>> {
        let plain: Vec<u8>;
        if self.encrypted {
            let key = key.ok_or(DshzError::PasswordRequired)?;
            plain = crypto::decrypt(key, &self.nonce, &self.blob)?;
        } else {
            plain = self.blob.clone();
        }
        if plain.len() < 4 {
            return Err(DshzError::Corrupt("central directory too short".into()));
        }
        let count = rd_u32(&plain, 0) as usize;
        if count > 65535 {
            return Err(DshzError::Corrupt("entry count out of range".into()));
        }
        let mut entries = Vec::with_capacity(count);
        let mut off = 4usize;
        for _ in 0..count {
            let (e, used) = EntryRecord::decode(&plain[off..])?;
            off += used;
            entries.push(e);
        }
        Ok(entries)
    }
}

// ============================================================
// Footer
// ============================================================

/// Archive footer (106 bytes), duplicated at the end of the stream.
#[derive(Debug, Clone)]
pub struct Footer {
    pub names_encrypted: bool,
    pub cd_offset: u64,
    pub cd_size: u64,
    pub cd_xxh3: u64,
    pub archive_uuid: [u8; 16],
    pub has_ecc: bool,
    pub ecc_offset: u64,
    pub ecc_size: u64,
    pub ecc_xxh3: u64,
    pub payload_len: u64,
}

impl Footer {
    pub fn encode(&self) -> [u8; FOOTER_SIZE] {
        let mut b = [0u8; FOOTER_SIZE];
        b[0..8].copy_from_slice(MAGIC_FOOTER);
        wr_u16(&mut b, 8, if self.names_encrypted { 1 } else { 0 });
        wr_u64(&mut b, 12, self.cd_offset);
        wr_u64(&mut b, 20, self.cd_size);
        wr_u64(&mut b, 28, self.cd_xxh3);
        b[36..52].copy_from_slice(&self.archive_uuid);
        b[52] = if self.has_ecc { 1 } else { 0 };
        wr_u64(&mut b, 54, self.ecc_offset);
        wr_u64(&mut b, 62, self.ecc_size);
        wr_u64(&mut b, 70, self.ecc_xxh3);
        wr_u64(&mut b, 78, self.payload_len);
        let h = xxh3_64(&b[0..86]);
        wr_u64(&mut b, 86, h);
        wr_u32(&mut b, 94, FOOTER_SIZE as u32);
        b[98..106].copy_from_slice(MAGIC_END);
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < FOOTER_SIZE || &b[0..8] != MAGIC_FOOTER || &b[98..106] != MAGIC_END {
            return Err(DshzError::Corrupt("bad footer".into()));
        }
        if xxh3_64(&b[0..86]) != rd_u64(b, 86) {
            return Err(DshzError::Corrupt("footer checksum mismatch".into()));
        }
        if rd_u32(b, 94) as usize != FOOTER_SIZE {
            return Err(DshzError::Corrupt("bad footer length".into()));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[36..52]);
        Ok(Footer {
            names_encrypted: rd_u16(b, 8) & 1 != 0,
            cd_offset: rd_u64(b, 12),
            cd_size: rd_u64(b, 20),
            cd_xxh3: rd_u64(b, 28),
            archive_uuid: uuid,
            has_ecc: b[52] != 0,
            ecc_offset: rd_u64(b, 54),
            ecc_size: rd_u64(b, 62),
            ecc_xxh3: rd_u64(b, 70),
            payload_len: rd_u64(b, 78),
        })
    }
}
