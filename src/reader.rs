//! Archive opening, listing, extraction and verification.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use xxhash_rust::xxh3::Xxh3;

use crate::compress;
use crate::consts::*;
use crate::crypto;
use crate::error::{DshzError, Result};
use crate::frame::Frame;
use crate::header::{CdData, EntryRecord, Footer, StreamHeader};
use crate::volume::{VolumeReader, VolumeSet};

#[derive(Debug)]
pub struct Archive {
    pub set: VolumeSet,
    pub stream_header: StreamHeader,
    pub footer: Footer,
    pub cd: CdData,
    pub entries: Vec<EntryRecord>,
    pub key: Option<[u8; KEY_LEN]>,
    pub total_stream_len: u64,
    /// Central directory is encrypted and no password was provided.
    pub cd_locked: bool,
}

#[derive(Debug, Default)]
pub struct TestStats {
    pub entries: usize,
    pub bytes: u64,
    pub bad_volumes: Vec<u32>,
}

fn locate_footer(rr: &mut VolumeReader, total: u64) -> Result<Footer> {
    let tail = rr.read_range(total - 12, 12)?;
    if &tail[4..12] == MAGIC_END {
        let flen = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as u64;
        if flen == FOOTER_SIZE as u64 {
            let fb = rr.read_range(total - flen, flen as usize)?;
            if let Ok(f) = Footer::decode(&fb) {
                return Ok(f);
            }
        }
    }
    let window = (1 << 20).min(total as usize);
    let buf = rr.read_range(total - window as u64, window)?;
    if buf.len() >= FOOTER_SIZE {
        let mut i = buf.len() - FOOTER_SIZE;
        loop {
            if &buf[i..i + 8] == MAGIC_FOOTER {
                if let Ok(f) = Footer::decode(&buf[i..i + FOOTER_SIZE]) {
                    return Ok(f);
                }
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
    }
    Err(DshzError::Corrupt("footer not found".into()))
}

impl Archive {
    pub fn open(path: &Path, password: Option<&str>) -> Result<Archive> {
        let set = VolumeSet::discover(path)?;
        Self::from_set(set, password)
    }

    pub fn from_set(set: VolumeSet, password: Option<&str>) -> Result<Archive> {
        if set.data.is_empty() {
            return Err(DshzError::Corrupt("no data volumes found".into()));
        }
        let mut rr = VolumeReader::open(&set)?;
        let total = rr.len();
        if total < (STREAM_HEADER_SIZE + FOOTER_SIZE + 12) as u64 {
            return Err(DshzError::Corrupt("archive too small".into()));
        }
        let sh_bytes = rr.read_range(0, STREAM_HEADER_SIZE)?;
        let stream_header = StreamHeader::decode(&sh_bytes)?;
        if stream_header.archive_uuid != set.data[0].header.archive_uuid {
            return Err(DshzError::Corrupt("stream/volume uuid mismatch".into()));
        }
        let footer = locate_footer(&mut rr, total)?;
        if footer.archive_uuid != stream_header.archive_uuid {
            return Err(DshzError::Corrupt("footer uuid mismatch".into()));
        }
        if footer.names_encrypted != stream_header.names_encrypted() {
            return Err(DshzError::Corrupt("footer/stream flags mismatch".into()));
        }
        if footer.cd_offset + footer.cd_size > footer.payload_len
            || footer.payload_len > total
        {
            return Err(DshzError::Corrupt("footer offsets out of range".into()));
        }
        let cd_bytes = rr.read_range(footer.cd_offset, footer.cd_size as usize)?;
        let cd = CdData::decode(&cd_bytes)?;
        if cd.xxh3 != footer.cd_xxh3 {
            return Err(DshzError::Corrupt("cd/footer checksum mismatch".into()));
        }
        let key = password
            .map(|pw| {
                crypto::derive_key(
                    pw,
                    &stream_header.salt,
                    stream_header.kdf_m_kib,
                    stream_header.kdf_iters,
                    stream_header.kdf_par,
                )
            })
            .transpose()?;
        let (entries, cd_locked) = match cd.entries(key.as_ref()) {
            Ok(e) => (e, false),
            Err(DshzError::PasswordRequired) => (Vec::new(), true),
            Err(e) => return Err(e),
        };
        Ok(Archive {
            set,
            stream_header,
            footer,
            cd,
            entries,
            key,
            total_stream_len: total,
            cd_locked,
        })
    }

    fn check_locked(&self, what: &str) -> Result<()> {
        if self.cd_locked {
            return Err(DshzError::PasswordRequired);
        }
        let _ = what;
        Ok(())
    }

    /// Extract everything (or matching `filter` prefixes) under `dest`.
    pub fn extract(
        &mut self,
        dest: &Path,
        filter: Option<&[String]>,
        restore_meta: bool,
        report: &mut dyn FnMut(&str),
    ) -> Result<()> {
        self.check_locked("extract")?;
        fs::create_dir_all(dest)?;
        let mut rr = VolumeReader::open(&self.set)?;
        let mut dirs: Vec<(String, u32, u64)> = Vec::new();
        let mut extracted = 0usize;
        for e in &self.entries {
            if let Some(f) = filter {
                let hit = f
                    .iter()
                    .any(|pat| e.path == *pat || e.path.starts_with(&format!("{pat}/")));
                if !hit {
                    continue;
                }
            }
            let out = safe_join(dest, &e.path)?;
            if e.is_dir() {
                fs::create_dir_all(&out)?;
                dirs.push((out.to_string_lossy().into_owned(), e.mode, e.mtime));
                continue;
            }
            if e.is_symlink() {
                let target = e.link_target.clone().unwrap_or_default();
                if let Some(p) = out.parent() {
                    fs::create_dir_all(p)?;
                }
                #[cfg(unix)]
                {
                    if fs::symlink_metadata(&out).is_ok() {
                        fs::remove_file(&out)?;
                    }
                    std::os::unix::fs::symlink(&target, &out)?;
                }
                #[cfg(not(unix))]
                {
                    fs::write(&out, target.as_bytes())?;
                }
                report(&format!("linked {}", e.path));
                continue;
            }
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)?;
            }
            let mut of = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out)?;
            self.copy_entry_data(&mut rr, e, &mut of)?;
            if restore_meta {
                set_mtime(&out, e.mtime);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&out, fs::Permissions::from_mode(e.mode));
                }
            }
            extracted += 1;
            report(&format!("extracted {}", e.path));
        }
        // directory metadata, deepest first
        dirs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        if restore_meta {
            for (p, mode, mtime) in dirs {
                set_mtime(Path::new(&p), mtime);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(Path::new(&p), fs::Permissions::from_mode(mode));
                }
            }
        }
        report(&format!("extracted {extracted} file(s)"));
        Ok(())
    }

    /// Stream all file data sequentially (tar-like), skipping dirs/links.
    pub fn extract_stream(&mut self, w: &mut dyn Write) -> Result<()> {
        self.check_locked("extract")?;
        let mut rr = VolumeReader::open(&self.set)?;
        for e in &self.entries {
            if e.is_dir() || e.is_symlink() {
                continue;
            }
            self.copy_entry_data(&mut rr, e, w)?;
        }
        Ok(())
    }

    fn copy_entry_data(
        &self,
        rr: &mut VolumeReader,
        e: &EntryRecord,
        w: &mut dyn Write,
    ) -> Result<()> {
        rr.seek_stream(e.data_offset)?;
        let mut got = 0u64;
        while got < e.raw_size {
            let fh = rr.read_vec(FRAME_HEADER_SIZE)?;
            let mut frame = Frame::decode_header(&fh)?;
            if frame.ftype != FRAME_DATA {
                return Err(DshzError::Corrupt(format!(
                    "entry {}: unexpected frame type {}",
                    e.path, frame.ftype
                )));
            }
            let payload = rr.read_vec(frame.stored_len as usize)?;
            frame.payload = payload;
            frame.verify()?;
            let plain = if frame.encrypted {
                let k = self.key.as_ref().ok_or(DshzError::PasswordRequired)?;
                crypto::decrypt(k, &frame.nonce, &frame.payload)?
            } else {
                frame.payload.clone()
            };
            let data = compress::decompress_chunk(e.method, &plain, frame.raw_len as usize)?;
            w.write_all(&data)?;
            got += data.len() as u64;
        }
        if got != e.raw_size {
            return Err(DshzError::Corrupt(format!(
                "entry {}: size mismatch ({} != {})",
                e.path, got, e.raw_size
            )));
        }
        Ok(())
    }

    /// Verify integrity: volume payload hashes + every frame + decompression.
    pub fn test(&mut self, report: &mut dyn FnMut(&str)) -> Result<TestStats> {
        let mut stats = TestStats::default();
        for v in &self.set.data {
            if !v.header.hash_checked() {
                continue; // raw stream volume: no self-check
            }
            let h = hash_payload(&v.path, v.payload_off, v.header.payload_len)?;
            if h != v.header.payload_xxh3 {
                report(&format!(
                    "volume {} payload checksum MISMATCH",
                    v.path.display()
                ));
                stats.bad_volumes.push(v.header.vol_index);
            }
        }
        if self.cd_locked {
            report("note: central directory is encrypted; content checks skipped");
            return Ok(stats);
        }
        let mut rr = VolumeReader::open(&self.set)?;
        for e in &self.entries {
            if e.is_dir() || e.is_symlink() {
                continue;
            }
            rr.seek_stream(e.data_offset)?;
            let mut got = 0u64;
            while got < e.raw_size {
                let fh = rr.read_vec(FRAME_HEADER_SIZE)?;
                let mut frame = Frame::decode_header(&fh)?;
                if frame.ftype != FRAME_DATA {
                    return Err(DshzError::Corrupt(format!(
                        "entry {}: unexpected frame type {}",
                        e.path, frame.ftype
                    )));
                }
                let payload = rr.read_vec(frame.stored_len as usize)?;
                frame.payload = payload;
                frame.verify()?;
                let plain = if frame.encrypted {
                    let k = self.key.as_ref().ok_or(DshzError::PasswordRequired)?;
                    crypto::decrypt(k, &frame.nonce, &frame.payload)?
                } else {
                    frame.payload.clone()
                };
                compress::decompress_chunk(e.method, &plain, frame.raw_len as usize)?;
                got += frame.raw_len as u64;
            }
            stats.entries += 1;
            stats.bytes += got;
            report(&format!("ok {}", e.path));
        }
        Ok(stats)
    }
}

fn safe_join(dest: &Path, rel: &str) -> Result<PathBuf> {
    let mut out = dest.to_path_buf();
    for comp in rel.split('/') {
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.contains(':')
            || comp.contains('\\')
        {
            return Err(DshzError::Corrupt(format!(
                "unsafe path component in {rel:?}"
            )));
        }
        out.push(comp);
    }
    Ok(out)
}

fn set_mtime(path: &Path, secs: u64) {
    if secs == 0 {
        return;
    }
    use std::time::{Duration, UNIX_EPOCH};
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    let _ = std::fs::set_times(path, std::fs::FileTimes::new().set_modified(t));
}

fn hash_payload(path: &Path, off: u64, len: u64) -> Result<u64> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(off))?;
    let mut h = Xxh3::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut left = len;
    while left > 0 {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(h.digest())
}
