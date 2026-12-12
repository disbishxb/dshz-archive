//! Volume discovery, volume-aware streaming I/O, recovery-volume
//! creation and whole-volume rebuild.
//!
//! Naming conventions (docs/FORMAT.md §2):
//! - single volume:  `<name>.dshz`          (+ `<name>.dshz.revNN`)
//! - multi volume:   `<name>.dshz.001` …    (+ `<name>.revNN`)

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use reed_solomon_erasure::galois_16::ReedSolomon;
use xxhash_rust::xxh3::Xxh3;

use crate::consts::*;
use crate::ecc::as_elems;
use crate::error::{DshzError, Result};
use crate::header::{RecoveryVolumeHeader, VolumeHeader};

/// Offset of the payload inside a volume file.
pub const VOL_PAYLOAD_OFF: u64 = VOLUME_HEADER_SIZE as u64;

// ============================================================
// Discovery
// ============================================================

#[derive(Debug, Clone)]
pub struct DataVolume {
    pub path: PathBuf,
    pub header: VolumeHeader,
    /// Offset of this volume's payload inside the archive stream.
    pub stream_off: u64,
    /// Offset of the payload inside the volume file (64 normally, 0 for raw
    /// stream-mode files without a volume header).
    pub payload_off: u64,
}

#[derive(Debug, Clone)]
pub struct RecoveryVolume {
    pub path: PathBuf,
    pub header: RecoveryVolumeHeader,
}

#[derive(Debug, Default, Clone)]
pub struct VolumeSet {
    pub data: Vec<DataVolume>,       // sorted by vol_index (may contain gaps)
    pub recovery: Vec<RecoveryVolume>, // sorted by parity_index
    pub single: bool,
}

/// Split a volume file name into (base, data-index, parity-index).
/// The directory containing `arg` (`.` when it has no parent component).
pub fn parent_dir(arg: &Path) -> PathBuf {
    arg.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn split_name(name: &str) -> (String, Option<u32>, Option<u32>) {
    if let Some(i) = name.rfind(".dshz.") {
        let digits = &name[i + 6..];
        if digits.len() >= 3 && digits.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = digits.parse::<u32>() {
                if (1..=MAX_VOLUMES).contains(&n) {
                    return (name[..i].to_string(), Some(n), None);
                }
            }
        }
    }
    if let Some(i) = name.rfind(".rev") {
        let digits = &name[i + 4..];
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = digits.parse::<u32>() {
                return (name[..i].to_string(), None, Some(n));
            }
        }
    }
    (name.to_string(), None, None)
}

fn read_data_volume(p: &Path, expect: Option<u32>) -> Result<DataVolume> {
    let mut f = File::open(p)?;
    let mut hb = [0u8; VOLUME_HEADER_SIZE];
    f.read_exact(&mut hb)?;
    let header = VolumeHeader::decode(&hb)?;
    if let Some(e) = expect {
        if header.vol_index != e {
            return Err(DshzError::Corrupt(format!(
                "volume {} says index {} but file suffix is {}",
                p.display(),
                header.vol_index,
                e
            )));
        }
    }
    let meta = fs::metadata(p)?;
    if meta.len() < VOL_PAYLOAD_OFF + header.payload_len {
        return Err(DshzError::Corrupt(format!(
            "volume {} truncated ({} < {})",
            p.display(),
            meta.len(),
            VOL_PAYLOAD_OFF + header.payload_len
        )));
    }
    Ok(DataVolume {
        path: p.to_path_buf(),
        header,
        stream_off: 0,
        payload_off: VOL_PAYLOAD_OFF,
    })
}

fn scan_recovery(parent: &Path, prefix: &str) -> Result<Vec<RecoveryVolume>> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(parent) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = fname.strip_prefix(prefix) {
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(_n) = rest.parse::<u32>() {
                        let mut f = File::open(e.path())?;
                        let mut hb = [0u8; RECOVERY_HEADER_SIZE];
                        if f.read_exact(&mut hb).is_ok() {
                            if let Ok(h) = RecoveryVolumeHeader::decode(&hb) {
                                out.push(RecoveryVolume {
                                    path: e.path(),
                                    header: h,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    out.sort_by_key(|r| r.header.parity_index);
    Ok(out)
}

impl VolumeSet {
    /// Discover the volume set from any member path (data or recovery volume).
    pub fn discover(arg: &Path) -> Result<VolumeSet> {
        let name = arg
            .file_name()
            .ok_or_else(|| DshzError::Invalid(format!("bad path {}", arg.display())))?
            .to_string_lossy()
            .into_owned();
        let parent = parent_dir(arg);
        let (base, d_idx, p_idx) = split_name(&name);

        let mut set = VolumeSet::default();
        if d_idx.is_some() || p_idx.is_some() {
            set.single = false;
            let prefix = format!("{base}.dshz.");
            let mut cands: Vec<(u32, PathBuf)> = Vec::new();
            if let Ok(rd) = fs::read_dir(&parent) {
                for e in rd.flatten() {
                    let fname = e.file_name().to_string_lossy().into_owned();
                    if let Some(rest) = fname.strip_prefix(&prefix) {
                        if rest.len() >= 3 && rest.bytes().all(|b| b.is_ascii_digit()) {
                            if let Ok(n) = rest.parse::<u32>() {
                                if (1..=MAX_VOLUMES).contains(&n) {
                                    cands.push((n, e.path()));
                                }
                            }
                        }
                    }
                }
            }
            cands.sort_by_key(|k| k.0);
            for (i, p) in cands {
                set.data.push(read_data_volume(&p, Some(i - 1))?);
            }
            set.recovery = scan_recovery(&parent, &format!("{base}.rev"))?;
        } else {
            set.single = true;
            match read_data_volume(arg, None) {
                Ok(dv) => set.data.push(dv),
                Err(DshzError::Corrupt(_)) => {
                    // Maybe a raw stream (stream-mode output without a volume
                    // header). The payload is the whole file.
                    let meta = fs::metadata(arg)?;
                    let mut f = File::open(arg)?;
                    let mut shb = [0u8; STREAM_HEADER_SIZE];
                    if f.read_exact(&mut shb).is_err() || &shb[0..8] != MAGIC_STREAM {
                        return Err(DshzError::Corrupt(format!(
                            "not a DSHZ volume: {}",
                            arg.display()
                        )));
                    }
                    let mut uuid = [0u8; 16];
                    uuid.copy_from_slice(&shb[24..40]);
                    set.data.push(DataVolume {
                        path: arg.to_path_buf(),
                        header: VolumeHeader {
                            vol_index: 0,
                            vol_count: 1,
                            payload_len: meta.len(),
                            payload_xxh3: 0,
                            archive_uuid: uuid,
                        },
                        stream_off: 0,
                        payload_off: 0,
                    });
                }
                Err(e) => return Err(e),
            }
            set.recovery = scan_recovery(&parent, &format!("{name}.rev"))?;
        }

        let uuid = set.data.first().map(|d| d.header.archive_uuid);
        for d in &set.data {
            if Some(d.header.archive_uuid) != uuid {
                return Err(DshzError::Corrupt("volume uuid mismatch".into()));
            }
        }
        for r in &set.recovery {
            if Some(r.header.archive_uuid) != uuid {
                return Err(DshzError::Corrupt("recovery volume uuid mismatch".into()));
            }
        }
        let mut off = 0u64;
        for v in set.data.iter_mut() {
            v.stream_off = off;
            off += v.header.payload_len;
        }
        Ok(set)
    }

    /// Total stream length (sum of present volume payloads).
    pub fn total_payload_len(&self) -> u64 {
        self.data
            .last()
            .map(|v| v.stream_off + v.header.payload_len)
            .unwrap_or(0)
    }

    /// Number of data volumes per volume headers / recovery headers.
    pub fn declared_vol_count(&self) -> Option<u32> {
        if let Some(d) = self.data.first() {
            return Some(d.header.vol_count);
        }
        if let Some(r) = self.recovery.first() {
            return Some(r.header.data_vols);
        }
        None
    }
}

// ============================================================
// Streaming reader across volumes
// ============================================================

/// Reads the archive stream sequentially / at absolute stream offsets,
/// transparently crossing volume boundaries.
pub struct VolumeReader {
    vols: Vec<(DataVolume, File)>,
    lens: Vec<u64>, // lens[i] = stream offset of volume i's payload
    total: u64,
    cur: usize,
    pos: u64,
}

impl VolumeReader {
    pub fn open(set: &VolumeSet) -> Result<Self> {
        let mut vols = Vec::with_capacity(set.data.len());
        let mut lens = Vec::with_capacity(set.data.len());
        let mut total = 0u64;
        for v in &set.data {
            let mut f = File::open(&v.path)?;
            f.seek(SeekFrom::Start(v.payload_off))?;
            lens.push(total);
            total += v.header.payload_len;
            vols.push((v.clone(), f));
        }
        Ok(VolumeReader {
            vols,
            lens,
            total,
            cur: 0,
            pos: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.total
    }
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }
    pub fn pos(&self) -> u64 {
        self.pos
    }

    pub fn seek_stream(&mut self, off: u64) -> Result<()> {
        if off > self.total {
            return Err(DshzError::Corrupt(format!(
                "seek {} beyond stream {}",
                off, self.total
            )));
        }
        let mut c = 0usize;
        while c + 1 < self.vols.len() && self.lens[c + 1] <= off {
            c += 1;
        }
        let local = off - self.lens[c];
        let poff = self.vols[c].0.payload_off;
        self.vols[c].1.seek(SeekFrom::Start(poff + local))?;
        self.cur = c;
        self.pos = off;
        Ok(())
    }

    /// Read exactly `buf.len()` bytes, crossing volumes as needed.
    pub fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut filled = 0usize;
        while filled < buf.len() {
            if self.cur >= self.vols.len() {
                return Err(DshzError::Corrupt("unexpected end of stream".into()));
            }
            let vol_end = self.lens[self.cur] + self.vols[self.cur].0.header.payload_len;
            if self.pos >= vol_end {
                if self.cur + 1 >= self.vols.len() {
                    return Err(DshzError::Corrupt("unexpected end of stream".into()));
                }
                self.cur += 1;
                let poff = self.vols[self.cur].0.payload_off;
                self.vols[self.cur].1.seek(SeekFrom::Start(poff))?;
                continue;
            }
            let avail = (vol_end - self.pos).min((buf.len() - filled) as u64) as usize;
            self.vols[self.cur].1.read_exact(&mut buf[filled..filled + avail])?;
            filled += avail;
            self.pos += avail as u64;
        }
        Ok(())
    }

    pub fn read_vec(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.read_exact(&mut v)?;
        Ok(v)
    }

    pub fn read_range(&mut self, off: u64, len: usize) -> Result<Vec<u8>> {
        self.seek_stream(off)?;
        self.read_vec(len)
    }
}

impl Read for VolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = buf.len();
        let mut filled = 0usize;
        while filled < want {
            if self.cur >= self.vols.len() {
                break;
            }
            let vol_end = self.lens[self.cur] + self.vols[self.cur].0.header.payload_len;
            if self.pos >= vol_end {
                if self.cur + 1 >= self.vols.len() {
                    break;
                }
                self.cur += 1;
                let poff = self.vols[self.cur].0.payload_off;
                self.vols[self.cur].1.seek(SeekFrom::Start(poff))?;
                continue;
            }
            let avail = (vol_end - self.pos).min((want - filled) as u64) as usize;
            let n = self.vols[self.cur].1.read(&mut buf[filled..filled + avail])?;
            if n == 0 {
                break;
            }
            filled += n;
            self.pos += n as u64;
        }
        Ok(filled)
    }
}

impl Seek for VolumeReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match pos {
            SeekFrom::Start(o) => {
                self.seek_stream(o)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                Ok(self.pos)
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "only SeekFrom::Start",
            )),
        }
    }
}

// ============================================================
// Volume writer (create side)
// ============================================================

pub enum Sink<'a> {
    File { file: File, path: PathBuf },
    Stream(Box<dyn Write + 'a>),
}

/// Writes the archive stream into one file, or splits it into fixed-size
/// volumes; keeps a running xxh3 of each volume payload.
pub struct VolumeWriter<'a> {
    pub sink: Sink<'a>,
    pub volume_size: u64,
    pub multi: bool,
    pub stream_len: u64,
    uuid: [u8; 16],
    bytes_in_vol: u64,
    hasher: Xxh3,
    vol_lens: Vec<u64>,
    vol_hashes: Vec<u64>,
    vol_paths: Vec<PathBuf>,
    base: PathBuf,
    vol_index: u32,
}

fn multi_path(base: &Path, idx: u32) -> PathBuf {
    let s = format!("{}.{:03}", base.display(), idx);
    parent_dir(base).join(s)
}

impl<'a> VolumeWriter<'a> {
    pub fn new_file(archive: &Path, volume_size: u64, uuid: [u8; 16]) -> Result<Self> {
        let (path, multi, vol_index) = if volume_size == 0 {
            (archive.to_path_buf(), false, 0u32)
        } else {
            (multi_path(archive, 1), true, 1u32)
        };
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        let mut vw = VolumeWriter {
            sink: Sink::File { file, path },
            volume_size,
            multi,
            stream_len: 0,
            uuid,
            bytes_in_vol: 0,
            hasher: Xxh3::new(),
            vol_lens: Vec::new(),
            vol_hashes: Vec::new(),
            vol_paths: Vec::new(),
            base: archive.to_path_buf(),
            vol_index,
        };
        vw.sink.write_all(&[0u8; VOLUME_HEADER_SIZE])?;
        Ok(vw)
    }

    /// A non-seekable single output (stream mode / stdout pipe).
    pub fn new_stream(w: Box<dyn Write + 'a>, uuid: [u8; 16]) -> Self {
        VolumeWriter {
            sink: Sink::Stream(w),
            volume_size: 0,
            multi: false,
            stream_len: 0,
            uuid,
            bytes_in_vol: 0,
            hasher: Xxh3::new(),
            vol_lens: Vec::new(),
            vol_hashes: Vec::new(),
            vol_paths: Vec::new(),
            base: PathBuf::new(),
            vol_index: 0,
        }
    }

    pub fn file_backed(&self) -> bool {
        matches!(self.sink, Sink::File { .. })
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.stream_len += data.len() as u64;
        let mut rest = data;
        if self.volume_size == 0 {
            self.hasher.update(rest);
            self.bytes_in_vol += rest.len() as u64;
            self.sink.write_all(rest)?;
            return Ok(());
        }
        while !rest.is_empty() {
            let space = (self.volume_size - self.bytes_in_vol) as usize;
            let take = rest.len().min(space);
            self.hasher.update(&rest[..take]);
            self.sink.write_all(&rest[..take])?;
            self.bytes_in_vol += take as u64;
            rest = &rest[take..];
            if !rest.is_empty() {
                self.roll()?;
            }
        }
        Ok(())
    }

    fn roll(&mut self) -> Result<()> {
        self.finalize_vol()?;
        self.vol_index += 1;
        let path = multi_path(&self.base, self.vol_index);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        self.sink = Sink::File { file, path };
        self.bytes_in_vol = 0;
        self.sink.write_all(&[0u8; VOLUME_HEADER_SIZE])?;
        Ok(())
    }

    fn finalize_vol(&mut self) -> Result<()> {
        self.vol_lens.push(self.bytes_in_vol);
        let h = std::mem::replace(&mut self.hasher, Xxh3::new());
        self.vol_hashes.push(h.digest());
        if let Sink::File { path, .. } = &self.sink {
            self.vol_paths.push(path.clone());
        }
        Ok(())
    }

    /// Finish: record the last volume, patch all volume headers.
    /// Returns the list of volume file paths.
    pub fn finish(mut self) -> Result<Vec<PathBuf>> {
        self.finalize_vol()?;
        let count = self.vol_paths.len() as u32;
        for (i, p) in self.vol_paths.iter().enumerate() {
            let hdr = VolumeHeader {
                vol_index: i as u32,
                vol_count: count,
                payload_len: self.vol_lens[i],
                payload_xxh3: self.vol_hashes[i],
                archive_uuid: self.uuid,
            };
            let mut f = OpenOptions::new().write(true).open(p)?;
            f.seek(SeekFrom::Start(0))?;
            f.write_all(&hdr.encode())?;
            f.flush()?;
        }
        Ok(self.vol_paths)
    }

    /// (path, payload_len) pairs for all written volumes, in order.
    pub fn segments(&self) -> Vec<(PathBuf, u64)> {
        let mut segs: Vec<(PathBuf, u64)> = self
            .vol_paths
            .iter()
            .cloned()
            .zip(self.vol_lens.iter().cloned())
            .collect();
        if let Sink::File { path, .. } = &self.sink {
            segs.push((path.clone(), self.bytes_in_vol));
        }
        segs
    }

    /// Read back already-written stream bytes (ECC build; file output only).
    pub fn read_back(&self, stream_off: u64, len: usize) -> Result<Vec<u8>> {
        let segs = self.segments();
        if segs.is_empty() {
            return Err(DshzError::Unsupported("read_back requires file output".into()));
        }
        let total: u64 = segs.iter().map(|(_, l)| l).sum();
        if stream_off + len as u64 > total {
            return Err(DshzError::Corrupt("read_back out of range".into()));
        }
        let mut out = vec![0u8; len];
        let mut acc = 0u64;
        let mut idx = 0usize;
        while idx < segs.len() && acc + segs[idx].1 <= stream_off {
            acc += segs[idx].1;
            idx += 1;
        }
        let mut local = stream_off - acc;
        let mut filled = 0usize;
        while filled < len {
            let mut f = File::open(&segs[idx].0)?;
            let avail = (segs[idx].1 - local) as usize;
            let take = avail.min(len - filled);
            f.seek(SeekFrom::Start(VOL_PAYLOAD_OFF + local))?;
            f.read_exact(&mut out[filled..filled + take])?;
            filled += take;
            idx += 1;
            local = 0;
        }
        Ok(out)
    }
}

impl<'a> Write for Sink<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Sink::File { file, .. } => file.write(buf),
            Sink::Stream(w) => w.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sink::File { file, .. } => file.flush(),
            Sink::Stream(w) => w.flush(),
        }
    }
}

// ============================================================
// SegReader: Read+Seek over written volume segments (ECC build)
// ============================================================

pub struct SegReader {
    segs: Vec<(PathBuf, u64)>,
    cur: usize,
    pos: u64,
    file: Option<File>,
}

impl SegReader {
    pub fn new(segs: Vec<(PathBuf, u64)>) -> Self {
        SegReader {
            segs,
            cur: 0,
            pos: 0,
            file: None,
        }
    }
}

impl Read for SegReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut filled = 0usize;
        while filled < buf.len() {
            if self.cur >= self.segs.len() {
                break;
            }
            let (path, len) = self.segs[self.cur].clone();
            if self.pos >= len {
                self.cur += 1;
                self.pos = 0;
                self.file = None;
                continue;
            }
            if self.file.is_none() {
                let mut f = File::open(&path)?;
                f.seek(SeekFrom::Start(VOL_PAYLOAD_OFF + self.pos))?;
                self.file = Some(f);
            }
            let avail = ((len - self.pos) as usize).min(buf.len() - filled);
            let n = self.file.as_mut().unwrap().read(&mut buf[filled..filled + avail])?;
            if n == 0 {
                break;
            }
            filled += n;
            self.pos += n as u64;
        }
        Ok(filled)
    }
}

impl Seek for SegReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let off = match pos {
            SeekFrom::Start(o) => o,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "only SeekFrom::Start",
                ))
            }
        };
        let mut acc = 0u64;
        let mut idx = 0usize;
        while idx < self.segs.len() && acc + self.segs[idx].1 <= off {
            acc += self.segs[idx].1;
            idx += 1;
        }
        self.cur = idx;
        self.pos = off - acc;
        self.file = None;
        Ok(off)
    }
}

// ============================================================
// Recovery volumes
// ============================================================

/// Build `parity` recovery volumes for the given data volumes (files must
/// exist with final volume headers). Returns the recovery file paths.
pub fn build_recovery_volumes(
    data_vols: &[(PathBuf, VolumeHeader)],
    parity: u32,
    slice: usize,
    uuid: [u8; 16],
    report: &mut dyn FnMut(&str),
) -> Result<Vec<PathBuf>> {
    let v = data_vols.len();
    let p = parity as usize;
    if p == 0 {
        return Ok(vec![]);
    }
    if v + p > 65535 {
        return Err(DshzError::Invalid("too many volumes for RS(2^16)".into()));
    }
    let rs = ReedSolomon::new(v, p).map_err(|e| DshzError::Invalid(format!("RS init: {e}")))?;
    let max_prot = data_vols
        .iter()
        .map(|(_, h)| VOL_PAYLOAD_OFF + h.payload_len)
        .max()
        .unwrap_or(VOL_PAYLOAD_OFF);
    let m = max_prot.div_ceil(slice as u64) as usize;

    // Recovery file naming: multi -> name.revNN ; single -> full.revNN
    let (first_path, _) = data_vols
        .first()
        .ok_or_else(|| DshzError::Invalid("no volumes".into()))?;
    let first_name = first_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".into());
    let prefix = match first_name.rfind(".dshz.") {
        Some(i) => format!("{}.rev", &first_name[..i]),
        None => format!("{first_name}.rev"),
    };
    let parent = parent_dir(first_path);
    let names: Vec<PathBuf> = (0..p)
        .map(|q| parent.join(format!("{prefix}{:02}", q + 1)))
        .collect();

    let mut ins: Vec<File> = data_vols
        .iter()
        .map(|(path, _)| File::open(path))
        .collect::<std::io::Result<_>>()?;
    let mut outs: Vec<(File, Xxh3)> = Vec::with_capacity(p);
    for n in &names {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(n)?;
        f.write_all(&[0u8; RECOVERY_HEADER_SIZE])?;
        outs.push((f, Xxh3::new()));
    }
    let prot_lens: Vec<u64> = data_vols
        .iter()
        .map(|(_, h)| VOL_PAYLOAD_OFF + h.payload_len)
        .collect();

    let mut buf = vec![0u8; (v + p) * slice];
    for j in 0..m {
        buf.fill(0);
        let file_off = (j * slice) as u64;
        for i in 0..v {
            let have = prot_lens[i].saturating_sub(file_off).min(slice as u64) as usize;
            if have > 0 {
                ins[i].seek(SeekFrom::Start(file_off))?;
                ins[i].read_exact(&mut buf[i * slice..i * slice + have])?;
            }
        }
        {
            let mut shards: Vec<&mut [[u8; 2]]> = buf.chunks_mut(slice).map(as_elems).collect();
            rs.encode(&mut shards)
                .map_err(|e| DshzError::Invalid(format!("RS encode: {e}")))?;
        }
        for q in 0..p {
            let seg = buf[(v + q) * slice..(v + q + 1) * slice].to_vec();
            outs[q].0.write_all(&seg)?;
            outs[q].1.update(&seg);
        }
        if (j & 0x1ff) == 0 {
            report(&format!("recovery volumes: slice {}/{}", j + 1, m));
        }
    }
    for (q, (f, h)) in outs.iter_mut().enumerate() {
        let hdr = RecoveryVolumeHeader {
            data_vols: v as u32,
            parity_vols: p as u32,
            parity_index: q as u32,
            slice_size: slice as u32,
            protected_len: (m * slice) as u64,
            archive_uuid: uuid,
            payload_len: (m * slice) as u64,
            payload_xxh3: h.digest(),
        };
        f.seek(SeekFrom::Start(0))?;
        f.write_all(&hdr.encode())?;
        f.flush()?;
    }
    Ok(names)
}

/// Rebuild missing/corrupt data volumes from recovery volumes.
/// `present[i]` = data volume `i` exists and is trusted. Returns the rebuilt
/// (vol_index, path) pairs.
pub fn rebuild_missing_volumes(
    set: &VolumeSet,
    present: &[bool],
    report: &mut dyn FnMut(&str),
) -> Result<Vec<(u32, PathBuf)>> {
    let rev0 = set
        .recovery
        .first()
        .ok_or_else(|| DshzError::RecoveryFailed("no recovery volumes found".into()))?;
    let v = rev0.header.data_vols as usize;
    let p = rev0.header.parity_vols as usize;
    let slice = rev0.header.slice_size as usize;
    if slice == 0 || slice % 2 != 0 {
        return Err(DshzError::RecoveryFailed(format!("bad slice size {slice}")));
    }
    let m = (rev0.header.protected_len as usize) / slice;
    let missing: Vec<usize> = (0..v).filter(|&i| i >= present.len() || !present[i]).collect();
    if missing.is_empty() {
        return Ok(vec![]);
    }
    let avail = (v - missing.len()) + set.recovery.len();
    if avail < v {
        return Err(DshzError::RecoveryFailed(format!(
            "cannot rebuild: {} of {} shards available (need {})",
            avail,
            v + p,
            v
        )));
    }
    let rs =
        ReedSolomon::new(v, p).map_err(|e| DshzError::RecoveryFailed(format!("RS init: {e}")))?;

    let mut data_files: Vec<Option<File>> = (0..v).map(|_| None).collect();
    let mut prot_lens = vec![0u64; v];
    for d in &set.data {
        let i = d.header.vol_index as usize;
        if i < v && present.get(i).copied().unwrap_or(false) {
            data_files[i] = Some(File::open(&d.path)?);
            prot_lens[i] = VOL_PAYLOAD_OFF + d.header.payload_len;
        }
    }
    let mut parity_files: Vec<File> = Vec::new();
    for r in &set.recovery {
        if (r.header.parity_index as usize) < p {
            parity_files.push(File::open(&r.path)?);
        }
    }

    // Output names: strip ".revNN" from recovery name -> base;
    // base ends with ".dshz" -> single volume, else multi "base.dshz.NNN".
    let rev_name = rev0
        .path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let base = rev_name
        .rfind(".rev")
        .map(|i| rev_name[..i].to_string())
        .unwrap_or(rev_name.clone());
    let parent = parent_dir(&rev0.path);
    let mut outs: Vec<(usize, File, PathBuf)> = Vec::new();
    for &mi in &missing {
        let path = if base.ends_with(".dshz") {
            parent.join(&base)
        } else {
            parent.join(format!("{base}.dshz.{:03}", mi + 1))
        };
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        outs.push((mi, f, path));
    }

    let mut buf = vec![0u8; (v + p) * slice];
    for j in 0..m {
        buf.fill(0);
        let file_off = (j * slice) as u64;
        for i in 0..v {
            if let Some(f) = data_files[i].as_mut() {
                let have = prot_lens[i].saturating_sub(file_off).min(slice as u64) as usize;
                if have > 0 {
                    f.seek(SeekFrom::Start(file_off))?;
                    f.read_exact(&mut buf[i * slice..i * slice + have])?;
                }
            }
        }
        for (q, f) in parity_files.iter_mut().enumerate() {
            let have = rev0
                .header
                .payload_len
                .saturating_sub(file_off)
                .min(slice as u64) as usize;
            if have > 0 {
                f.seek(SeekFrom::Start(RECOVERY_HEADER_SIZE as u64 + file_off))?;
                f.read_exact(&mut buf[(v + q) * slice..(v + q) * slice + have])?;
            }
        }
        {
            let mut shards: Vec<(&mut [[u8; 2]], bool)> = buf
                .chunks_mut(slice)
                .enumerate()
                .map(|(i, c)| {
                    let present = i >= v || !missing.contains(&i);
                    (as_elems(c), present)
                })
                .collect();
            rs.reconstruct(&mut shards).map_err(|e| {
                DshzError::RecoveryFailed(format!("RS reconstruct row {j}: {e}"))
            })?;
        }
        for (mi, f, _) in outs.iter_mut() {
            f.seek(SeekFrom::Start(file_off))?;
            f.write_all(&buf[*mi * slice..(*mi + 1) * slice])?;
        }
        if (j & 0xff) == 0 {
            report(&format!("rebuild: slice {}/{}", j + 1, m));
        }
    }
    let mut rebuilt = Vec::new();
    for (mi, f, path) in outs.iter_mut() {
        let mut hb = [0u8; VOLUME_HEADER_SIZE];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut hb)?;
        let h = VolumeHeader::decode(&hb)
            .map_err(|e| DshzError::RecoveryFailed(format!("rebuilt volume {mi}: {e}")))?;
        f.set_len(VOL_PAYLOAD_OFF + h.payload_len)?;
        f.flush()?;
        rebuilt.push((*mi as u32, path.clone()));
    }
    Ok(rebuilt)
}
