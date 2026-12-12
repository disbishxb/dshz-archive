//! Archive creation.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::compress;
use crate::consts::*;
use crate::crypto;
use crate::ecc;
use crate::error::{DshzError, Result};
use crate::frame::Frame;
use crate::header::{CdData, EntryRecord, Footer, StreamHeader, VolumeHeader};
use crate::volume::{self, SegReader, VolumeWriter};
use xxhash_rust::xxh3::xxh3_64;

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub method: u8,
    pub level: u8,
    pub password: Option<String>,
    pub encrypt_names: bool,
    pub volume_size: u64,
    pub recovery_pct: u8,
    pub recovery_vols: u8,
    pub stream: bool,
    pub block_exp: u8,
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions {
            method: METHOD_ZSTD,
            level: DEFAULT_LEVEL,
            password: None,
            encrypt_names: true,
            volume_size: 0,
            recovery_pct: 0,
            recovery_vols: 0,
            stream: false,
            block_exp: DEFAULT_BLOCK_EXP,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CreateStats {
    pub archive_path: PathBuf,
    pub volume_paths: Vec<PathBuf>,
    pub recovery_paths: Vec<PathBuf>,
    pub entries: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub raw_size: u64,
    pub stored_size: u64,
    pub ecc_size: u64,
}

fn entry_mtime(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn entry_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode()
}
#[cfg(not(unix))]
fn entry_mode(_meta: &fs::Metadata) -> u32 {
    0
}

fn validate(opts: &CreateOptions) -> Result<()> {
    if opts.method != METHOD_STORE && opts.method != METHOD_ZSTD {
        return Err(DshzError::Invalid(format!("bad method {}", opts.method)));
    }
    if opts.method == METHOD_ZSTD && !(1..=22).contains(&opts.level) {
        return Err(DshzError::Invalid(format!("bad zstd level {}", opts.level)));
    }
    if opts.recovery_pct > MAX_RECOVERY_PCT {
        return Err(DshzError::Invalid(format!("bad recovery pct {}", opts.recovery_pct)));
    }
    if opts.block_exp > 6 {
        return Err(DshzError::Invalid("block size max 64 MiB".into()));
    }
    if opts.volume_size > 0 && opts.volume_size < block_size(opts.block_exp) + 65536 {
        return Err(DshzError::Invalid(
            "volume size too small for the chosen block size".into(),
        ));
    }
    Ok(())
}

/// Collect inputs into (record, fs path) pairs, sorted by archive path.
fn collect_inputs(inputs: &[PathBuf]) -> Result<Vec<(EntryRecord, PathBuf)>> {
    let mut out = Vec::new();
    for input in inputs {
        let root = if input.as_os_str() == "." {
            String::new()
        } else {
            input
                .file_name()
                .ok_or_else(|| DshzError::Invalid(format!("bad input {}", input.display())))?
                .to_string_lossy()
                .into_owned()
        };
        walk(input, &root, &mut out)?;
    }
    out.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    Ok(out)
}

fn walk(p: &Path, rel: &str, out: &mut Vec<(EntryRecord, PathBuf)>) -> Result<()> {
    let meta = fs::symlink_metadata(p)?;
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(p) {
            out.push((
                EntryRecord {
                    path: rel.to_string(),
                    flags: ENTRY_SYMLINK,
                    mode: 0o777,
                    mtime: entry_mtime(&meta),
                    data_offset: 0,
                    stored_size: 0,
                    raw_size: 0,
                    method: METHOD_STORE,
                    level: 0,
                    link_target: Some(target.to_string_lossy().into_owned()),
                },
                p.to_path_buf(),
            ));
            return Ok(());
        }
        // fall through to regular-file handling if read_link failed
    }
    if meta.is_dir() {
        if !rel.is_empty() {
            out.push((
                EntryRecord {
                    path: rel.to_string(),
                    flags: ENTRY_DIR,
                    mode: entry_mode(&meta),
                    mtime: entry_mtime(&meta),
                    data_offset: 0,
                    stored_size: 0,
                    raw_size: 0,
                    method: METHOD_STORE,
                    level: 0,
                    link_target: None,
                },
                p.to_path_buf(),
            ));
        }
        for e in fs::read_dir(p)? {
            let e = e?;
            let child = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            walk(&child, &child_rel, out)?;
        }
        return Ok(());
    }
    if meta.is_file() {
        out.push((
            EntryRecord {
                path: rel.to_string(),
                flags: 0,
                mode: entry_mode(&meta),
                mtime: entry_mtime(&meta),
                data_offset: 0,
                stored_size: 0,
                raw_size: meta.len(),
                method: METHOD_STORE,
                level: 0,
                link_target: None,
            },
            p.to_path_buf(),
        ));
    }
    Ok(())
}

enum SinkKind<'a> {
    File(PathBuf),
    Stream(Box<dyn Write + 'a>),
}

/// Create an archive as file(s) on disk.
pub fn create_archive(
    inputs: &[PathBuf],
    archive: &Path,
    opts: &CreateOptions,
    report: &mut dyn FnMut(&str),
) -> Result<CreateStats> {
    create_core(inputs, SinkKind::File(archive.to_path_buf()), opts, report)
}

/// Create a stream-mode archive on a non-seekable writer (stdout pipe).
pub fn create_archive_stream(
    w: &mut dyn Write,
    inputs: &[PathBuf],
    opts: &CreateOptions,
    report: &mut dyn FnMut(&str),
) -> Result<CreateStats> {
    let mut opts = opts.clone();
    opts.stream = true;
    create_core(inputs, SinkKind::Stream(Box::new(w)), &opts, report)
}

fn create_core(
    inputs: &[PathBuf],
    sink_kind: SinkKind<'_>,
    opts: &CreateOptions,
    report: &mut dyn FnMut(&str),
) -> Result<CreateStats> {
    validate(opts)?;
    let is_stream_sink = matches!(sink_kind, SinkKind::Stream(_));
    if is_stream_sink && (opts.volume_size > 0 || opts.recovery_pct > 0 || opts.recovery_vols > 0) {
        return Err(DshzError::Invalid(
            "stdout stream mode does not support volumes / recovery".into(),
        ));
    }
    if opts.stream && opts.recovery_pct > 0 {
        return Err(DshzError::Invalid(
            "stream mode does not support recovery records".into(),
        ));
    }

    let uuid: [u8; 16] = crypto::random_array();
    let archive_path = match &sink_kind {
        SinkKind::File(p) => Some(p.clone()),
        SinkKind::Stream(_) => None,
    };
    let mut vw = match sink_kind {
        SinkKind::File(p) => VolumeWriter::new_file(&p, opts.volume_size, uuid)?,
        SinkKind::Stream(w) => VolumeWriter::new_stream(w, uuid),
    };

    let salt: [u8; SALT_LEN] = if opts.password.is_some() {
        crypto::random_array()
    } else {
        [0u8; SALT_LEN]
    };
    let key = match opts.password.as_deref() {
        Some(pw) => Some(crypto::derive_key(
            pw,
            &salt,
            DEFAULT_KDF_M_KIB,
            DEFAULT_KDF_ITERS,
            DEFAULT_KDF_PAR,
        )?),
        None => None,
    };

    let mut records = collect_inputs(inputs)?;
    let names_enc = opts.encrypt_names && key.is_some();
    let mut flags = 0u16;
    if names_enc {
        flags |= FLAG_NAMES_ENCRYPTED;
    }
    if opts.recovery_pct > 0 {
        flags |= FLAG_HAS_ECC;
    }
    if opts.stream {
        flags |= FLAG_STREAM_MODE;
    }

    let sh = StreamHeader {
        flags,
        method: opts.method,
        level: opts.level,
        kdf: if key.is_some() { KDF_ARGON2ID } else { KDF_NONE },
        block_exp: opts.block_exp,
        payload_len: 0,
        archive_uuid: uuid,
        salt,
        kdf_m_kib: DEFAULT_KDF_M_KIB,
        kdf_iters: DEFAULT_KDF_ITERS,
        kdf_par: DEFAULT_KDF_PAR,
        recovery_pct: opts.recovery_pct,
        recovery_vols: opts.recovery_vols,
    };
    vw.write_all(&sh.encode())?;

    let block = block_size(opts.block_exp);
    let mut raw_total = 0u64;
    let mut stored_total = 0u64;
    let mut stats = CreateStats {
        archive_path: PathBuf::new(),
        volume_paths: Vec::new(),
        recovery_paths: Vec::new(),
        entries: records.len(),
        dirs: 0,
        symlinks: 0,
        raw_size: 0,
        stored_size: 0,
        ecc_size: 0,
    };

    for (rec, fs_path) in records.iter_mut() {
        if rec.is_dir() {
            stats.dirs += 1;
            continue;
        }
        if rec.is_symlink() {
            stats.symlinks += 1;
            continue;
        }
        rec.method = opts.method;
        rec.level = opts.level;
        rec.data_offset = vw.stream_len;
        let mut stored = 0u64;
        let mut f = File::open(fs_path)?;
        let mut chunk = vec![0u8; block as usize];
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            let data = &chunk[..n];
            let compressed = compress::compress_chunk(opts.method, opts.level as i32, data)?;
            let nonce: [u8; NONCE_LEN] = if key.is_some() {
                crypto::random_array()
            } else {
                [0u8; NONCE_LEN]
            };
            let payload = match &key {
                Some(k) => crypto::encrypt(k, &nonce, &compressed)?,
                None => compressed,
            };
            let frame = Frame::data(payload, n as u32, key.is_some(), nonce);
            vw.write_all(&frame.encode_header())?;
            vw.write_all(&frame.payload)?;
            stored += frame.stored_len as u64;
        }
        rec.stored_size = stored;
        raw_total += rec.raw_size;
        stored_total += stored;
        report(&format!("added {} ({} bytes)", rec.path, rec.raw_size));
    }

    let end_frame = Frame::end();
    vw.write_all(&end_frame.encode_header())?;

    let entries: Vec<EntryRecord> = records.iter().map(|(r, _)| r.clone()).collect();
    let cd_offset = vw.stream_len;
    let cd = match &key {
        Some(k) if names_enc => CdData::encrypted(&entries, k)?,
        _ => CdData::plain(&entries)?,
    };
    let cd_size = cd.bytes.len() as u64;
    let cd_xxh3 = cd.xxh3;
    vw.write_all(&cd.bytes)?;
    let cd_end = vw.stream_len;

    // Recovery record (ECC)
    let mut ecc_size = 0u64;
    let mut ecc_xxh3 = 0u64;
    if opts.recovery_pct > 0 {
        report(&format!("building recovery record ({}%)…", opts.recovery_pct));
        let segs = vw.segments();
        let mut rr = SegReader::new(segs);
        let (parity, lay) = ecc::build(&mut rr, cd_end, opts.recovery_pct, DEFAULT_ECC_SYMBOL)?;
        ecc_size = parity.len() as u64;
        ecc_xxh3 = xxh3_64(&parity);
        vw.write_all(&parity)?;
        report(&format!(
            "recovery record: {} bytes ({} data + {} parity symbols per row)",
            parity.len(),
            lay.k,
            lay.p
        ));
    }

    let footer = Footer {
        names_encrypted: names_enc,
        cd_offset,
        cd_size,
        cd_xxh3,
        archive_uuid: uuid,
        has_ecc: opts.recovery_pct > 0,
        ecc_offset: if opts.recovery_pct > 0 { cd_end } else { 0 },
        ecc_size,
        ecc_xxh3,
        payload_len: vw.stream_len + 2 * FOOTER_SIZE as u64,
    };
    let fb = footer.encode();
    vw.write_all(&fb)?;
    vw.write_all(&fb)?;

    stats.raw_size = raw_total;
    stats.stored_size = stored_total;
    stats.ecc_size = ecc_size;
    stats.volume_paths = vw.finish()?;

    if opts.recovery_vols > 0 && vw_file_count(&stats) > 0 {
        report(&format!(
            "building {} recovery volume(s)…",
            opts.recovery_vols
        ));
        let mut headers = Vec::new();
        for p in &stats.volume_paths {
            let mut f = File::open(p)?;
            let mut hb = [0u8; VOLUME_HEADER_SIZE];
            f.read_exact(&mut hb)?;
            headers.push((p.clone(), VolumeHeader::decode(&hb)?));
        }
        stats.recovery_paths = volume::build_recovery_volumes(
            &headers,
            opts.recovery_vols as u32,
            DEFAULT_ECC_SYMBOL,
            uuid,
            report,
        )?;
    }

    if let Some(p) = archive_path {
        stats.archive_path = p;
    }
    Ok(stats)
}

fn vw_file_count(stats: &CreateStats) -> usize {
    stats.volume_paths.len()
}
