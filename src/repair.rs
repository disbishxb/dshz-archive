//! Damage detection and repair: recovery-volume rebuild + recovery-record
//! (ECC) erasure repair.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use xxhash_rust::xxh3::{xxh3_64, Xxh3};

use crate::consts::*;
use crate::ecc;
use crate::error::{DshzError, Result};
use crate::frame::Frame;
use crate::header::{CdData, EntryRecord, Footer, StreamHeader};
use crate::volume::{self, VolumeReader, VolumeSet};

#[derive(Debug, Default)]
pub struct RepairStats {
    pub volumes_rebuilt: u32,
    pub volumes_with_bad_hash: Vec<u32>,
    pub bad_ranges: Vec<(u64, u64)>,
    pub ecc_bytes_fixed: u64,
    pub ecc_used: bool,
}

pub fn repair(path: &Path, report: &mut dyn FnMut(&str)) -> Result<RepairStats> {
    let mut stats = RepairStats::default();
    let mut set = VolumeSet::discover(path)?;
    let declared = set.declared_vol_count().unwrap_or(1) as usize;

    // ---- pass 1: verify volumes, rebuild missing ones from parity ----
    let mut present = vec![false; declared];
    for v in &set.data {
        let idx = v.header.vol_index as usize;
        if !v.header.hash_checked() {
            present[idx] = true;
            continue;
        }
        let h = hash_payload(&v.path, v.payload_off, v.header.payload_len)?;
        present[idx] = h == v.header.payload_xxh3;
        if !present[idx] {
            report(&format!(
                "volume {} payload checksum mismatch",
                v.path.display()
            ));
            stats.volumes_with_bad_hash.push(v.header.vol_index);
        }
    }
    let missing: Vec<u32> = (0..declared as u32)
        .filter(|i| !present[*i as usize])
        .collect();
    if !missing.is_empty() {
        if set.recovery.is_empty() {
            report(&format!(
                "volumes {:?} missing/corrupt and no recovery volumes; trying recovery record",
                missing
            ));
        } else {
            report(&format!(
                "volumes {:?} missing/corrupt; rebuilding from parity",
                missing
            ));
            let rebuilt = volume::rebuild_missing_volumes(&set, &present, report)?;
            stats.volumes_rebuilt += rebuilt.len() as u32;
            for (idx, p) in &rebuilt {
                report(&format!("rebuilt volume {} -> {}", idx + 1, p.display()));
            }
            set = VolumeSet::discover(path)?;
            present = vec![false; declared];
            for v in &set.data {
                let idx = v.header.vol_index as usize;
                if !v.header.hash_checked() {
                    present[idx] = true;
                    continue;
                }
                let h = hash_payload(&v.path, v.payload_off, v.header.payload_len)?;
                present[idx] = h == v.header.payload_xxh3;
                if !present[idx] {
                    report(&format!(
                        "volume {} still damaged after rebuild",
                        v.path.display()
                    ));
                }
            }
            if present.iter().any(|p| !p) {
                return Err(DshzError::RecoveryFailed(
                    "some volumes still damaged after rebuild".into(),
                ));
            }
        }
    }

    // ---- pass 2: scan protected region, repair via recovery record ----
    let mut rr = VolumeReader::open(&set)?;
    let total = rr.len();
    let footer = locate_footer(&mut rr, total);
    let sh_bytes = rr.read_range(0, STREAM_HEADER_SIZE)?;
    let sh = StreamHeader::decode(&sh_bytes).ok();
    let (method_guess, block_guess, ecc_pct) = match &sh {
        Some(s) => (s.method, block_size(s.block_exp), s.recovery_pct),
        None => (METHOD_ZSTD, 64 << 20, 0u8),
    };

    let mut bad: Vec<(u64, u64)> = Vec::new();
    if sh.is_none() {
        bad.push((0, STREAM_HEADER_SIZE as u64));
        report("stream header damaged");
    }

    // cd_end: end of the ECC-protected region (must match build time!)
    let cd_end: Option<u64> = match &footer {
        Ok(f) => {
            let cd_ok = match rr.read_range(f.cd_offset, f.cd_size as usize) {
                Ok(cb) => match CdData::decode(&cb) {
                    Ok(cd) => cd.xxh3 == f.cd_xxh3,
                    Err(_) => false,
                },
                Err(_) => false,
            };
            if !cd_ok {
                bad.push((f.cd_offset, f.cd_offset + f.cd_size));
                report("central directory damaged");
            }
            let (end_found, mut fb) = scan_data_region(
                &mut rr,
                STREAM_HEADER_SIZE as u64,
                f.cd_offset,
                method_guess,
                block_guess,
            )?;
            bad.append(&mut fb);
            if end_found != f.cd_offset {
                report("data section END does not match footer (layout inconsistent)");
                bad.push((end_found.min(f.cd_offset), f.cd_offset));
            }
            Some(f.cd_offset + f.cd_size)
        }
        Err(_) => {
            report("footer damaged; scanning for END frame and central directory");
            let limit = total.saturating_sub(2 * FOOTER_SIZE as u64);
            let (end_found, mut fb) = scan_data_region(
                &mut rr,
                STREAM_HEADER_SIZE as u64,
                limit,
                method_guess,
                block_guess,
            )?;
            bad.append(&mut fb);
            match discover_cd_size(&mut rr, end_found, total) {
                Ok(sz) => {
                    bad.push((end_found, end_found + sz));
                    Some(end_found + sz)
                }
                Err(e) => {
                    report(&format!(
                        "cannot size the central directory ({e}); ECC repair limited to data section"
                    ));
                    None
                }
            }
        }
    };

    let bad = normalize_ranges(bad);
    stats.bad_ranges = bad.clone();
    if bad.is_empty() {
        report("no damage detected in the protected region");
    }

    let has_ecc = footer.as_ref().map(|f| f.has_ecc).unwrap_or(false);
    if has_ecc && !bad.is_empty() {
        let f = footer.as_ref().unwrap();
        let Some(region_end) = cd_end else {
            report("cannot determine protected region end — skipping recovery record");
            return Ok(stats);
        };
        if ecc_pct == 0 {
            report("stream header unreadable — recovery pct unknown, cannot repair");
        } else if f.ecc_size == 0 || f.ecc_offset + f.ecc_size > total {
            report("ECC record offsets invalid");
        } else {
            let ecc_bytes = rr.read_range(f.ecc_offset, f.ecc_size as usize)?;
            if xxh3_64(&ecc_bytes) != f.ecc_xxh3 {
                report("ECC record itself is damaged — cannot repair");
            } else {
                let patches = ecc::repair(
                    &mut rr,
                    region_end,
                    ecc_pct,
                    DEFAULT_ECC_SYMBOL,
                    &ecc_bytes,
                    &bad,
                )?;
                stats.ecc_used = true;
                stats.ecc_bytes_fixed = patches.iter().map(|(_, d)| d.len() as u64).sum();
                for (off, data) in &patches {
                    write_stream_at(&set, *off, data)?;
                    report(&format!(
                        "repaired {} byte(s) at stream offset {}",
                        data.len(),
                        off
                    ));
                }
                for v in &set.data {
                    let h = hash_payload(&v.path, v.payload_off, v.header.payload_len)?;
                    patch_volume_hash(&v.path, h)?;
                }
                report(&format!(
                    "recovery record fixed {} byte(s)",
                    stats.ecc_bytes_fixed
                ));
            }
        }
    } else if !bad.is_empty() {
        report("damage detected but no recovery record available");
    }

    Ok(stats)
}

// ---------- helpers ----------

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

fn frame_sane(f: &Frame, method: u8, block: u64) -> bool {
    let cap = block + block / 8 + 65536;
    let s = f.stored_len as u64;
    let r = f.raw_len as u64;
    if s > cap || r > cap {
        return false;
    }
    if method == METHOD_STORE && s != r {
        return false;
    }
    true
}

/// Walk the data section from `start` to `max_end`, collecting bad ranges.
/// Returns (offset where the END frame's payload ends, bad ranges).
fn scan_data_region(
    rr: &mut VolumeReader,
    start: u64,
    max_end: u64,
    method: u8,
    block: u64,
) -> Result<(u64, Vec<(u64, u64)>)> {
    let mut bad = Vec::new();
    let mut pos = start;
    let mut end_pos = max_end;
    while pos + FRAME_HEADER_SIZE as u64 <= max_end {
        let fh = rr.read_range(pos, FRAME_HEADER_SIZE)?;
        let frame = match Frame::decode_header(&fh) {
            Ok(f) if frame_sane(&f, method, block) => f,
            _ => {
                let end = (pos + 4096).min(max_end);
                bad.push((pos, end));
                pos = end;
                continue;
            }
        };
        let payload_start = pos + FRAME_HEADER_SIZE as u64;
        let payload_end = payload_start + frame.stored_len as u64;
        if payload_end > max_end {
            bad.push((pos, max_end));
            break;
        }
        let payload = rr.read_range(payload_start, frame.stored_len as usize)?;
        if xxh3_64(&payload) != frame.payload_xxh3 {
            bad.push((pos, payload_end));
        }
        if frame.ftype == FRAME_END {
            end_pos = payload_end;
            break;
        }
        pos = payload_end;
    }
    Ok((end_pos, bad))
}

/// Size an unencrypted central directory by parsing it and checking its
/// trailing checksum.
fn discover_cd_size(rr: &mut VolumeReader, cd_offset: u64, total: u64) -> Result<u64> {
    let avail = (total - cd_offset) as usize;
    let buf = rr.read_range(cd_offset, avail.min(256 << 20))?;
    if buf.len() < 20 || &buf[0..8] != MAGIC_CD {
        return Err(DshzError::Corrupt("no central directory magic".into()));
    }
    if buf[8] & 1 != 0 {
        return Err(DshzError::Corrupt(
            "central directory is encrypted — cannot size without password".into(),
        ));
    }
    let mut off = 12usize;
    if buf.len() < off + 4 {
        return Err(DshzError::Corrupt("central directory too short".into()));
    }
    let count = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
    if count > 65535 {
        return Err(DshzError::Corrupt("entry count out of range".into()));
    }
    off += 4;
    for _ in 0..count {
        let (_, used) = EntryRecord::decode(&buf[off..])?;
        off += used;
    }
    if buf.len() < off + 8 {
        return Err(DshzError::Corrupt("central directory checksum missing".into()));
    }
    let h = u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]);
    if xxh3_64(&buf[..off]) != h {
        return Err(DshzError::Corrupt("central directory checksum mismatch".into()));
    }
    Ok((off + 8) as u64)
}

fn normalize_ranges(mut bad: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    bad.sort();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in bad {
        if s >= e {
            continue;
        }
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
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

fn patch_volume_hash(path: &Path, h: u64) -> Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(24))?;
    f.write_all(&h.to_le_bytes())?;
    Ok(())
}

fn write_stream_at(set: &VolumeSet, off: u64, data: &[u8]) -> Result<()> {
    let mut cur = off;
    let mut left = data;
    for v in &set.data {
        let start = v.stream_off;
        let end = start + v.header.payload_len;
        if cur < end && start < cur + left.len() as u64 {
            let local = cur.saturating_sub(start);
            let take = ((end - cur).min(left.len() as u64)) as usize;
            let mut f = OpenOptions::new().write(true).open(&v.path)?;
            f.seek(SeekFrom::Start(v.payload_off + local))?;
            f.write_all(&left[..take])?;
            cur += take as u64;
            left = &left[take..];
            if left.is_empty() {
                break;
            }
        }
    }
    if !left.is_empty() {
        return Err(DshzError::Corrupt("patch out of range".into()));
    }
    Ok(())
}
