//! Reed–Solomon recovery record (RAR-style `-rr`).
//!
//! Protects the stream region `[0, cd_offset + cd_size)` — the archive bytes
//! as stored on disk. Layout: symbols of `symbol` bytes (default 64 KiB),
//! rows of `k` data symbols + `p = 255 - k` parity symbols over GF(2^16),
//! with `k = floor(255 / (1 + pct/100))`.

use crate::error::{DshzError, Result};
use reed_solomon_erasure::galois_16::ReedSolomon;
use std::io::{Read, Seek, SeekFrom};

/// View an even-length byte buffer as GF(2^16) elements (`[u8; 2]`).
/// Sound: `[u8; 2]` has size 2 and alignment 1.
pub(crate) fn as_elems(bytes: &mut [u8]) -> &mut [[u8; 2]] {
    debug_assert_eq!(bytes.len() % 2, 0);
    unsafe {
        std::slice::from_raw_parts_mut(bytes.as_mut_ptr() as *mut [u8; 2], bytes.len() / 2)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EccLayout {
    pub k: usize,
    pub p: usize,
    pub data_symbols: usize,
    pub rows: usize,
    pub symbol: usize,
}

impl EccLayout {
    /// Total parity size in bytes.
    pub fn ecc_size(&self) -> usize {
        self.rows * self.p * self.symbol
    }
}

pub fn layout(region_len: u64, pct: u8, symbol: usize) -> Result<EccLayout> {
    if pct == 0 || pct > crate::consts::MAX_RECOVERY_PCT {
        return Err(DshzError::Invalid(format!("bad recovery pct {pct}")));
    }
    if symbol == 0 || symbol % 2 != 0 {
        return Err(DshzError::Invalid(format!("bad symbol size {symbol}")));
    }
    let k = ((255.0 / (1.0 + pct as f64 / 100.0)).floor() as usize).clamp(1, 254);
    let p = 255 - k;
    let data_symbols = ((region_len as usize).div_ceil(symbol)).max(1);
    let rows = data_symbols.div_ceil(k);
    Ok(EccLayout {
        k,
        p,
        data_symbols,
        rows,
        symbol,
    })
}

/// Compute ECC parity for `region_len` bytes read sequentially from `region`.
pub fn build<R: Read + Seek>(
    region: &mut R,
    region_len: u64,
    pct: u8,
    symbol: usize,
) -> Result<(Vec<u8>, EccLayout)> {
    let lay = layout(region_len, pct, symbol)?;
    let rs = ReedSolomon::new(lay.k, lay.p)
        .map_err(|e| DshzError::Invalid(format!("RS init: {e}")))?;
    let mut parity = vec![0u8; lay.ecc_size()];
    let mut buf = vec![0u8; (lay.k + lay.p) * symbol];
    for r in 0..lay.rows {
        buf.fill(0);
        let start = (r * lay.k * symbol) as u64;
        let to_read = region_len
            .saturating_sub(start)
            .min((lay.k * symbol) as u64) as usize;
        if to_read > 0 {
            region.seek(SeekFrom::Start(start))?;
            region.read_exact(&mut buf[..to_read])?;
        }
        {
            let mut shards: Vec<&mut [[u8; 2]]> = buf.chunks_mut(symbol).map(as_elems).collect();
            rs.encode(&mut shards)
                .map_err(|e| DshzError::Invalid(format!("RS encode: {e}")))?;
        }
        let base = r * lay.p * symbol;
        for q in 0..lay.p {
            let src = &buf[(lay.k + q) * symbol..(lay.k + q + 1) * symbol];
            parity[base + q * symbol..base + (q + 1) * symbol].copy_from_slice(src);
        }
    }
    Ok((parity, lay))
}

/// Erasure-repair a region using its ECC parity bytes.
/// `bad` must be sorted, non-overlapping `[start, end)` ranges.
/// Returns `(offset, bytes)` patches to write back.
pub fn repair<R: Read + Seek>(
    region: &mut R,
    region_len: u64,
    pct: u8,
    symbol: usize,
    ecc: &[u8],
    bad: &[(u64, u64)],
) -> Result<Vec<(u64, Vec<u8>)>> {
    let lay = layout(region_len, pct, symbol)?;
    if ecc.len() < lay.ecc_size() {
        return Err(DshzError::RecoveryFailed("ECC record too short".into()));
    }
    let rs = ReedSolomon::new(lay.k, lay.p)
        .map_err(|e| DshzError::RecoveryFailed(format!("RS init: {e}")))?;
    let mut patches = Vec::new();
    let mut buf = vec![0u8; (lay.k + lay.p) * symbol];
    for r in 0..lay.rows {
        let row_start = (r * lay.k * symbol) as u64;
        if row_start >= region_len {
            break;
        }
        let row_len = (region_len - row_start).min((lay.k * symbol) as u64) as usize;
        let mut bad_shards: Vec<usize> = Vec::new();
        for s in 0..lay.k {
            let ss = row_start + (s * symbol) as u64;
            let se = ss + symbol as u64;
            if bad.iter().any(|&(b0, b1)| ss < b1 && se > b0) {
                bad_shards.push(s);
            }
        }
        if bad_shards.is_empty() {
            continue;
        }
        if bad_shards.len() > lay.p {
            return Err(DshzError::RecoveryFailed(format!(
                "row {}: {} bad symbols, only {} parity",
                r,
                bad_shards.len(),
                lay.p
            )));
        }
        buf.fill(0);
        region
            .seek(SeekFrom::Start(row_start))
            .map_err(|e| DshzError::RecoveryFailed(format!("seek for repair: {e}")))?;
        region
            .read_exact(&mut buf[..row_len])
            .map_err(|e| DshzError::RecoveryFailed(format!("read for repair: {e}")))?;
        let ecc_base = r * lay.p * symbol;
        for q in 0..lay.p {
            buf[(lay.k + q) * symbol..(lay.k + q + 1) * symbol]
                .copy_from_slice(&ecc[ecc_base + q * symbol..ecc_base + (q + 1) * symbol]);
        }
        {
            let mut shards: Vec<(&mut [[u8; 2]], bool)> = buf
                .chunks_mut(symbol)
                .enumerate()
                .map(|(i, c)| {
                    let present = i >= lay.k || !bad_shards.contains(&i);
                    (as_elems(c), present)
                })
                .collect();
            rs.reconstruct(&mut shards)
                .map_err(|e| DshzError::RecoveryFailed(format!("RS reconstruct row {r}: {e}")))?;
        }
        for &s in &bad_shards {
            let off = row_start + (s * symbol) as u64;
            let end = (off + symbol as u64).min(region_len);
            patches.push((off, buf[s * symbol..s * symbol + (end - off) as usize].to_vec()));
        }
    }
    Ok(patches)
}
