//! Chunk compression via zstd (or raw store).

use crate::consts::{METHOD_STORE, METHOD_ZSTD};
use crate::error::{DshzError, Result};

/// Compress one chunk (≤ block size) according to the archive method.
pub fn compress_chunk(method: u8, level: i32, data: &[u8]) -> Result<Vec<u8>> {
    match method {
        METHOD_STORE => Ok(data.to_vec()),
        METHOD_ZSTD => compress_zstd(level, data),
        m => Err(DshzError::Unsupported(format!("method {m}"))),
    }
}

fn compress_zstd(level: i32, data: &[u8]) -> Result<Vec<u8>> {
    if level >= 19 {
        // zstd CLI enables long-distance matching at high levels; do the same
        // so large chunks can deduplicate across their whole window.
        let mut c = zstd::bulk::Compressor::new(level)?;
        c.set_parameter(zstd::zstd_safe::CParameter::EnableLongDistanceMatching(true))?;
        c.set_parameter(zstd::zstd_safe::CParameter::WindowLog(27))?;
        Ok(c.compress(data)?)
    } else {
        Ok(zstd::bulk::compress(data, level)?)
    }
}

/// Decompress one chunk; `raw_len` is the expected uncompressed size.
pub fn decompress_chunk(method: u8, data: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    match method {
        METHOD_STORE => {
            if data.len() != raw_len {
                return Err(DshzError::Corrupt(format!(
                    "stored chunk size {} != expected {}",
                    data.len(),
                    raw_len
                )));
            }
            Ok(data.to_vec())
        }
        METHOD_ZSTD => {
            let out = zstd::bulk::decompress(data, raw_len)?;
            if out.len() != raw_len {
                return Err(DshzError::Corrupt(format!(
                    "decompressed chunk size {} != expected {}",
                    out.len(),
                    raw_len
                )));
            }
            Ok(out)
        }
        m => Err(DshzError::Unsupported(format!("method {m}"))),
    }
}
