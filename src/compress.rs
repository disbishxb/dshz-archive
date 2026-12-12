//! Chunk compression via zstd (or raw store).

use crate::consts::{METHOD_STORE, METHOD_ZSTD};
use crate::error::{DshzError, Result};

/// Compress one chunk (≤ block size) according to the archive method.
pub fn compress_chunk(method: u8, level: i32, data: &[u8]) -> Result<Vec<u8>> {
    match method {
        METHOD_STORE => Ok(data.to_vec()),
        METHOD_ZSTD => Ok(zstd::bulk::compress(data, level)?),
        m => Err(DshzError::Unsupported(format!("method {m}"))),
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
