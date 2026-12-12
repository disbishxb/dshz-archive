//! DSHZ — Deepseek Strata Hang Zip.
//!
//! A portable, multi-volume, encryptable, recoverable archive format.
//! See [`docs/FORMAT.md`](https://github.com/dsh-dev/dshz/blob/main/docs/FORMAT.md)
//! for the full format specification.
//!
//! # Example
//! ```
//! use std::fs;
//! use dshz::{Archive, CreateOptions, create_archive};
//!
//! // create
//! let dir = std::env::temp_dir().join("dshz-doctest");
//! let _ = fs::remove_dir_all(&dir);
//! fs::create_dir_all(dir.join("data")).unwrap();
//! fs::write(dir.join("data/hello.txt"), b"hello").unwrap();
//! let archive = dir.join("bundle.dshz");
//! let opts = CreateOptions::default();
//! create_archive(&[dir.join("data")], &archive, &opts, &mut |_| {})
//!     .expect("create");
//!
//! // open and list
//! let mut ar = Archive::open(&archive, None).expect("open");
//! for e in &ar.entries {
//!     println!("{}", e.path);
//! }
//! ar.extract(&dir.join("out"), None, true, &mut |_| {}).expect("extract");
//! let _ = fs::remove_dir_all(&dir);
//! ```

pub mod compress;
pub mod consts;
pub mod crypto;
pub mod ecc;
pub mod error;
pub mod ffi;
pub mod frame;
pub mod header;
pub mod reader;
pub mod repair;
pub mod volume;
pub mod writer;

pub use consts::*;
pub use error::{DshzError, Result};
pub use header::EntryRecord;
pub use reader::{Archive, TestStats};
pub use repair::repair;
pub use writer::{create_archive, create_archive_stream, CreateOptions, CreateStats};
