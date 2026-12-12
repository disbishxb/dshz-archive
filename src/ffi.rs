//! C FFI layer for embedding DSHZ into Android apps (JNI), Windows apps
//! (C/C++/C#) and other languages.
//!
//! All functions return 0 on success and -1 on error; the error message can
//! be read with [`dshz_last_error`]. Panics never cross the FFI boundary.
//!
//! See `include/dshz.h` for the C declarations.

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::PathBuf;
use std::ptr;

use crate::error::Result;
use crate::repair::repair;
use crate::writer::{create_archive, CreateOptions};
use crate::Archive;

/// dshz version, e.g. `0x00010000` for 1.0.0.
pub const DSHZ_FFI_VERSION: u32 = 0x00010000;

thread_local! {
    static LAST_ERROR: RefCell<Vec<u8>> = RefCell::new(Vec::new());
}

fn set_err(msg: &str) {
    LAST_ERROR.with(|s| *s.borrow_mut() = msg.as_bytes().to_vec());
}

fn clear_err() {
    LAST_ERROR.with(|s| s.borrow_mut().clear());
}

/// Options for `dshz_create`. All-zero = defaults (zstd-12, 4 MiB blocks,
/// single volume, no recovery, no encryption).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DshzOptions {
    /// 0 = store, 1 = zstd
    pub method: u8,
    /// zstd level 1..22
    pub level: u8,
    /// block size = 1 MiB << exp (0..6); 0xff = default (4 MiB)
    pub block_exp: u8,
    /// archive password, pointer to UTF-8; null = no encryption
    pub password: *const c_char,
    /// encrypt file names in the central directory (0/1)
    pub encrypt_names: u8,
    /// volume size in bytes; 0 = single volume
    pub volume_size: u64,
    /// recovery record percentage 1..100; 0 = none
    pub recovery_pct: u8,
    /// recovery volume count 0..255
    pub recovery_vols: u8,
    /// stream mode (0/1)
    pub stream: u8,
    pub _reserved: [u8; 2],
}

/// Progress callback: `(user, message)`.
pub type DshzProgressCb =
    Option<unsafe extern "C" fn(user: *mut c_void, message: *const c_char)>;

/// Listing callback: one call per entry.
/// flags: bit0 = directory, bit1 = symlink.
pub type DshzListCb = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        path: *const c_char,
        raw_size: u64,
        stored_size: u64,
        flags: u32,
        method: u8,
        mtime: u64,
    ),
>;

fn cstr<'a>(p: *const c_char, what: &str) -> Result<&'a str> {
    if p.is_null() {
        return Err(crate::error::DshzError::Invalid(format!("null argument: {what}")));
    }
    let s = unsafe { CStr::from_ptr(p) };
    Ok(s.to_str()
        .map_err(|_| crate::error::DshzError::Invalid(format!("{what} not UTF-8")))?
        .to_owned()
        .leak()) // leak is safe enough for FFI helpers and keeps the lifetime simple
}

/// Copy the last error message into `buf` (NUL-terminated, at most `cap`
/// bytes). Returns the number of bytes written including the NUL, 0 if there
/// is no pending error.
///
/// # Safety
/// `buf` must be valid for writes of `cap` bytes, or null with cap = 0.
#[no_mangle]
pub unsafe extern "C" fn dshz_last_error(buf: *mut c_char, cap: usize) -> usize {
    if cap == 0 || buf.is_null() {
        return 0;
    }
    LAST_ERROR.with(|s| {
        let e = s.borrow();
        if e.is_empty() {
            return 0;
        }
        let n = e.len().min(cap - 1);
        ptr::copy_nonoverlapping(e.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
        n + 1
    })
}

#[no_mangle]
pub extern "C" fn dshz_version() -> u32 {
    DSHZ_FFI_VERSION
}

fn report_cb(cb: DshzProgressCb, user: *mut c_void, msg: &str) {
    if let Some(f) = cb {
        if let Ok(c) = CString::new(msg) {
            unsafe { f(user, c.as_ptr()) };
        }
    }
}

fn guard<F: FnOnce() -> Result<()> + std::panic::UnwindSafe>(f: F) -> c_int {
    match std::panic::catch_unwind(f) {
        Ok(Ok(())) => {
            clear_err();
            0
        }
        Ok(Err(e)) => {
            set_err(&e.to_string());
            -1
        }
        Err(_) => {
            set_err("internal panic (see dshz docs)");
            -1
        }
    }
}

/// Create an archive from the given file/directory paths.
/// Returns 0 on success.
///
/// # Safety
/// `archive` (UTF-8, NUL-terminated), `paths` (array of `n_paths` NUL-terminated
/// UTF-8 strings) and `opts` (may be null = defaults) must be valid for the
/// duration of the call. `cb`/`user` are optional.
#[no_mangle]
pub unsafe extern "C" fn dshz_create(
    archive: *const c_char,
    paths: *const *const c_char,
    n_paths: usize,
    opts: *const DshzOptions,
    cb: DshzProgressCb,
    user: *mut c_void,
) -> c_int {
    let archive = match cstr(archive, "archive") {
        Ok(s) => s.to_string(),
        Err(e) => return fail(&e),
    };
    let mut inputs: Vec<PathBuf> = Vec::with_capacity(n_paths);
    for i in 0..n_paths {
        let p = *paths.add(i);
        match cstr(p, "paths[i]") {
            Ok(s) => inputs.push(PathBuf::from(s)),
            Err(e) => return fail(&e),
        }
    }
    let opts = if opts.is_null() {
        DshzOptions::default()
    } else {
        *opts
    };
    let password = if opts.password.is_null() {
        None
    } else {
        match cstr(opts.password, "opts.password") {
            Ok(s) => Some(s.to_string()),
            Err(e) => return fail(&e),
        }
    };
    let block_exp = if opts.block_exp == 0xff {
        crate::DEFAULT_BLOCK_EXP
    } else {
        opts.block_exp
    };
    let co = CreateOptions {
        method: opts.method,
        level: opts.level,
        password,
        encrypt_names: opts.encrypt_names != 0,
        volume_size: opts.volume_size,
        recovery_pct: opts.recovery_pct,
        recovery_vols: opts.recovery_vols,
        stream: opts.stream != 0,
        block_exp,
    };
    let mut rep = |m: &str| report_cb(cb, user, m);
    guard(move || {
        create_archive(&inputs, std::path::Path::new(&archive), &co, &mut rep)?;
        Ok(())
    })
}

fn fail(e: &crate::DshzError) -> c_int {
    set_err(&e.to_string());
    -1
}

fn open_archive<'a>(
    archive: *const c_char,
    password: *const c_char,
) -> std::result::Result<(Archive, Option<String>), c_int> {
    let arch = match cstr(archive, "archive") {
        Ok(s) => s.to_string(),
        Err(e) => return Err(fail(&e)),
    };
    let pw = if password.is_null() {
        None
    } else {
        match cstr(password, "password") {
            Ok(s) => Some(s.to_string()),
            Err(e) => return Err(fail(&e)),
        }
    };
    match Archive::open(std::path::Path::new(&arch), pw.as_deref()) {
        Ok(a) => Ok((a, pw)),
        Err(e) => Err(fail(&e)),
    }
}

/// Extract an archive into `dest` (null = current directory).
/// Returns 0 on success.
///
/// # Safety
/// `archive`, `dest` and `password` (all may be null where noted) must be
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dshz_extract(
    archive: *const c_char,
    dest: *const c_char,
    password: *const c_char,
    restore_meta: c_int,
    cb: DshzProgressCb,
    user: *mut c_void,
) -> c_int {
    let (mut ar, _pw) = match open_archive(archive, password) {
        Ok(x) => x,
        Err(code) => return code,
    };
    let dest = if dest.is_null() {
        PathBuf::from(".")
    } else {
        match cstr(dest, "dest") {
            Ok(s) => PathBuf::from(s),
            Err(e) => return fail(&e),
        }
    };
    let mut rep = |m: &str| report_cb(cb, user, m);
    guard(move || {
        ar.extract(&dest, None, restore_meta != 0, &mut rep)?;
        Ok(())
    })
}

/// List archive entries via `cb`. Returns 0 on success (also when the archive
/// has zero entries); -1 with an error message if a password is required.
///
/// # Safety
/// `archive` / `password` must be valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dshz_list(
    archive: *const c_char,
    password: *const c_char,
    cb: DshzListCb,
    user: *mut c_void,
) -> c_int {
    let (ar, _pw) = match open_archive(archive, password) {
        Ok(x) => x,
        Err(code) => return code,
    };
    if ar.cd_locked {
        return fail(&crate::DshzError::PasswordRequired);
    }
    if let Some(f) = cb {
        for e in &ar.entries {
            let cpath = match CString::new(e.path.as_bytes()) {
                Ok(c) => c,
                Err(_) => continue,
            };
            unsafe {
                f(
                    user,
                    cpath.as_ptr(),
                    e.raw_size,
                    e.stored_size,
                    e.flags as u32,
                    e.method,
                    e.mtime,
                );
            }
        }
    }
    clear_err();
    0
}

/// Verify archive integrity (volume checksums, frames, decompression).
/// Returns 0 if everything is intact, -1 otherwise.
///
/// # Safety
/// `archive` / `password` must be valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dshz_test(
    archive: *const c_char,
    password: *const c_char,
    cb: DshzProgressCb,
    user: *mut c_void,
) -> c_int {
    let (mut ar, _pw) = match open_archive(archive, password) {
        Ok(x) => x,
        Err(code) => return code,
    };
    let mut rep = |m: &str| report_cb(cb, user, m);
    guard(move || {
        let stats = ar.test(&mut rep)?;
        if !stats.bad_volumes.is_empty() {
            return Err(crate::DshzError::Corrupt(format!(
                "bad volumes: {:?}",
                stats.bad_volumes
            )));
        }
        Ok(())
    })
}

/// Repair a damaged archive in place, using recovery volumes and/or the
/// recovery record when present. Returns 0 on success.
///
/// # Safety
/// `archive` must be valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dshz_repair(
    archive: *const c_char,
    cb: DshzProgressCb,
    user: *mut c_void,
) -> c_int {
    let arch = match cstr(archive, "archive") {
        Ok(s) => s.to_string(),
        Err(e) => return fail(&e),
    };
    let mut rep = |m: &str| report_cb(cb, user, m);
    guard(move || {
        repair(std::path::Path::new(&arch), &mut rep)?;
        Ok(())
    })
}
