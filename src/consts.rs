//! Format constants: magic values, sizes, flags, limits, defaults.
//! All values match docs/FORMAT.md.

// --- Magics (8 bytes each) ---
pub const MAGIC_VOLUME: &[u8; 8] = b"DSHZVOL1";
pub const MAGIC_RECOVERY: &[u8; 8] = b"DSHZREV1";
pub const MAGIC_STREAM: &[u8; 8] = b"DSHZARC1";
pub const MAGIC_CD: &[u8; 8] = b"DSHZCDR1";
pub const MAGIC_FOOTER: &[u8; 8] = b"DSHZFOT1";
pub const MAGIC_END: &[u8; 8] = b"DSHZEND1";

pub const FORMAT_VERSION: u16 = 1;

// --- Fixed structure sizes ---
pub const VOLUME_HEADER_SIZE: usize = 64;
pub const RECOVERY_HEADER_SIZE: usize = 64;
pub const STREAM_HEADER_SIZE: usize = 128;
pub const FRAME_HEADER_SIZE: usize = 48;
pub const FOOTER_SIZE: usize = 106;

// --- Frame types ---
pub const FRAME_DATA: u8 = 1;
pub const FRAME_END: u8 = 2;
pub const FRAME_PAD: u8 = 3;

// --- Stream header flags ---
pub const FLAG_NAMES_ENCRYPTED: u16 = 0b0001;
pub const FLAG_HAS_ECC: u16 = 0b0010;
pub const FLAG_STREAM_MODE: u16 = 0b0100;

// --- Entry flags ---
pub const ENTRY_DIR: u16 = 0b0001;
pub const ENTRY_SYMLINK: u16 = 0b0010;

// --- Methods ---
pub const METHOD_STORE: u8 = 0;
pub const METHOD_ZSTD: u8 = 1;

// --- KDF ---
pub const KDF_NONE: u8 = 0;
pub const KDF_ARGON2ID: u8 = 1;

// --- Defaults ---
pub const DEFAULT_LEVEL: u8 = 12;
pub const DEFAULT_BLOCK_EXP: u8 = 2; // 1 MiB << 2 = 4 MiB
pub const DEFAULT_KDF_M_KIB: u32 = 65536; // 64 MiB
pub const DEFAULT_KDF_ITERS: u32 = 3;
pub const DEFAULT_KDF_PAR: u32 = 1;
pub const DEFAULT_ECC_SYMBOL: usize = 512 * 1024; // 512 KiB
pub const DEFAULT_RECOVERY_PCT: u8 = 4;
pub const MAX_RECOVERY_PCT: u8 = 100;

// --- Limits ---
pub const MAX_VOLUMES: u32 = 65535;
pub const MAX_PATH_LEN: usize = 65535;

// --- Crypto sizes ---
pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Block (frame chunk) size in bytes for a given exponent.
pub fn block_size(exp: u8) -> u64 {
    1u64 << 20 << exp as u64
}
