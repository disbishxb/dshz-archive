//! Key derivation (Argon2id) and authenticated encryption
//! (XChaCha20-Poly1305).

use crate::consts::{KEY_LEN, NONCE_LEN};
use crate::error::{DshzError, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;

/// Fill `buf` with cryptographically secure random bytes.
pub fn random_fill(buf: &mut [u8]) {
    rand::rngs::OsRng.fill_bytes(buf);
}

/// Generate a fixed-size random array (salt / nonce / uuid).
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    random_fill(&mut a);
    a
}

/// Derive a 32-byte key from a passphrase with Argon2id.
pub fn derive_key(password: &str, salt: &[u8], m_kib: u32, iters: u32, par: u32) -> Result<[u8; KEY_LEN]> {
    let params = Params::new(m_kib, iters, par, Some(KEY_LEN))
        .map_err(|e| DshzError::Invalid(format!("Argon2id params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| DshzError::Invalid(format!("Argon2id: {e}")))?;
    Ok(key)
}

/// Encrypt with XChaCha20-Poly1305 (ciphertext + 16-byte tag appended).
pub fn encrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let n = XNonce::from_slice(nonce);
    cipher
        .encrypt(n, plain)
        .map_err(|_| DshzError::Invalid("encryption failed".into()))
}

/// Decrypt XChaCha20-Poly1305 ciphertext (tag included at the end).
pub fn decrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], ct: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let n = XNonce::from_slice(nonce);
    cipher.decrypt(n, ct).map_err(|_| DshzError::BadPassword)
}
