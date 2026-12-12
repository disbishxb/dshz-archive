//! Error types for the DSHZ archive library.

use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DshzError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid parameter: {0}")]
    Invalid(String),

    #[error("a password is required but none was provided")]
    PasswordRequired,

    #[error("wrong password or corrupt ciphertext")]
    BadPassword,

    #[error("unsupported feature: {0}")]
    Unsupported(String),

    #[error("corrupt archive: {0}")]
    Corrupt(String),

    #[error("recovery failed: {0}")]
    RecoveryFailed(String),
}

pub type Result<T> = std::result::Result<T, DshzError>;
