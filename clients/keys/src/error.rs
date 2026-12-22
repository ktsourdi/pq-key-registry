//! Errors returned by key derivation, key-tree construction and key files.

use solana_pq_key_registry_interface::scheme::SchemeId;

#[derive(Debug)]
pub enum Error {
    /// The key set specification is invalid.
    InvalidKeySet(String),
    /// Backend-specific failure.
    Backend(String),
    /// A derived key failed the sign/verify round trip.
    SelfCheckFailed(SchemeId),
    /// An imported key is inconsistent with the key set or the wallet.
    InconsistentImportedKey(String),
    /// A key file is malformed or inconsistent.
    InvalidKeyFile(String),
    /// The backend does not reproduce a known answer.
    KnownAnswer(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidKeySet(e) => write!(f, "invalid key set: {e}"),
            Error::Backend(e) => write!(f, "backend error: {e}"),
            Error::SelfCheckFailed(scheme) => {
                write!(f, "self-check failed for the {} key", scheme.name())
            }
            Error::InconsistentImportedKey(e) => write!(f, "imported key: {e}"),
            Error::InvalidKeyFile(e) => write!(f, "invalid key file: {e}"),
            Error::KnownAnswer(e) => write!(f, "known-answer test failed: {e}"),
        }
    }
}

impl std::error::Error for Error {}
