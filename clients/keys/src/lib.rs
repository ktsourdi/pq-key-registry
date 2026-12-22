//! Off-chain key derivation and key-tree construction.
//!
//! ```text
//! wallet seed ──HKDF──▶ keygen seed(scheme)
//!                         ──scheme KeyGen──▶ (pk, sk)
//!                         ──leaf_hash──▶ leaf ──▶ Merkle root
//! ```
//!
//! Signature schemes are behind [`backend::SignatureBackend`]. The default,
//! [`backend::RustCryptoBackend`], uses pure-Rust crates; another backend
//! may replace it only if it reproduces the same keys from the same seeds.

pub mod backend;
pub mod derive;
pub mod error;
pub mod kat;
pub mod keyfile;
pub mod keyset;
pub mod tree;

#[cfg(test)]
mod test_util;

pub use error::Error;
