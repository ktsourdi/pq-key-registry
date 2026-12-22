//! Shared pieces of the command line tools: `solana-pq-keys` works offline,
//! `solana-pq-key-registry` talks to the cluster, and both need the same
//! wallet, key set, key file and secret handling. Nothing here uses the
//! network, so `solana-pq-keys` has no network dependency.
//!
//! Secrets (`--mnemonic`, `--bip39-passphrase`) are never
//! command-line arguments, which leak into shell history and the process
//! list: each is asked for on the terminal or read from a private file.

pub mod import;
pub mod keys;
pub mod secret;
pub mod wallet;

/// Reads a key file and verifies it.
pub fn read_key_file(
    path: &std::path::Path,
) -> Result<solana_pq_key_registry_keys::keyfile::KeyFile, String> {
    let json = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    solana_pq_key_registry_keys::keyfile::KeyFile::from_json(&json).map_err(|e| e.to_string())
}

/// A root, 32 bytes in base64, for clap.
pub fn parse_root(s: &str) -> Result<solana_hash::Hash, String> {
    solana_pq_key_registry_keys::keyfile::decode_hash(s)
        .ok_or_else(|| "root must be 32 bytes, base64".into())
}
