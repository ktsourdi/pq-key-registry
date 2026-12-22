#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! Shared definitions for the post-quantum key registry.
//!
//! This crate is `no_std` and builds for SBF. It is the single source of truth
//! for everything that must agree between the on-chain program, the off-chain
//! key derivation tooling and, eventually, the validator runtime:
//!
//! - [`scheme`]: signature scheme identifiers and tree dimensions.
//! - [`key_set`]: the encoded key set the registered root commits to.
//! - [`merkle`]: leaf/node/root hashing and key verification.
//! - [`authorization`]: the ML-DSA-44 signature that authorizes `Update` and
//!   `Close`.
//! - [`state`]: the registry account layout.
//! - [`instruction`]: instruction encoding and, with `alloc`, builders.
//!
//! See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md) for the full protocol.

pub mod authorization;
pub mod error;
pub mod instruction;
pub mod key_set;
pub mod merkle;
pub mod scheme;
pub mod state;

#[cfg(feature = "alloc")]
extern crate alloc;

/// Program ID. Placeholder until a keypair is generated for deployment.
pub const PROGRAM_ID: [u8; 32] = [0u8; 32];

/// The length prefix of a domain tag: every tag is input to `H` and HKDF as
/// `len(tag):u8 ‖ tag`, so no tag can be confused with a prefix of another.
pub const fn tag_len(tag: &[u8]) -> [u8; 1] {
    assert!(tag.len() <= u8::MAX as usize, "domain tag too long");
    [tag.len() as u8]
}

/// Seed prefix for registry PDAs: `[REGISTRY_SEED, wallet_address]`.
pub const REGISTRY_SEED: &[u8] = b"registry";

/// The registry PDA of `wallet`, and its bump: `[REGISTRY_SEED, wallet]`
/// under `program_id`.
pub fn find_registry_address(
    program_id: &solana_address::Address,
    wallet: &solana_address::Address,
) -> (solana_address::Address, u8) {
    solana_address::Address::derive_program_address(&[REGISTRY_SEED, wallet.as_ref()], program_id)
        .expect("a bump seed gives an off-curve address")
}
