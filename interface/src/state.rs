//! Registry account layout.
//!
//! One registry account per wallet, at PDA `[REGISTRY_SEED, wallet]`. The
//! account exists only while the wallet has a registered root: closing it
//! removes the registration and refunds the rent.
//!
//! ```text
//! off  size  field
//!   0     1  account_version  (= ACCOUNT_VERSION; 0 = uninitialized)
//!   1     1  bump
//!   2    32  wallet
//!  34    32  root
//!  66     8  updated_slot     (u64le)
//! ```
//!
//! `Update` and `Close` refuse to run in `updated_slot`, so `updated_slot`
//! only grows and makes every state of a registry distinct: an
//! [authorization](crate::authorization) is good for one state only.
//!
//! Every field is a byte or byte array, so there is no alignment padding.

use solana_hash::Hash;
#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};

pub const ACCOUNT_VERSION: u8 = 1;
pub const ACCOUNT_LEN: usize = 74;

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct Registry {
    pub account_version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: Hash,
    /// The slot the last `Create` or `Update` ran in, little-endian.
    pub updated_slot: [u8; 8],
}

// Every field is a byte or byte array (`Hash` is a transparent `[u8; 32]`),
// so the in-memory layout is exactly the account layout.
const _: () = assert!(core::mem::size_of::<Registry>() == ACCOUNT_LEN);
