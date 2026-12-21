//! Signature scheme identifiers and key tree dimensions.
//!
//! Every distinct parameter set gets its own ID. An ID fixes how a key pair
//! is generated from its seed and how the public key is encoded. IDs are
//! never reused: if either changes, the new behavior gets a new ID (for
//! example, final FIPS 206 FN-DSA will not reuse the FN-DSA-R3 IDs).
//! Signature formats matter only to the patched runtime and are not part of
//! the registry protocol; the sizes here are for estimates.

/// Height of the key tree.
pub const TREE_HEIGHT: usize = 5;
/// Number of leaves in the key tree, i.e. the maximum number of committed
/// keys.
///
/// Positions are not tied to schemes: each leaf hash binds its own scheme ID,
/// so any scheme can occupy any leaf. A key set holds at most one key per
/// scheme, so [`SchemeId::ALL`] keys at most.
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;

/// Signature scheme identifier, encoded as a little-endian `u16`.
///
/// The high byte is the family and the low byte is the parameter set. `0` is
/// reserved for "none".
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemeId {
    // ML-DSA (FIPS 204)
    MlDsa44 = 0x0101,
    MlDsa65 = 0x0102,
    MlDsa87 = 0x0103,
    // FN-DSA-R3: Falcon as submitted to round 3 of the NIST PQC process,
    // defined by its reference implementation; docs/PROTOCOL.md fixes how a
    // seed drives keygen. Final FIPS 206 FN-DSA gets new IDs (0x0211..).
    FnDsaR3_512 = 0x0201,
    FnDsaR3_1024 = 0x0202,
    // SLH-DSA (FIPS 205), "small" parameter sets
    SlhDsaSha2_128s = 0x0301,
    SlhDsaShake128s = 0x0302,
    SlhDsaSha2_192s = 0x0303,
    SlhDsaShake192s = 0x0304,
    SlhDsaSha2_256s = 0x0305,
    SlhDsaShake256s = 0x0306,
}

impl SchemeId {
    pub const ALL: [SchemeId; 11] = [
        SchemeId::MlDsa44,
        SchemeId::MlDsa65,
        SchemeId::MlDsa87,
        SchemeId::FnDsaR3_512,
        SchemeId::FnDsaR3_1024,
        SchemeId::SlhDsaSha2_128s,
        SchemeId::SlhDsaShake128s,
        SchemeId::SlhDsaSha2_192s,
        SchemeId::SlhDsaShake192s,
        SchemeId::SlhDsaSha2_256s,
        SchemeId::SlhDsaShake256s,
    ];

    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(v: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.to_u16() == v)
    }

    /// Human-readable name, as written in key files (e.g. `MlDsa44`).
    pub const fn name(self) -> &'static str {
        match self {
            SchemeId::MlDsa44 => "MlDsa44",
            SchemeId::MlDsa65 => "MlDsa65",
            SchemeId::MlDsa87 => "MlDsa87",
            SchemeId::FnDsaR3_512 => "FnDsaR3_512",
            SchemeId::FnDsaR3_1024 => "FnDsaR3_1024",
            SchemeId::SlhDsaSha2_128s => "SlhDsaSha2_128s",
            SchemeId::SlhDsaShake128s => "SlhDsaShake128s",
            SchemeId::SlhDsaSha2_192s => "SlhDsaSha2_192s",
            SchemeId::SlhDsaShake192s => "SlhDsaShake192s",
            SchemeId::SlhDsaSha2_256s => "SlhDsaSha2_256s",
            SchemeId::SlhDsaShake256s => "SlhDsaShake256s",
        }
    }

    /// Encoded public key length in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 => 1312,
            SchemeId::MlDsa65 => 1952,
            SchemeId::MlDsa87 => 2592,
            SchemeId::FnDsaR3_512 => 897,
            SchemeId::FnDsaR3_1024 => 1793,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 32,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 48,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 64,
        }
    }

    /// Maximum encoded signature length in bytes.
    pub const fn max_signature_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 => 2420,
            SchemeId::MlDsa65 => 3309,
            SchemeId::MlDsa87 => 4627,
            SchemeId::FnDsaR3_512 => 752,
            SchemeId::FnDsaR3_1024 => 1462,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 7856,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 16224,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 29792,
        }
    }

    /// Length of the seed fed to the scheme's deterministic key generation.
    ///
    /// - ML-DSA: 32 bytes, passed as the input `ξ` (xi) to FIPS 204
    ///   `ML-DSA.KeyGen_internal(ξ)`.
    /// - SLH-DSA: `3n` bytes, split into the inputs `SK.seed`, `SK.prf` and
    ///   `PK.seed` of FIPS 205 `slh_keygen_internal`.
    /// - FN-DSA-R3: 48 bytes, injected into the round-3 reference's SHAKE256
    ///   PRNG, which is the only randomness in key generation, as in its
    ///   `crypto_sign_keypair` (see [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#signature-schemes)).
    pub const fn keygen_seed_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 | SchemeId::MlDsa65 | SchemeId::MlDsa87 => 32,
            SchemeId::FnDsaR3_512 | SchemeId::FnDsaR3_1024 => 48,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 48,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 72,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 96,
        }
    }
}

/// The ID in hex, as written in key sets and key files: `0x0101`.
impl core::fmt::Display for SchemeId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "0x{:04x}", self.to_u16())
    }
}

/// The string is not a known scheme ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownScheme;

impl core::fmt::Display for UnknownScheme {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unknown scheme ID")
    }
}

/// Parses a hex ID, with or without `0x`: `0x0101` or `0101`.
impl core::str::FromStr for SchemeId {
    type Err = UnknownScheme;

    fn from_str(s: &str) -> Result<Self, UnknownScheme> {
        let hex = s.strip_prefix("0x").unwrap_or(s);
        u16::from_str_radix(hex, 16)
            .ok()
            .and_then(Self::from_u16)
            .ok_or(UnknownScheme)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        alloc::{format, string::ToString},
    };

    #[test]
    fn ids_roundtrip_and_are_unique() {
        for s in SchemeId::ALL {
            assert_eq!(SchemeId::from_u16(s.to_u16()), Some(s));
        }
        assert_eq!(SchemeId::from_u16(0), None);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn text_format() {
        for s in SchemeId::ALL {
            assert_eq!(s.to_string().parse(), Ok(s));
            assert_eq!(s.name(), format!("{s:?}"));
        }
        assert_eq!(SchemeId::FnDsaR3_512.to_string(), "0x0201");
        assert_eq!("0201".parse(), Ok(SchemeId::FnDsaR3_512));
        assert_eq!("0x0000".parse::<SchemeId>(), Err(UnknownScheme));
        assert_eq!("0xzz".parse::<SchemeId>(), Err(UnknownScheme));
    }
}
