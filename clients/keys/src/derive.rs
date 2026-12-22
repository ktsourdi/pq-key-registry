//! Hardened derivation of per-key seeds from the wallet's ed25519 seed.
//!
//! ```text
//! PRK  = HKDF-Extract(salt = tag(SALT), IKM = wallet_seed)
//! seed = HKDF-Expand(PRK,
//!                    info = tag(INFO_PREFIX) || scheme_id:u16le,
//!                    L    = scheme.keygen_seed_len())
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`solana_pq_key_registry_interface::tag_len`]).
//!
//! `wallet_seed` is the wallet's 32-byte ed25519 secret seed: the value
//! RFC 8032 hashes to get the signing scalar, and the first 32 bytes of a
//! Solana keypair file. Every wallet has one, whatever its derivation path,
//! so each address gets its own tree, and whatever backs up the wallet backs
//! up its PQ keys.
//!
//! Derivation starts from the seed, never from the scalar: a quantum attacker
//! recovers the scalar from the wallet address, but the scalar is a one-way
//! hash of the seed. There is no public (non-hardened) derivation: every key
//! needs the seed.

use {
    hkdf::Hkdf,
    sha2::Sha256,
    solana_keypair::Keypair,
    solana_pq_key_registry_interface::{scheme::SchemeId, tag_len},
    solana_signer::Signer,
    zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
};

pub const SALT: &[u8] = b"solana-pq-key-registry/v1/master";
pub const INFO_PREFIX: &[u8] = b"solana-pq-key-registry/v1/keygen";

/// A wallet's ed25519 seed and the address it controls. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WalletSeed {
    seed: [u8; 32],
    address: [u8; 32],
}

impl WalletSeed {
    /// The wallet of a 32-byte ed25519 seed.
    pub fn new(seed: [u8; 32]) -> Self {
        Self::from_keypair(&Keypair::new_from_array(seed))
    }

    /// The seed of a Solana keypair.
    pub fn from_keypair(keypair: &Keypair) -> Self {
        Self {
            seed: *keypair.secret_bytes(),
            address: keypair.pubkey().to_bytes(),
        }
    }

    /// The wallet address: the ed25519 public key of the seed.
    pub fn address(&self) -> [u8; 32] {
        self.address
    }

    fn hkdf(&self) -> Hkdf<Sha256> {
        prk(&self.seed)
    }

    /// Derives the seed fed to `scheme`'s deterministic key generation: a
    /// wallet has one key per scheme.
    pub fn keygen_seed(&self, scheme: SchemeId) -> Zeroizing<Vec<u8>> {
        let info = [
            &tag_len(INFO_PREFIX)[..],
            INFO_PREFIX,
            &scheme.to_u16().to_le_bytes(),
        ]
        .concat();
        let mut out = Zeroizing::new(vec![0u8; scheme.keygen_seed_len()]);
        self.hkdf()
            .expand(&info, &mut out)
            .expect("seed lengths are far below the HKDF-SHA256 limit");
        out
    }
}

/// `HKDF-Extract(salt = tag(SALT), IKM = secret)`.
fn prk(secret: &[u8; 32]) -> Hkdf<Sha256> {
    // The salt is a public constant: nothing to zeroize.
    let salt = [&tag_len(SALT)[..], SALT].concat();
    Hkdf::<Sha256>::new(Some(&salt), secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected values computed independently with Python's `hmac`,
    /// `hashlib` and `cryptography` (for the ed25519 public key).
    #[test]
    fn vectors() {
        let w = WalletSeed::new([7; 32]);
        assert_eq!(
            hex::encode(w.address()),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(
            hex::encode(w.keygen_seed(SchemeId::MlDsa44)),
            "08b6f1f28d374e1fe3a181dd5f7cb8bae246d21990ed2b8adf80754a6dddc68f"
        );
        assert_eq!(
            hex::encode(w.keygen_seed(SchemeId::SlhDsaSha2_128s)),
            "f82fa98a20859ef1a6ab66f4e3a5539436f9ba4880d85df8861d47f75c4c9da2\
             280b414b8f345c9a72b46fb972a53800"
        );
    }

    #[test]
    fn seeds_are_deterministic_and_domain_separated() {
        let w = WalletSeed::new([7; 32]);
        let a = w.keygen_seed(SchemeId::MlDsa44);
        assert_eq!(*a, *w.keygen_seed(SchemeId::MlDsa44));
        assert_eq!(a.len(), 32);
        assert_ne!(*a, *WalletSeed::new([8; 32]).keygen_seed(SchemeId::MlDsa44));
        assert_ne!(*a, w.keygen_seed(SchemeId::MlDsa65)[..]);
        assert_eq!(w.keygen_seed(SchemeId::SlhDsaShake256s).len(), 96);
    }
}
