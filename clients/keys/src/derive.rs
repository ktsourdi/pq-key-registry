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
//! The same PRK also gives the [update lock](solana_pq_key_registry_interface::lock):
//!
//! ```text
//! unlock = HKDF-Expand(PRK, info = tag(UNLOCK_TAG) || lock_nonce:[16], L = 32)
//! ```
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
    solana_hash::Hash,
    solana_keypair::Keypair,
    solana_pq_key_registry_interface::{
        lock::{lock_of, LockNonce, UNLOCK_TAG},
        scheme::SchemeId,
        tag_len,
    },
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

    /// The unlock of the lock set with `nonce`. A secret, so it is kept as
    /// zeroizing bytes: convert it to a [`solana_hash::Hash`] only to send it.
    pub fn unlock(&self, nonce: &LockNonce) -> Zeroizing<[u8; 32]> {
        unlock_of(&self.hkdf(), nonce)
    }

    /// The lock set with `nonce`: what `Create` and `Update` store.
    pub fn lock(&self, nonce: &LockNonce) -> Hash {
        lock_of(&self.unlock(nonce))
    }
}

/// `HKDF-Extract(salt = tag(SALT), IKM = secret)`.
fn prk(secret: &[u8; 32]) -> Hkdf<Sha256> {
    // The salt is a public constant: nothing to zeroize.
    let salt = [&tag_len(SALT)[..], SALT].concat();
    Hkdf::<Sha256>::new(Some(&salt), secret)
}

fn unlock_of(prk: &Hkdf<Sha256>, nonce: &LockNonce) -> Zeroizing<[u8; 32]> {
    let info = [&tag_len(UNLOCK_TAG)[..], UNLOCK_TAG, nonce].concat();
    let mut out = Zeroizing::new([0u8; 32]);
    prk.expand(&info, &mut out[..])
        .expect("32 bytes is far below the HKDF-SHA256 limit");
    out
}

pub const PASSPHRASE_SALT: &[u8] = b"solana-pq-key-registry/v1/passphrase";

/// Argon2id cost of a [passphrase lock](LockSecret::from_passphrase):
/// frozen, like the tags, because a passphrase must open its lock years
/// later. Tests use cheaper parameters through
/// [`LockSecret::from_passphrase_with`].
///
/// Memory (`64 MiB`) and passes (3) are the second recommended option of
/// RFC 9106, section 4, for Argon2id, the one for memory-constrained
/// settings. The RFC sets four lanes; this uses one, so the cost does not
/// depend on how many threads a client has and a lock opens the same way
/// everywhere.
pub const PASSPHRASE_PARAMS: (u32, u32, u32) = (65_536, 3, 1);

/// The secret of a passphrase lock: it takes the wallet seed's place in the
/// unlock derivation, for a wallet whose seed the client cannot read.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LockSecret([u8; 32]);

impl LockSecret {
    /// The secret of `passphrase` for the lock of `wallet`: Argon2id of the
    /// NFKC-normalized passphrase, salted with the wallet address.
    pub fn from_passphrase(passphrase: &str, wallet: &[u8; 32]) -> Result<Self, String> {
        let (m, t, p) = PASSPHRASE_PARAMS;
        Self::from_passphrase_with(passphrase, wallet, m, t, p)
    }

    pub fn from_passphrase_with(
        passphrase: &str,
        wallet: &[u8; 32],
        m_cost_kib: u32,
        t_cost: u32,
        lanes: u32,
    ) -> Result<Self, String> {
        use unicode_normalization::UnicodeNormalization;
        let password = Zeroizing::new(passphrase.nfkc().collect::<String>());
        let salt = [&tag_len(PASSPHRASE_SALT)[..], PASSPHRASE_SALT, wallet].concat();
        let params =
            argon2::Params::new(m_cost_kib, t_cost, lanes, Some(32)).map_err(|e| e.to_string())?;
        // Zeroized if the hash fails half way.
        let mut out = Zeroizing::new([0u8; 32]);
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut *out)
            .map_err(|e| e.to_string())?;
        Ok(Self(*out))
    }

    /// The unlock of the lock set with `nonce`. A secret, so it is kept as
    /// zeroizing bytes: convert it to a [`solana_hash::Hash`] only to send it.
    pub fn unlock(&self, nonce: &LockNonce) -> Zeroizing<[u8; 32]> {
        unlock_of(&prk(&self.0), nonce)
    }

    /// The lock set with `nonce`: what `Create` and `Update` store.
    pub fn lock(&self, nonce: &LockNonce) -> Hash {
        lock_of(&self.unlock(nonce))
    }
}

/// A fresh random lock nonce, from the operating system's CSPRNG. Every
/// `Create` and `Update` needs a new one: an unlock is public once sent.
pub fn new_lock_nonce() -> LockNonce {
    let mut nonce = [0u8; 16];
    crate::backend::os_random(&mut nonce);
    nonce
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
        let nonce: LockNonce = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hex::encode(*w.unlock(&nonce)),
            "619cbffa15038e72694654973437a7a7c70a428bcf0da992e1b81b8db4c5563b"
        );
        assert_eq!(
            hex::encode(w.lock(&nonce)),
            "9a08104f66c8bfdc4b2ef92710cdcaa9ceaeb68ecaf6e0bdb402f21cf4df69ae"
        );
    }

    /// Pins the frozen Argon2id parameters, salt layout and normalization.
    /// The value was cross-checked against the reference C implementation:
    /// `printf 'correct horse battery staple' | argon2 "$SALT" -id -t 3
    /// -m 16 -p 1 -l 32 -v 13 -r`, with `$SALT` the byte `0x24`,
    /// `solana-pq-key-registry/v1/passphrase` and 32 bytes `0x01`.
    #[test]
    fn passphrase_secret_vector() {
        let s = LockSecret::from_passphrase("correct horse battery staple", &[1; 32]).unwrap();
        assert_eq!(
            hex::encode(s.0),
            "0fbe834a891580a583de98b592c542c852d86108215065b29b5fcf5dc6956468"
        );
    }

    #[test]
    fn passphrase_secret_binds_passphrase_wallet_and_normalization() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        // Cheap parameters; the frozen ones are in `PASSPHRASE_PARAMS`.
        let f = |pw: &str, w: &[u8; 32]| {
            LockSecret::from_passphrase_with(pw, w, 64, 1, 1)
                .unwrap()
                .lock(&[0; 16])
        };
        assert_eq!(f("correct horse", &a), f("correct horse", &a));
        assert_ne!(f("correct horse", &a), f("correct horse ", &a));
        assert_ne!(f("correct horse", &a), f("correct horse", &b));
        // NFKC: composed and decomposed forms are one passphrase.
        assert_eq!(f("caf\u{e9}", &a), f("cafe\u{301}", &a));
    }

    #[test]
    fn locks_depend_on_the_nonce_and_the_wallet() {
        let w = WalletSeed::new([7; 32]);
        assert_ne!(w.lock(&[0; 16]), w.lock(&[1; 16]));
        assert_ne!(w.lock(&[0; 16]), WalletSeed::new([8; 32]).lock(&[0; 16]));
        assert_ne!(new_lock_nonce(), new_lock_nonce());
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
