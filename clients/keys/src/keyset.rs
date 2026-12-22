//! Which keys a tree commits to, and in what order.
//!
//! A [`KeySet`] is a set of schemes: one key of each is committed, never two
//! of the same scheme. Leaves are packed from index 0 in canonical order (by
//! scheme ID), and the rest of the tree is padded with empty leaves.
//!
//! The registered root commits to the key set's [encoding](KeySet::encoded),
//! so it fixes which key sits at each leaf and that the rest are empty.
//! Adding a new scheme or dropping a broken one is just a different key set
//! (and a new root), not a protocol change.
//!
//! The root is a function of `(wallet_seed, key_set)`, so the
//! key set is needed to rebuild it. [`KeySet::default`] is the recommended
//! choice for that reason.

use {
    crate::Error,
    solana_pq_key_registry_interface::{
        key_set::{EncodedKeySet, MAX_ENCODED_LEN},
        scheme::SchemeId,
    },
    std::{fmt, str::FromStr},
};

/// The default key set: one key from each family, at NIST level 1-2.
/// Falcon gives the smallest signatures, ML-DSA is the main FIPS lattice
/// scheme, and SLH-DSA is the hash-based fallback if lattices fall.
pub const DEFAULT_KEY_SET: [SchemeId; 3] = [
    SchemeId::MlDsa44,
    SchemeId::FnDsaR3_512,
    SchemeId::SlhDsaSha2_128s,
];

/// A key set, held in its canonical encoding. Its rules, lookups and key
/// count are those of [`EncodedKeySet`], which the registered root commits
/// to and the runtime will check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    encoded: Vec<u8>,
}

impl KeySet {
    /// Builds a key set. Input order does not matter; the result is canonical.
    /// Rejects an empty set, a scheme listed twice, and a set without
    /// ML-DSA-44.
    pub fn new(schemes: impl IntoIterator<Item = SchemeId>) -> Result<Self, Error> {
        let mut schemes: Vec<_> = schemes.into_iter().collect();
        schemes.sort_by_key(|s| s.to_u16());
        let n = u8::try_from(schemes.len())
            .map_err(|_| Error::InvalidKeySet(format!("{} schemes", schemes.len())))?;
        let mut encoded = Vec::with_capacity(MAX_ENCODED_LEN);
        encoded.push(n);
        for s in &schemes {
            encoded.extend_from_slice(&s.to_u16().to_le_bytes());
        }
        EncodedKeySet::parse(&encoded).map_err(|e| Error::InvalidKeySet(e.to_string()))?;
        Ok(Self { encoded })
    }

    /// The canonical encoding the registered root commits to:
    /// `n:u8 || n × scheme_id:u16le`.
    pub fn encoded(&self) -> EncodedKeySet<'_> {
        EncodedKeySet::parse(&self.encoded).expect("checked by new")
    }

    /// The scheme of every key, in leaf order.
    pub fn schemes(&self) -> impl Iterator<Item = SchemeId> + '_ {
        self.encoded().schemes()
    }

    /// Number of committed keys: one per scheme.
    pub fn len(&self) -> usize {
        self.encoded().len()
    }

    /// Never true: a key set has at least one key.
    pub fn is_empty(&self) -> bool {
        self.encoded().is_empty()
    }

    /// `(leaf_index, scheme)` for every committed key, in leaf order.
    pub fn leaves(&self) -> impl Iterator<Item = (usize, SchemeId)> + '_ {
        self.schemes().enumerate()
    }

    /// Leaf index of the key of `scheme`, if the set commits to one.
    pub fn leaf_index(&self, scheme: SchemeId) -> Option<usize> {
        self.encoded().leaf_index(scheme)
    }
}

impl Default for KeySet {
    /// [`DEFAULT_KEY_SET`].
    fn default() -> Self {
        Self::new(DEFAULT_KEY_SET).expect("default key set is valid")
    }
}

/// `0x0101,0x0201`: comma-separated scheme IDs, in hex.
impl fmt::Display for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.schemes().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{s}")?;
        }
        Ok(())
    }
}

impl FromStr for KeySet {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let schemes = s
            .split(',')
            .map(|id| {
                let id = id.trim();
                id.parse()
                    .map_err(|_| Error::InvalidKeySet(format!("unknown scheme ID {id:?}")))
            })
            .collect::<Result<Vec<SchemeId>, Error>>()?;
        Self::new(schemes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_order_and_indices() {
        let a = KeySet::new([SchemeId::FnDsaR3_512, SchemeId::MlDsa44]).unwrap();
        let b: KeySet = "0x0201, 0x0101".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "0x0101,0x0201");
        assert_eq!(a.leaf_index(SchemeId::MlDsa44), Some(0));
        assert_eq!(a.leaf_index(SchemeId::FnDsaR3_512), Some(1));
        assert_eq!(a.leaf_index(SchemeId::MlDsa65), None);
        let leaves: Vec<_> = a.leaves().collect();
        assert_eq!(leaves, [(0, SchemeId::MlDsa44), (1, SchemeId::FnDsaR3_512)]);
    }

    #[test]
    fn rejects_invalid() {
        assert!(KeySet::new([]).is_err());
        // One key per scheme.
        assert!(KeySet::new([SchemeId::MlDsa44, SchemeId::MlDsa44]).is_err());
        assert!("0x0101,0x0201,0x0101".parse::<KeySet>().is_err());
        // ML-DSA-44 is mandatory.
        assert!(KeySet::new([SchemeId::FnDsaR3_512]).is_err());
        assert!("0x0201,0x0301".parse::<KeySet>().is_err());
        assert!("0x9999".parse::<KeySet>().is_err());
        assert!("0x0101=1".parse::<KeySet>().is_err());
        assert!(KeySet::new(SchemeId::ALL).is_ok());
    }

    #[test]
    fn default_set() {
        let d = KeySet::default();
        assert_eq!(d.len(), 3);
        assert_eq!(d.to_string(), "0x0101,0x0201,0x0301");
        assert_eq!(d.encoded().as_bytes(), [3, 1, 1, 1, 2, 1, 3]);
    }

    #[test]
    fn leaves_agree_with_leaf_index() {
        let set = KeySet::new(SchemeId::ALL).unwrap();
        assert_eq!(set.leaves().count(), set.len());
        for (i, s) in set.leaves() {
            assert_eq!(set.leaf_index(s), Some(i));
        }
    }
}
