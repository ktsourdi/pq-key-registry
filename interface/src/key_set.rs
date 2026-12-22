//! The encoded key set the registered root commits to.
//!
//! ```text
//! key_set = n:u8 || n × scheme_id:u16le     (strictly increasing)
//! ```
//!
//! A key set commits to one key of each listed scheme, never two of the same
//! scheme. Leaf `i` holds the key of the `i`-th scheme, so the key set fixes
//! which key sits at each leaf and that every other leaf is empty.
//! ML-DSA-44 is mandatory: it has the lowest ID, so it is always the first
//! scheme and its key always sits at leaf 0. The default key set encodes to
//! `03 | 01 01 | 01 02 | 01 03`.

use crate::scheme::{SchemeId, NUM_LEAVES};

/// Bytes per entry: `scheme_id:u16le`.
pub const ENTRY_LEN: usize = 2;

/// The longest encoding: every scheme once.
pub const MAX_ENCODED_LEN: usize = 1 + ENTRY_LEN * SchemeId::ALL.len();

// A key set of every scheme fits in the tree.
const _: () = assert!(SchemeId::ALL.len() <= NUM_LEAVES);

/// The scheme ID of one encoded entry.
fn entry(e: &[u8]) -> u16 {
    u16::from_le_bytes([e[0], e[1]])
}

/// Why an encoding is not a canonical key set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySetError {
    /// No entries.
    Empty,
    /// The length does not match the entry count.
    BadLength,
    /// An entry names an unknown scheme ID.
    UnknownScheme(u16),
    /// The first entry is not ML-DSA-44, which every key set must start with.
    MissingMlDsa44,
    /// A scheme repeats, or IDs are out of order.
    NotIncreasing(SchemeId),
}

impl core::fmt::Display for KeySetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("key set is empty"),
            Self::BadLength => f.write_str("length does not match the entry count"),
            Self::UnknownScheme(id) => write!(f, "unknown scheme ID 0x{id:04x}"),
            Self::MissingMlDsa44 => f.write_str("the first key must be ML-DSA-44 (0x0101)"),
            Self::NotIncreasing(s) => write!(f, "{s} is listed twice or out of order"),
        }
    }
}

/// A key set in its canonical encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedKeySet<'a>(&'a [u8]);

impl<'a> EncodedKeySet<'a> {
    /// Accepts only the canonical encoding: at least one entry, and known
    /// schemes in strictly increasing ID order, so each at most once. The
    /// first entry must be ML-DSA-44, the lowest ID, so leaf 0 always holds
    /// the ML-DSA-44 key.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, KeySetError> {
        let (&n, entries) = bytes.split_first().ok_or(KeySetError::Empty)?;
        if n == 0 {
            return Err(KeySetError::Empty);
        }
        if entries.len() != n as usize * ENTRY_LEN {
            return Err(KeySetError::BadLength);
        }
        let mut prev = 0u16;
        // `chunks`, not `as_chunks`: the SBF toolchain's rustc may predate it.
        // The length check above makes every chunk a full entry.
        for e in entries.chunks(ENTRY_LEN) {
            let id = entry(e);
            let scheme = SchemeId::from_u16(id).ok_or(KeySetError::UnknownScheme(id))?;
            if id <= prev {
                return Err(KeySetError::NotIncreasing(scheme));
            }
            prev = id;
        }
        // IDs increase, so ML-DSA-44 (the lowest) can only be the first entry.
        if entry(&entries[..ENTRY_LEN]) != SchemeId::MlDsa44.to_u16() {
            return Err(KeySetError::MissingMlDsa44);
        }
        Ok(Self(bytes))
    }

    /// Parses the key set that `bytes` starts with, and returns it with the
    /// bytes after it.
    pub fn split_prefix(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), KeySetError> {
        let &n = bytes.first().ok_or(KeySetError::Empty)?;
        let len = (n as usize).saturating_mul(ENTRY_LEN).saturating_add(1);
        let (key_set, rest) = bytes.split_at_checked(len).ok_or(KeySetError::BadLength)?;
        Ok((Self::parse(key_set)?, rest))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The scheme of every key, in leaf order.
    pub fn schemes(&self) -> impl Iterator<Item = SchemeId> + 'a {
        self.0[1..]
            .chunks(ENTRY_LEN)
            .map(|e| SchemeId::from_u16(entry(e)).expect("checked by parse"))
    }

    /// Number of committed keys: one per scheme.
    pub fn len(&self) -> usize {
        self.0[0] as usize
    }

    /// Never true: a key set has at least one key.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The leaf index of the key of `scheme`, if the key set commits to one.
    pub fn leaf_index(&self, scheme: SchemeId) -> Option<usize> {
        self.schemes().position(|s| s == scheme)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: [u8; 7] = [3, 1, 1, 1, 2, 1, 3];

    #[test]
    fn default_key_set() {
        let k = EncodedKeySet::parse(&DEFAULT).unwrap();
        assert_eq!(k.len(), 3);
        assert_eq!(k.leaf_index(SchemeId::MlDsa44), Some(0));
        assert_eq!(k.leaf_index(SchemeId::FnDsaR3_512), Some(1));
        assert_eq!(k.leaf_index(SchemeId::SlhDsaSha2_128s), Some(2));
        assert_eq!(k.leaf_index(SchemeId::MlDsa65), None);
    }

    #[test]
    fn every_scheme_fits() {
        let mut all = [0u8; MAX_ENCODED_LEN];
        all[0] = SchemeId::ALL.len() as u8;
        for (e, s) in all[1..].chunks_mut(ENTRY_LEN).zip(SchemeId::ALL) {
            e.copy_from_slice(&s.to_u16().to_le_bytes());
        }
        let k = EncodedKeySet::parse(&all).unwrap();
        assert!(k.schemes().eq(SchemeId::ALL));
    }

    #[test]
    fn rejects_non_canonical() {
        use KeySetError::*;
        for (bad, why) in [
            (&[][..], Empty),
            (&[0], Empty),
            (&[1, 1], BadLength),       // truncated
            (&[1, 1, 1, 0], BadLength), // trailing byte
            (&[1, 0x99, 0x99], UnknownScheme(0x9999)),
            (&[2, 1, 2, 1, 1], NotIncreasing(SchemeId::MlDsa44)), // out of order
            (&[2, 1, 1, 1, 1], NotIncreasing(SchemeId::MlDsa44)), // two ML-DSA-44 keys
            (&[1, 2, 1], MissingMlDsa44),                         // ML-DSA-65 only
            (&[2, 1, 2, 1, 3], MissingMlDsa44),                   // no ML-DSA-44
        ] {
            assert_eq!(EncodedKeySet::parse(bad), Err(why), "{bad:?}");
        }
    }
}
