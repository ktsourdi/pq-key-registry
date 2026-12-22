//! Authorization of `Update` and `Close`.
//!
//! Both need, on top of the wallet's ed25519 signature, a signature by the
//! ML-DSA-44 key of the registered root, so a forged ed25519 signature alone
//! cannot change or delete a registered root. Every key set has exactly one
//! ML-DSA-44 key, at leaf 0 ([`crate::key_set`]). The instruction carries
//! the public key, the key set and [compact Merkle proof](crate::merkle) that
//! show the key is in the root, when the authorization expires, and the
//! signature of:
//!
//! ```text
//! update  = tag(UPDATE_TAG) || program_id || wallet || updated_slot:u64le || lifetime:u32le || root || new_root
//! close   = tag(CLOSE_TAG)  || program_id || wallet || updated_slot:u64le || lifetime:u32le || root || destination
//! ```
//!
//! signed as in FIPS 204 `ML-DSA.Sign` with an empty context. `tag(t)` is
//! `len(t):u8 || t` ([`crate::tag_len`]). `updated_slot` and `root` are the
//! registry's when the instruction runs. The message names everything the
//! instruction does, so a signature cannot be used for another root,
//! destination, wallet or program. `Update` and `Close` refuse a registry
//! created or updated in the current slot, so `Update` moves `updated_slot`
//! forward, and a registry created again has a later `updated_slot` than any
//! state of the closed one: a signature is good once. It is good through the slot
//! `updated_slot + lifetime` only, so one that was published in a transaction
//! that did not land cannot be used long after, when the registry is still in
//! the same state. `lifetime` counts from `updated_slot` to take four bytes, not
//! a slot's eight: the transaction has few to spare. `Update` sets
//! `updated_slot` to the current slot, so an authorization can expire up to
//! `u32::MAX` slots after the last `Update`, not only after `Create`.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {
    crate::{
        key_set::EncodedKeySet,
        merkle::{expand_proof, public_key_hash, verify_key},
        scheme::SchemeId,
        state::Registry,
        tag_len,
    },
    solana_hash::Hash,
};

pub const UPDATE_TAG: &[u8] = b"solana-pq-key-registry/v1/update";
pub const CLOSE_TAG: &[u8] = b"solana-pq-key-registry/v1/close";

/// The scheme of the key that authorizes: every key set has one such key,
/// at leaf 0.
pub const SCHEME: SchemeId = SchemeId::MlDsa44;
/// The leaf of the key that authorizes: ML-DSA-44 is the first scheme of
/// every key set.
pub const LEAF_INDEX: usize = 0;
pub const PUBLIC_KEY_LEN: usize = SCHEME.public_key_len();
pub const SIGNATURE_LEN: usize = SCHEME.max_signature_len();

/// What `Update` and `Close` carry to authorize them, followed in the
/// instruction data by the encoded [key set](crate::key_set) of the
/// registered root and the [compact proof](crate::merkle::compact_proof) of
/// the key's leaf.
#[repr(C)]
#[derive(Clone)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Authorization {
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// The key's signature of [`update_message`] or [`close_message`].
    pub signature: [u8; SIGNATURE_LEN],
    /// How many slots after the registry's `updated_slot` the authorization
    /// is good for, little-endian: see [`lifetime`].
    pub lifetime: [u8; 4],
}

impl Authorization {
    /// The last slot the authorization can be used in, for `registry`.
    pub fn expiry_slot(&self, registry: &Registry) -> u64 {
        u64::from_le_bytes(registry.updated_slot)
            .saturating_add(u64::from(u32::from_le_bytes(self.lifetime)))
    }

    /// Whether the authorization can no longer be used for `registry` in
    /// `slot`.
    pub fn is_expired(&self, registry: &Registry, slot: u64) -> bool {
        slot > self.expiry_slot(registry)
    }

    /// Whether `public_key` is the ML-DSA-44 key of the root registered in
    /// `registry`, whose key set is `key_set`, as the compact proof `proof`
    /// of its leaf shows.
    pub fn key_is_registered(
        &self,
        registry: &Registry,
        key_set: &EncodedKeySet,
        proof: &[u8],
    ) -> bool {
        let Some(proof) = expand_proof(LEAF_INDEX, key_set.len(), proof) else {
            return false;
        };
        verify_key(
            &registry.root,
            &registry.wallet,
            key_set,
            SCHEME,
            &public_key_hash(&self.public_key),
            &proof,
        )
    }
}

/// The [`Authorization::lifetime`] of an authorization for `registry` that
/// expires after `expiry_slot`: `None` if that is before the registry was
/// created or last updated, or more than `u32::MAX` slots after.
pub fn lifetime(registry: &Registry, expiry_slot: u64) -> Option<[u8; 4]> {
    let after = expiry_slot.checked_sub(u64::from_le_bytes(registry.updated_slot))?;
    Some(u32::try_from(after).ok()?.to_le_bytes())
}

/// The parts of a message, to be concatenated.
pub type Message<'a> = [&'a [u8]; 8];

fn message<'a>(
    tag: &'static [u8],
    tag_len: &'static [u8; 1],
    program_id: &'a [u8; 32],
    registry: &'a Registry,
    lifetime: &'a [u8; 4],
    argument: &'a [u8; 32],
) -> Message<'a> {
    [
        tag_len,
        tag,
        program_id,
        &registry.wallet,
        &registry.updated_slot,
        lifetime,
        registry.root.as_ref(),
        argument,
    ]
}

/// The message that authorizes an `Update` of `registry` to `new_root`, with
/// the [`Authorization::lifetime`] `lifetime`.
pub fn update_message<'a>(
    program_id: &'a [u8; 32],
    registry: &'a Registry,
    lifetime: &'a [u8; 4],
    new_root: &'a Hash,
) -> Message<'a> {
    const TAG_LEN: &[u8; 1] = &tag_len(UPDATE_TAG);
    message(
        UPDATE_TAG,
        TAG_LEN,
        program_id,
        registry,
        lifetime,
        new_root.as_bytes(),
    )
}

/// The message that authorizes a `Close` of `registry` that sends its
/// lamports to `destination`, with the [`Authorization::lifetime`] `lifetime`.
pub fn close_message<'a>(
    program_id: &'a [u8; 32],
    registry: &'a Registry,
    lifetime: &'a [u8; 4],
    destination: &'a [u8; 32],
) -> Message<'a> {
    const TAG_LEN: &[u8; 1] = &tag_len(CLOSE_TAG);
    message(
        CLOSE_TAG,
        TAG_LEN,
        program_id,
        registry,
        lifetime,
        destination,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Registry {
        Registry {
            account_version: 1,
            bump: 255,
            wallet: [2; 32],
            root: Hash::new_from_array([3; 32]),
            updated_slot: 4u64.to_le_bytes(),
        }
    }

    #[test]
    fn messages_are_fixed_and_distinct() {
        let reg = registry();
        let argument = Hash::new_from_array([6; 32]);
        let lifetime = 7u32.to_le_bytes();
        let update = update_message(&[1; 32], &reg, &lifetime, &argument).concat();
        let mut expected = alloc::vec![32];
        expected.extend_from_slice(b"solana-pq-key-registry/v1/update");
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[7, 0, 0, 0]);
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(&[6; 32]);
        assert_eq!(update, expected);

        // The same argument as a destination is another message.
        let close = close_message(&[1; 32], &reg, &lifetime, argument.as_bytes()).concat();
        assert_eq!(close[0], 31);
        assert_eq!(&close[1..32], b"solana-pq-key-registry/v1/close");
        assert_eq!(close[32..], update[33..]);
    }

    #[test]
    fn sizes() {
        assert_eq!((PUBLIC_KEY_LEN, SIGNATURE_LEN), (1312, 2420));
        assert_eq!(core::mem::size_of::<Authorization>(), 3736);
    }

    #[test]
    fn an_authorization_is_good_through_its_expiry_slot() {
        // Created in slot 4.
        let mut reg = registry();
        let authorization = |lifetime| Authorization {
            public_key: [0; PUBLIC_KEY_LEN],
            signature: [0; SIGNATURE_LEN],
            lifetime,
        };
        let a = authorization(lifetime(&reg, 7).unwrap());
        assert_eq!(a.lifetime, 3u32.to_le_bytes());
        assert_eq!(a.expiry_slot(&reg), 7);
        assert!(!a.is_expired(&reg, 7));
        assert!(a.is_expired(&reg, 8));

        // Before the registry was created, or too long after.
        assert_eq!(lifetime(&reg, 3), None);
        let last = 4 + u64::from(u32::MAX);
        assert_eq!(lifetime(&reg, last), Some([0xff; 4]));
        assert_eq!(lifetime(&reg, last + 1), None);
        reg.updated_slot = u64::MAX.to_le_bytes();
        assert_eq!(authorization([1, 0, 0, 0]).expiry_slot(&reg), u64::MAX);
    }
}
