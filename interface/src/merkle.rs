//! Merkle commitment to the key set.
//!
//! ```text
//! leaf      = SHA256(tag(LEAF_TAG) || scheme_id:u16le || SHA256(pk))
//! node      = SHA256(tag(NODE_TAG) || left || right)
//! empty     = [0u8; 32]          (unused leaves)
//! tree_root = the node at level TREE_HEIGHT
//! root      = SHA256(tag(ROOT_TAG) || wallet || key_set || tree_root)
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`crate::tag_len`]). Tags are distinct, so a
//! leaf can never be reinterpreted as an inner node. `root` is the value
//! registered on chain: it binds the wallet, so it is valid for one wallet
//! only, and the [encoded key set](crate::key_set), so it fixes which key
//! sits at each leaf and that every other leaf is empty. The tree has fixed
//! height [`TREE_HEIGHT`]; a proof is exactly `TREE_HEIGHT` siblings, ordered
//! from the leaf upwards.
//!
//! Keys take the first leaves, so a sibling whose subtree starts at or after
//! leaf `key_set.len()` is the root of a subtree of empty leaves, a constant.
//! A compact proof leaves those siblings out ([`compact_proof`],
//! [`expand_proof`]): it is what `Update` and `Close` carry.

use {
    crate::{
        key_set::EncodedKeySet,
        scheme::{SchemeId, NUM_LEAVES, TREE_HEIGHT},
        tag_len,
    },
    solana_hash::Hash,
    solana_sha256_hasher::hashv,
};

pub const LEAF_TAG: &[u8] = b"solana-pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"solana-pq-key-registry/v1/node";
pub const ROOT_TAG: &[u8] = b"solana-pq-key-registry/v1/root";

/// Value of an unused leaf.
pub const EMPTY_LEAF: Hash = Hash::new_from_array([0u8; 32]);

/// The all-zero root, which `Create` and `Update` reject. It means nothing
/// to the runtime: a real root is a hash output, so the check only catches a
/// client that sends an unset buffer.
pub const ZERO_ROOT: Hash = Hash::new_from_array([0u8; 32]);

pub type MerkleProof = [Hash; TREE_HEIGHT];

pub fn public_key_hash(public_key: &[u8]) -> Hash {
    hashv(&[public_key])
}

pub fn leaf_hash(scheme: SchemeId, public_key_hash: &Hash) -> Hash {
    hashv(&[
        &tag_len(LEAF_TAG),
        LEAF_TAG,
        &scheme.to_u16().to_le_bytes(),
        public_key_hash.as_ref(),
    ])
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    hashv(&[&tag_len(NODE_TAG), NODE_TAG, left.as_ref(), right.as_ref()])
}

/// The registered root of a tree: binds the wallet and the encoded key set.
pub fn registered_root(wallet: &[u8; 32], key_set: &EncodedKeySet, tree_root: &Hash) -> Hash {
    hashv(&[
        &tag_len(ROOT_TAG),
        ROOT_TAG,
        wallet,
        key_set.as_bytes(),
        tree_root.as_ref(),
    ])
}

/// Recomputes the tree root from a leaf, its index and its sibling path, or
/// `None` if `leaf_index` is not a leaf of the tree.
pub fn tree_root_from_proof(leaf: &Hash, leaf_index: usize, proof: &MerkleProof) -> Option<Hash> {
    if leaf_index >= NUM_LEAVES {
        return None;
    }
    let mut acc = *leaf;
    let mut idx = leaf_index;
    for sibling in proof {
        acc = if idx & 1 == 0 {
            node_hash(&acc, sibling)
        } else {
            node_hash(sibling, &acc)
        };
        idx >>= 1;
    }
    Some(acc)
}

/// For each level of the path of `leaf_index`, whether the sibling is the
/// root of a subtree of empty leaves, when keys take the first `num_keys`
/// leaves.
fn empty_siblings(leaf_index: usize, num_keys: usize) -> [bool; TREE_HEIGHT] {
    let mut idx = leaf_index;
    let mut width = 1usize;
    core::array::from_fn(|_| {
        // The first leaf of the sibling's subtree.
        let first = (idx ^ 1).saturating_mul(width);
        idx >>= 1;
        width = width.saturating_mul(2);
        first >= num_keys
    })
}

/// The siblings of `proof` that [`expand_proof`] cannot compute, from the
/// leaf upwards.
pub fn compact_proof(
    leaf_index: usize,
    num_keys: usize,
    proof: &MerkleProof,
) -> impl Iterator<Item = &Hash> {
    proof
        .iter()
        .zip(empty_siblings(leaf_index, num_keys))
        .filter_map(|(sibling, empty)| (!empty).then_some(sibling))
}

/// The proof of `leaf_index` whose siblings that are not roots of empty
/// subtrees are the 32-byte hashes of `compact`, or `None` if `compact` is
/// not exactly those.
pub fn expand_proof(leaf_index: usize, num_keys: usize, compact: &[u8]) -> Option<MerkleProof> {
    let (siblings, []) = compact.as_chunks::<{ core::mem::size_of::<Hash>() }>() else {
        return None;
    };
    let mut siblings = siblings.iter();
    let mut proof = [EMPTY_LEAF; TREE_HEIGHT];
    // The root of a subtree of empty leaves at the current level.
    let mut empty_root = EMPTY_LEAF;
    for (sibling, empty) in proof.iter_mut().zip(empty_siblings(leaf_index, num_keys)) {
        *sibling = if empty {
            empty_root
        } else {
            Hash::new_from_array(*siblings.next()?)
        };
        empty_root = node_hash(&empty_root, &empty_root);
    }
    siblings.next().is_none().then_some(proof)
}

/// The check the patched runtime makes before accepting a key for `wallet`:
/// the key set commits to a key of `scheme`, and the key's leaf, at the
/// index the key set assigns it, leads through `proof` to a tree whose
/// registered root is `root`.
pub fn verify_key(
    root: &Hash,
    wallet: &[u8; 32],
    key_set: &EncodedKeySet,
    scheme: SchemeId,
    public_key_hash: &Hash,
    proof: &MerkleProof,
) -> bool {
    let Some(leaf_index) = key_set.leaf_index(scheme) else {
        return false;
    };
    let leaf = leaf_hash(scheme, public_key_hash);
    let Some(tree_root) = tree_root_from_proof(&leaf, leaf_index, proof) else {
        return false;
    };
    registered_root(wallet, key_set, &tree_root) == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_verification() {
        // ML-DSA-44 and FN-DSA-R3-512: leaf 1 is the FN-DSA key. Hand-build
        // its path: sibling leaf 0 at level 0, then arbitrary siblings above.
        let set = [2, 1, 1, 1, 2];
        let set = EncodedKeySet::parse(&set).unwrap();
        let wallet = [5; 32];
        let pk = public_key_hash(b"pk");
        let l0 = Hash::new_from_array([1u8; 32]);
        let l1 = leaf_hash(SchemeId::FnDsaR3_512, &pk);
        let mut proof = [Hash::new_from_array([7u8; 32]); TREE_HEIGHT];
        proof[0] = l0;
        let mut tree_root = node_hash(&l0, &l1);
        for sib in &proof[1..] {
            tree_root = node_hash(&tree_root, sib);
        }
        assert_eq!(tree_root_from_proof(&l1, 1, &proof), Some(tree_root));
        assert_eq!(tree_root_from_proof(&l1, NUM_LEAVES, &proof), None);
        let root = registered_root(&wallet, &set, &tree_root);
        let verify = |wallet: &[u8; 32], set: &EncodedKeySet, scheme, pk: &Hash| {
            verify_key(&root, wallet, set, scheme, pk, &proof)
        };
        assert!(verify(&wallet, &set, SchemeId::FnDsaR3_512, &pk));
        // Another wallet, key, scheme or key set does not verify.
        assert!(!verify(&[6; 32], &set, SchemeId::FnDsaR3_512, &pk));
        let other_pk = public_key_hash(b"other");
        assert!(!verify(&wallet, &set, SchemeId::FnDsaR3_512, &other_pk));
        assert!(!verify(&wallet, &set, SchemeId::MlDsa44, &pk));
        assert!(!verify(&wallet, &set, SchemeId::FnDsaR3_1024, &pk));
        // FN-DSA-R3-512 stays at leaf 1, so only the root's commitment to
        // the key set rejects this.
        let other = [3, 1, 1, 1, 2, 1, 3];
        let other = EncodedKeySet::parse(&other).unwrap();
        assert!(!verify(&wallet, &other, SchemeId::FnDsaR3_512, &pk));
    }

    /// Builds the tree of `leaves` and returns its root and the proof of
    /// `leaf_index`.
    fn tree(leaves: &[Hash], leaf_index: usize) -> (Hash, MerkleProof) {
        let mut level = [EMPTY_LEAF; NUM_LEAVES];
        level[..leaves.len()].copy_from_slice(leaves);
        let mut idx = leaf_index;
        let proof = core::array::from_fn(|_| {
            let sibling = level[idx ^ 1];
            // Only the first half, quarter and so on of `level` is the tree.
            let below = level;
            for (node, pair) in level.iter_mut().zip(below.chunks(2)) {
                *node = node_hash(&pair[0], &pair[1]);
            }
            idx /= 2;
            sibling
        });
        (level[0], proof)
    }

    #[test]
    fn compact_proofs_leave_out_empty_subtrees() {
        let leaves: [Hash; NUM_LEAVES] =
            core::array::from_fn(|i| leaf_hash(SchemeId::MlDsa44, &public_key_hash(&[i as u8])));
        // (keys, leaf, siblings kept)
        for (num_keys, leaf_index, kept) in [
            (1, 0, 0),
            (2, 0, 1),
            (2, 1, 1),
            (3, 0, 2),
            (3, 2, 1),
            (4, 3, 2),
            (5, 0, 3),
            (5, 4, 1),
            (17, 16, 1),
            (17, 0, 5),
            (NUM_LEAVES, NUM_LEAVES - 1, 5),
        ] {
            let (root, proof) = tree(&leaves[..num_keys], leaf_index);
            assert_eq!(
                tree_root_from_proof(&leaves[leaf_index], leaf_index, &proof),
                Some(root)
            );
            let mut compact = [0u8; 32 * (TREE_HEIGHT + 1)];
            let mut len = 0;
            for sibling in compact_proof(leaf_index, num_keys, &proof) {
                compact[len..len + 32].copy_from_slice(sibling.as_bytes());
                len += 32;
            }
            assert_eq!(len, 32 * kept, "{num_keys} keys, leaf {leaf_index}");
            assert_eq!(
                expand_proof(leaf_index, num_keys, &compact[..len]),
                Some(proof)
            );
            // A sibling too many, too few, or cut short.
            assert_eq!(
                expand_proof(leaf_index, num_keys, &compact[..len + 1]),
                None
            );
            assert_eq!(
                expand_proof(leaf_index, num_keys, &compact[..len + 32]),
                None
            );
            if kept > 0 {
                assert_eq!(
                    expand_proof(leaf_index, num_keys, &compact[..len - 32]),
                    None
                );
            }
        }
    }

    /// The tags are length-prefixed: computed independently with Python's
    /// `hashlib`.
    #[cfg(feature = "alloc")]
    #[test]
    fn hashes_use_length_prefixed_tags() {
        assert_eq!(
            hex::encode(node_hash(&EMPTY_LEAF, &EMPTY_LEAF)),
            "18eec22946d429680b2888948213af05560bfbd60004f0f9e64f4d78e3baa7dc"
        );
        assert_eq!(
            hex::encode(leaf_hash(
                SchemeId::FnDsaR3_512,
                &Hash::new_from_array([9; 32])
            )),
            "1e0bb01a6ec42b8436b5707b454a4e3a5bc6e2448976f42efcd3eaef3e999d9e"
        );
        let set = [3, 1, 1, 1, 2, 1, 3];
        assert_eq!(
            hex::encode(registered_root(
                &[1; 32],
                &EncodedKeySet::parse(&set).unwrap(),
                &Hash::new_from_array([2; 32])
            )),
            "47f232aa2c7c2e89a86cff856c4c6db1c083fdf3c12c7f9471f3d9a969a86c05"
        );
    }

    #[test]
    fn leaf_binds_scheme() {
        let pk = public_key_hash(b"pk");
        assert_ne!(
            leaf_hash(SchemeId::MlDsa44, &pk),
            leaf_hash(SchemeId::MlDsa65, &pk)
        );
    }
}
