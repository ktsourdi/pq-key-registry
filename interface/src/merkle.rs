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
