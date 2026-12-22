//! Building the key tree and the offline self-check.

use {
    crate::{backend::SignatureBackend, derive::WalletSeed, keyset::KeySet, Error},
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        authorization::{Authorization, LEAF_INDEX, SCHEME},
        merkle::{leaf_hash, node_hash, public_key_hash, registered_root, MerkleProof, EMPTY_LEAF},
        scheme::{SchemeId, NUM_LEAVES, TREE_HEIGHT},
    },
};

/// Message signed during the self-check.
pub const SELF_CHECK_MESSAGE: &[u8] = b"solana-pq-key-registry/v1/self-check";

/// A full binary Merkle tree over [`NUM_LEAVES`] leaves.
pub struct KeyTree {
    /// `layers[0]` are the leaves, `layers[TREE_HEIGHT]` is `[tree_root]`.
    layers: Vec<Vec<Hash>>,
}

impl KeyTree {
    pub fn from_leaves(leaves: Vec<Hash>) -> Self {
        assert_eq!(leaves.len(), NUM_LEAVES);
        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            let next = layers
                .last()
                .unwrap()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| node_hash(&p[0], &p[1]))
                .collect();
            layers.push(next);
        }
        Self { layers }
    }

    /// The tree root; the registered root also binds the wallet and key set.
    pub fn tree_root(&self) -> Hash {
        self.layers[TREE_HEIGHT][0]
    }

    pub fn leaf(&self, index: usize) -> Hash {
        self.layers[0][index]
    }

    pub fn proof(&self, index: usize) -> MerkleProof {
        let mut proof = [Hash::default(); TREE_HEIGHT];
        let mut idx = index;
        for (level, p) in proof.iter_mut().enumerate() {
            *p = self.layers[level][idx ^ 1];
            idx >>= 1;
        }
        proof
    }
}

/// One committed public key and where it sits in the tree.
pub struct CommittedKey {
    pub scheme: SchemeId,
    pub leaf_index: usize,
    pub public_key: Vec<u8>,
    /// The key is [imported](ImportedKey), not derived from the wallet seed.
    pub imported: bool,
}

/// A key generated elsewhere (for example in an HSM), committed in place of a
/// derived one. Its holder signs [`SELF_CHECK_MESSAGE`] and the client
/// verifies the signature, as the client holds no secret key.
pub struct ImportedKey {
    pub scheme: SchemeId,
    pub public_key: Vec<u8>,
    /// The holder's signature of [`SELF_CHECK_MESSAGE`].
    pub self_check_signature: Vec<u8>,
}

/// The output of [`checked_commitment`]: the tree and every committed key.
pub struct Commitment {
    /// The wallet address the keys belong to.
    pub wallet: [u8; 32],
    pub key_set: KeySet,
    pub tree: KeyTree,
    pub keys: Vec<CommittedKey>,
}

impl Commitment {
    /// The root to register: binds the wallet, the key set and the tree.
    pub fn root(&self) -> Hash {
        root_of(&self.wallet, &self.key_set, &self.tree)
    }

    /// The ML-DSA-44 key, which authorizes `Update` and `Close`: every key
    /// set has it, at leaf 0.
    pub fn authorizing_key(&self) -> &CommittedKey {
        let key = &self.keys[LEAF_INDEX];
        debug_assert_eq!(key.scheme, SCHEME);
        key
    }

    /// The authorization of `Update` or `Close` by the ML-DSA-44 key, whose
    /// signature of the instruction's message is `signature`, with the
    /// [`Authorization::lifetime`] `lifetime` that the message names, and the
    /// proof of the key's leaf. The signature is not checked here.
    pub fn authorization(
        &self,
        signature: &[u8],
        lifetime: [u8; 4],
    ) -> Result<(Authorization, MerkleProof), Error> {
        let bad = |what: &str| Error::Backend(format!("{} key: {what}", SCHEME.name()));
        let key = self.authorizing_key();
        let authorization = Authorization {
            // Checked when the commitment was built.
            public_key: key.public_key[..]
                .try_into()
                .map_err(|_| bad("wrong public key length"))?,
            signature: signature
                .try_into()
                .map_err(|_| bad("wrong signature length"))?,
            lifetime,
        };
        Ok((authorization, self.tree.proof(key.leaf_index)))
    }
}

/// The registered root of `tree` for `wallet` and `key_set`.
pub fn root_of(wallet: &[u8; 32], key_set: &KeySet, tree: &KeyTree) -> Hash {
    registered_root(wallet, &key_set.encoded(), &tree.tree_root())
}

/// Re-derives every key in `key_set`, checks its public-key length, signs
/// and verifies [`SELF_CHECK_MESSAGE`] with it, and returns the resulting
/// tree and public keys. Only a root obtained this way may be registered.
pub fn checked_commitment(
    backend: &impl SignatureBackend,
    wallet: &WalletSeed,
    key_set: &KeySet,
) -> Result<Commitment, Error> {
    checked_commitment_with(backend, wallet.address(), Some(wallet), key_set, &[])
}

/// Like [`checked_commitment`], with [imported](ImportedKey) keys.
///
/// Every key of `key_set` is either listed in `imported`, whose public-key
/// length and self-check signature are verified, or derived from `seed`.
/// Without a seed (a wallet whose client cannot read it) every key must be
/// imported. `address` is the wallet the root binds, and must be the address
/// of `seed` if given.
pub fn checked_commitment_with(
    backend: &impl SignatureBackend,
    address: [u8; 32],
    seed: Option<&WalletSeed>,
    key_set: &KeySet,
    imported: &[ImportedKey],
) -> Result<Commitment, Error> {
    if seed.is_some_and(|s| s.address() != address) {
        return Err(Error::InconsistentImportedKey(
            "the seed does not belong to the wallet".into(),
        ));
    }
    for (n, i) in imported.iter().enumerate() {
        let at = format!("the {} key", i.scheme.name());
        if key_set.leaf_index(i.scheme).is_none() {
            return Err(Error::InconsistentImportedKey(format!(
                "{at} is not in the key set"
            )));
        }
        if imported[..n].iter().any(|j| j.scheme == i.scheme) {
            return Err(Error::InconsistentImportedKey(format!(
                "{at} is given twice"
            )));
        }
    }
    let mut leaves = vec![EMPTY_LEAF; NUM_LEAVES];
    let mut keys = Vec::with_capacity(key_set.len());
    for (i, scheme) in key_set.leaves() {
        let given = imported.iter().find(|j| j.scheme == scheme);
        let (public_key, signature) = match (given, seed) {
            (Some(j), _) => (j.public_key.clone(), j.self_check_signature.clone()),
            (None, Some(seed)) => {
                let kp = backend.keypair_from_seed(scheme, &seed.keygen_seed(scheme))?;
                let sig = backend.sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)?;
                (kp.public_key, sig)
            }
            (None, None) => {
                return Err(Error::InconsistentImportedKey(format!(
                    "the {} key is neither imported nor derivable: no wallet seed",
                    scheme.name()
                )))
            }
        };
        if public_key.len() != scheme.public_key_len()
            || !backend.verify(scheme, &public_key, SELF_CHECK_MESSAGE, &signature)
        {
            return Err(Error::SelfCheckFailed(scheme));
        }
        leaves[i] = leaf_hash(scheme, &public_key_hash(&public_key));
        keys.push(CommittedKey {
            scheme,
            leaf_index: i,
            public_key,
            imported: given.is_some(),
        });
    }
    Ok(Commitment {
        wallet: address,
        key_set: key_set.clone(),
        tree: KeyTree::from_leaves(leaves),
        keys,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::test_util::MockBackend,
        solana_pq_key_registry_interface::merkle::verify_key,
    };

    #[test]
    fn proofs_and_wallet_separation() {
        let wallet = WalletSeed::new([42; 32]);
        let set = KeySet::new(SchemeId::ALL).unwrap();
        let c = checked_commitment(&MockBackend, &wallet, &set).unwrap();
        let root = c.root();

        let idx = set.leaf_index(SchemeId::FnDsaR3_512).unwrap();
        assert!(verify_key(
            &root,
            &wallet.address(),
            &set.encoded(),
            SchemeId::FnDsaR3_512,
            &public_key_hash(&c.keys[idx].public_key),
            &c.tree.proof(idx)
        ));
        assert_eq!(c.keys[idx].leaf_index, idx);
        // Leaves past the key set stay empty.
        assert_eq!(c.tree.leaf(set.len()), EMPTY_LEAF);

        // Deterministic, and each wallet has its own tree.
        assert_eq!(
            checked_commitment(&MockBackend, &wallet, &set)
                .unwrap()
                .root(),
            root
        );
        assert_ne!(
            checked_commitment(&MockBackend, &WalletSeed::new([43; 32]), &set)
                .unwrap()
                .root(),
            root
        );
        // The root binds the wallet and the key set, not just the tree.
        assert_ne!(root_of(&[1; 32], &set, &c.tree), root);
        let fewer = KeySet::new(set.schemes().filter(|s| *s != SchemeId::MlDsa87)).unwrap();
        assert_ne!(root_of(&wallet.address(), &fewer, &c.tree), root);
    }

    #[test]
    fn authorizations_carry_the_key_and_its_proof() {
        let wallet = WalletSeed::new([42; 32]);
        let set: KeySet = "0x0101,0x0201,0x0301".parse().unwrap();
        let c = checked_commitment(&MockBackend, &wallet, &set).unwrap();
        assert_eq!(c.authorizing_key().scheme, SCHEME);
        let signature = [7; SCHEME.max_signature_len()];
        let (a, proof) = c.authorization(&signature, [9; 4]).unwrap();
        assert_eq!(a.lifetime, [9; 4]);
        assert_eq!(a.public_key[..], c.keys[0].public_key);
        assert_eq!(a.signature, signature);
        let registry = solana_pq_key_registry_interface::state::Registry {
            account_version: 1,
            bump: 0,
            wallet: wallet.address(),
            root: c.root(),
            updated_slot: [0; 8],
        };
        assert_eq!(proof, c.tree.proof(0));
        // Three keys: the siblings of leaf 0 are leaf 1 and the node above
        // leaf 2, and the rest are roots of empty subtrees.
        let compact = [&proof[0].as_bytes()[..], &proof[1].as_bytes()[..]].concat();
        assert!(a.key_is_registered(&registry, &set.encoded(), &compact));
        assert!(!a.key_is_registered(&registry, &set.encoded(), &compact[..32]));
        // A signature of the wrong length.
        assert!(c.authorization(&signature[1..], [9; 4]).is_err());
    }

    #[test]
    fn dropping_a_scheme_keeps_other_leaves_valid() {
        // Deprecating Falcon is just a smaller key set: the remaining keys
        // are the same leaves, packed into new positions, under a new root.
        let wallet = WalletSeed::new([42; 32]);
        let full = KeySet::new(SchemeId::ALL).unwrap();
        let without_falcon = KeySet::new(
            full.schemes()
                .filter(|s| !matches!(s, SchemeId::FnDsaR3_512 | SchemeId::FnDsaR3_1024)),
        )
        .unwrap();
        let a = checked_commitment(&MockBackend, &wallet, &full).unwrap();
        let b = checked_commitment(&MockBackend, &wallet, &without_falcon).unwrap();
        assert_ne!(a.root(), b.root());
        let ia = full.leaf_index(SchemeId::SlhDsaSha2_128s).unwrap();
        let ib = without_falcon
            .leaf_index(SchemeId::SlhDsaSha2_128s)
            .unwrap();
        assert_ne!(ia, ib);
        assert_eq!(a.tree.leaf(ia), b.tree.leaf(ib));
        assert!(verify_key(
            &b.root(),
            &wallet.address(),
            &without_falcon.encoded(),
            SchemeId::SlhDsaSha2_128s,
            &public_key_hash(&b.keys[ib].public_key),
            &b.tree.proof(ib)
        ));
    }

    #[test]
    fn default_key_set_self_checks_with_real_backend() {
        use crate::backend::RustCryptoBackend;
        let wallet = WalletSeed::new([7; 32]);
        let set = KeySet::default();
        let c = checked_commitment(&RustCryptoBackend, &wallet, &set).unwrap();
        assert_eq!(c.keys.len(), 3);
        assert_ne!(
            checked_commitment(&RustCryptoBackend, &WalletSeed::new([8; 32]), &set)
                .unwrap()
                .root(),
            c.root()
        );
    }

    /// The holder side of an import: a key pair made elsewhere, with its
    /// self-check signature.
    fn import(scheme: SchemeId, secret: u8) -> ImportedKey {
        let kp = MockBackend
            .keypair_from_seed(scheme, &[secret; 32])
            .unwrap();
        let sig = MockBackend
            .sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)
            .unwrap();
        ImportedKey {
            scheme,
            public_key: kp.public_key,
            self_check_signature: sig,
        }
    }

    #[test]
    fn imported_keys_sit_beside_derived_ones() {
        let wallet = WalletSeed::new([42; 32]);
        let set: KeySet = "0x0101,0x0201,0x0301".parse().unwrap();
        let derived = checked_commitment(&MockBackend, &wallet, &set).unwrap();
        let key = import(SchemeId::FnDsaR3_512, 9);
        let pk = key.public_key.clone();
        let c =
            checked_commitment_with(&MockBackend, wallet.address(), Some(&wallet), &set, &[key])
                .unwrap();
        let flags: Vec<_> = c.keys.iter().map(|k| k.imported).collect();
        assert_eq!(flags, [false, true, false]);
        assert_eq!(c.keys[1].public_key, pk);
        // The imported key changes the root; the derived leaves stay.
        assert_ne!(c.root(), derived.root());
        assert_eq!(c.tree.leaf(0), derived.tree.leaf(0));
        assert_ne!(c.tree.leaf(1), derived.tree.leaf(1));
        assert_eq!(c.tree.leaf(2), derived.tree.leaf(2));
    }

    #[test]
    fn a_wallet_without_a_seed_imports_every_key() {
        let address = [5; 32];
        let set: KeySet = "0x0101,0x0201".parse().unwrap();
        let all = [
            import(SchemeId::MlDsa44, 1),
            import(SchemeId::FnDsaR3_512, 2),
        ];
        let c = checked_commitment_with(&MockBackend, address, None, &set, &all).unwrap();
        assert!(c.keys.iter().all(|k| k.imported));
        assert_eq!(c.wallet, address);
        // A key missing from the imports cannot be derived without a seed.
        assert!(checked_commitment_with(&MockBackend, address, None, &set, &all[..1]).is_err());
    }

    #[test]
    fn bad_imports_are_rejected() {
        let wallet = WalletSeed::new([42; 32]);
        let set: KeySet = "0x0101,0x0201".parse().unwrap();
        let run = |imported: &[ImportedKey]| {
            checked_commitment_with(
                &MockBackend,
                wallet.address(),
                Some(&wallet),
                &set,
                imported,
            )
        };
        assert!(run(&[import(SchemeId::MlDsa44, 1)]).is_ok());
        // A signature that does not verify against the public key.
        let mut k = import(SchemeId::MlDsa44, 1);
        k.self_check_signature[0] ^= 1;
        assert!(matches!(run(&[k]), Err(Error::SelfCheckFailed(_))));
        // A signature by another key.
        let mut k = import(SchemeId::MlDsa44, 1);
        k.self_check_signature = import(SchemeId::MlDsa44, 2).self_check_signature;
        assert!(run(&[k]).is_err());
        // A public key of the wrong length.
        let mut k = import(SchemeId::MlDsa44, 1);
        k.public_key.pop();
        assert!(run(&[k]).is_err());
        // A key outside the key set, and a key given twice.
        assert!(run(&[import(SchemeId::SlhDsaSha2_128s, 1)]).is_err());
        assert!(run(&[import(SchemeId::MlDsa44, 1), import(SchemeId::MlDsa44, 2)]).is_err());
        // A seed of another wallet.
        assert!(checked_commitment_with(&MockBackend, [1; 32], Some(&wallet), &set, &[]).is_err());
    }
}
