//! The key file: a JSON record of the key set and every committed public key.
//!
//! With it, a wallet can build a post-Q-day spend for any committed key
//! without re-running keygen, and it records the key set, so a custom key set
//! needs no separate backup. It holds no secrets, but it lists every public
//! key, so it should be kept private like the wallet backup.
//!
//! ```json
//! {
//!   "format": "solana-pq-key-registry/v1/keys",
//!   "wallet": "<base58 address>",
//!   "keySet": "0x0101,0x0201,0x0301",
//!   "root": "<base64>",
//!   "keys": [
//!     { "schemeId": "0x0101", "scheme": "MlDsa44", "publicKey": "<base64>", "imported": false },
//!     { "schemeId": "0x0201", "scheme": "FnDsaR3_512", "publicKey": "<base64>", "imported": true }
//!   ]
//! }
//! ```
//!
//! Byte strings are standard base64 with padding. [`KeyFile::verify`] checks a
//! file on its own: the keys are exactly the key set, and `root` is the root
//! rebuilt from them with every other leaf empty. The root binds `wallet`, so
//! a key file cannot be relabeled for another wallet. Proofs are not stored: they
//! follow from the listed keys. `imported` marks a key generated elsewhere;
//! it does not enter the root.

use {
    crate::{
        keyset::KeySet,
        tree::{Commitment, CommittedKey, KeyTree},
        Error,
    },
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    serde::{Deserialize, Serialize},
    solana_address::Address,
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        merkle::{leaf_hash, public_key_hash, EMPTY_LEAF},
        scheme::{SchemeId, NUM_LEAVES},
    },
};

pub const KEY_FILE_FORMAT: &str = "solana-pq-key-registry/v1/keys";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyFile {
    pub format: String,
    /// The wallet address (base58) the root is registered for.
    pub wallet: String,
    pub key_set: String,
    pub root: String,
    pub keys: Vec<KeyEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyEntry {
    pub scheme_id: String,
    /// The scheme's name ([`SchemeId::name`]); must match `scheme_id`.
    pub scheme: String,
    pub public_key: String,
    /// `true` for an imported key, `false` for a derived one. Not part of
    /// the root.
    pub imported: bool,
}

fn bad(msg: impl Into<String>) -> Error {
    Error::InvalidKeyFile(msg.into())
}

/// Standard base64 with padding, as byte strings are written in key files.
pub fn encode_base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Decodes standard base64 with padding.
pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    BASE64.decode(s).ok()
}

/// Decodes a 32-byte hash written in standard base64.
pub fn decode_hash(s: &str) -> Option<Hash> {
    decode_base64(s)?.try_into().ok().map(Hash::new_from_array)
}

impl KeyFile {
    /// The key file of `c`.
    pub fn from_commitment(c: &Commitment) -> Self {
        Self {
            format: KEY_FILE_FORMAT.into(),
            wallet: Address::new_from_array(c.wallet).to_string(),
            key_set: c.key_set.to_string(),
            root: encode_base64(c.root().as_ref()),
            keys: c
                .keys
                .iter()
                .map(|k| KeyEntry {
                    scheme_id: k.scheme.to_string(),
                    scheme: k.scheme.name().into(),
                    public_key: encode_base64(&k.public_key),
                    imported: k.imported,
                })
                .collect(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("key file serializes")
    }

    /// Parses and [verifies](Self::verify) a key file.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let f: Self = serde_json::from_str(json).map_err(|e| bad(e.to_string()))?;
        f.verify()?;
        Ok(f)
    }

    pub fn root(&self) -> Result<Hash, Error> {
        decode_hash(&self.root).ok_or_else(|| bad("root must be 32 bytes, base64"))
    }

    /// The wallet address.
    pub fn wallet(&self) -> Result<Address, Error> {
        self.wallet
            .parse()
            .map_err(|e| bad(format!("wallet {:?}: {e}", self.wallet)))
    }

    /// Checks the file without any secret: the format tag and wallet, that
    /// the keys are exactly the key set in canonical order, correctly
    /// labeled and with the right lengths, and that `root` is the root built
    /// from them with every other leaf empty.
    pub fn verify(&self) -> Result<(), Error> {
        self.commitment().map(|_| ())
    }

    /// The tree and keys of a [valid](Self::verify) file.
    pub fn commitment(&self) -> Result<Commitment, Error> {
        if self.format != KEY_FILE_FORMAT {
            return Err(bad(format!("unknown format {:?}", self.format)));
        }
        let wallet = self.wallet()?;
        let key_set: KeySet = self.key_set.parse()?;
        if self.keys.len() != key_set.len() {
            return Err(bad(format!(
                "{} keys listed, key set has {}",
                self.keys.len(),
                key_set.len()
            )));
        }
        let mut leaves = vec![EMPTY_LEAF; NUM_LEAVES];
        let mut keys = Vec::with_capacity(self.keys.len());
        for (entry, (leaf_index, scheme)) in self.keys.iter().zip(key_set.leaves()) {
            let at = format!("the {} key", scheme.name());
            if entry.scheme_id != scheme.to_string() || entry.scheme != scheme.name() {
                return Err(bad(format!("entry for {at} is out of order or mislabeled")));
            }
            let public_key = BASE64
                .decode(&entry.public_key)
                .map_err(|_| bad(format!("{at}: public key is not base64")))?;
            if public_key.len() != scheme.public_key_len() {
                return Err(bad(format!("{at}: wrong public key length")));
            }
            leaves[leaf_index] = leaf_hash(scheme, &public_key_hash(&public_key));
            keys.push(CommittedKey {
                scheme,
                leaf_index,
                public_key,
                imported: entry.imported,
            });
        }
        let c = Commitment {
            wallet: wallet.to_bytes(),
            key_set,
            tree: KeyTree::from_leaves(leaves),
            keys,
        };
        if c.root() != self.root()? {
            return Err(bad("root is not the root of the listed keys"));
        }
        Ok(c)
    }

    /// The entry for the key of `scheme`, if committed.
    pub fn entry(&self, scheme: SchemeId) -> Option<&KeyEntry> {
        let id = scheme.to_string();
        self.keys.iter().find(|e| e.scheme_id == id)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            derive::WalletSeed,
            keyset::KeySet,
            test_util::MockBackend,
            tree::{checked_commitment, root_of},
        },
    };

    #[test]
    fn key_file_roundtrip_and_tamper_detection() {
        let wallet = WalletSeed::new([3; 32]);
        let set: KeySet = "0x0101,0x0201,0x0301".parse().unwrap();
        let c = checked_commitment(&MockBackend, &wallet, &set).unwrap();
        let file = KeyFile::from_commitment(&c);
        let json = file.to_json();
        assert!(json.contains("\"keySet\"") && json.contains("\"publicKey\""));
        let parsed = KeyFile::from_json(&json).unwrap();
        assert_eq!(parsed, file);
        assert_eq!(parsed.wallet().unwrap().to_bytes(), wallet.address());
        assert_eq!(parsed.root().unwrap(), c.root());
        assert!(parsed.entry(SchemeId::SlhDsaSha2_128s).is_some());
        assert!(parsed.entry(SchemeId::MlDsa65).is_none());

        // A changed public key, label, order, number of keys, root or wallet is
        // rejected.
        let mut t = file.clone();
        let mut pk = c.keys[1].public_key.clone();
        pk[0] ^= 1;
        t.keys[1].public_key = encode_base64(&pk);
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.keys[0].scheme = SchemeId::MlDsa65.name().into();
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.keys.swap(0, 1);
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.keys.pop();
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.root = encode_base64(&[1; 32]);
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.wallet = "not base58".into();
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.wallet = solana_address::Address::new_from_array([1; 32]).to_string();
        assert!(t.verify().is_err());

        // A root that commits to an extra key in an unused leaf.
        let mut leaves = vec![EMPTY_LEAF; NUM_LEAVES];
        for k in &c.keys {
            leaves[k.leaf_index] = c.tree.leaf(k.leaf_index);
        }
        leaves[set.len()] = Hash::new_from_array([9; 32]);
        let mut t = file.clone();
        t.root =
            encode_base64(root_of(&wallet.address(), &set, &KeyTree::from_leaves(leaves)).as_ref());
        assert!(t.verify().is_err());

        // Unknown fields and the wallet are checked when parsing.
        let extra = json.replacen('{', "{\"extra\": 1,", 1);
        assert!(KeyFile::from_json(&extra).is_err());
        let no_wallet = json.replace(&format!("\"wallet\": \"{}\",", file.wallet), "");
        assert!(KeyFile::from_json(&no_wallet).is_err());
    }

    #[test]
    fn imported_flag_roundtrips_and_stays_out_of_the_root() {
        use crate::{
            backend::SignatureBackend,
            tree::{checked_commitment_with, ImportedKey, SELF_CHECK_MESSAGE},
        };
        let wallet = WalletSeed::new([3; 32]);
        let set: KeySet = "0x0101,0x0201".parse().unwrap();
        let kp = MockBackend
            .keypair_from_seed(SchemeId::FnDsaR3_512, &[9; 32])
            .unwrap();
        let key = ImportedKey {
            scheme: SchemeId::FnDsaR3_512,
            self_check_signature: MockBackend
                .sign(SchemeId::FnDsaR3_512, &kp.secret_key, SELF_CHECK_MESSAGE)
                .unwrap(),
            public_key: kp.public_key,
        };
        let c =
            checked_commitment_with(&MockBackend, wallet.address(), Some(&wallet), &set, &[key])
                .unwrap();
        let file = KeyFile::from_commitment(&c);
        let json = file.to_json();
        assert_eq!(json.matches("\"imported\": true").count(), 1);
        assert_eq!(KeyFile::from_json(&json).unwrap(), file);
        assert_eq!(json.matches("\"imported\": false").count(), 1);
        assert!(!file.keys[0].imported);
        assert!(file.keys[1].imported);

        // The flag is not committed: flipping it keeps the root valid.
        let mut t = file.clone();
        t.keys[1].imported = false;
        assert!(t.verify().is_ok());
    }
}
