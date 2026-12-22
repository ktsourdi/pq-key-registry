//! Authorizing `update` and `close`: the ML-DSA-44 key of the registered
//! root signs what the instruction does.

use {
    crate::{session::Session, verbose::veprintln},
    clap::Args,
    solana_pq_key_registry_cli_common::{import::read_base64_file, read_key_file},
    solana_pq_key_registry_interface::{
        authorization::{self, Authorization, SCHEME},
        merkle::MerkleProof,
        state::Registry,
    },
    solana_pq_key_registry_keys::{
        backend::{RustCryptoBackend, SignatureBackend},
        keyfile::encode_base64,
        keyset::KeySet,
        tree::{checked_commitment, Commitment},
    },
    std::path::PathBuf,
};

/// The authorization of an `Update` or a `Close`, with what shows that its
/// key is of the registered root: the root's key set and the proof of the
/// key's leaf.
pub(crate) struct Authorized {
    pub authorization: Authorization,
    pub key_set: KeySet,
    pub proof: MerkleProof,
    /// The last slot the authorization is good in.
    pub expiry_slot: u64,
}

/// When an authorization expires.
pub(crate) struct Expiry {
    /// The last slot the authorization is good in.
    pub slot: u64,
    /// The authorization's lifetime, as it and its message name it.
    pub lifetime: [u8; 4],
}

/// The keys of the registered root, whose ML-DSA-44 key authorizes the
/// instruction.
#[derive(Args)]
#[command(next_help_heading = "Authorization")]
pub(crate) struct AuthorizationArgs {
    /// Key file of the registered root, as `register` or `update` wrote it.
    /// Default: the registered root is rebuilt from the wallet seed and
    /// `--registered-keys`.
    #[arg(long, value_name = "FILE", conflicts_with = "registered_keys")]
    registered_key_file: Option<PathBuf>,
    /// Key set of the registered root, all of it derived from the wallet
    /// seed. Default: one ML-DSA-44, one FN-DSA-R3-512 and one
    /// SLH-DSA-SHA2-128s key.
    #[arg(long, value_name = "KEYS")]
    registered_keys: Option<KeySet>,
    /// The authorization signature, made elsewhere: a file holding the base64
    /// signature of the authorization message by the ML-DSA-44 key of the
    /// registered root. For a root whose ML-DSA-44 key does not derive from
    /// the wallet seed. Without it, the command prints the message to sign.
    #[arg(long, value_name = "FILE")]
    authorization_signature: Option<PathBuf>,
    /// How many slots after the current one the authorization is good for: a
    /// transaction that did not land cannot be sent by someone else after.
    /// Default: 150, about 30 seconds. Pass more if signing takes longer. The
    /// command prints the slot the authorization expires after, for
    /// `--authorization-expiry`.
    #[arg(
        long,
        value_name = "SLOTS",
        value_parser = clap::value_parser!(u64).range(1..),
        conflicts_with = "authorization_expiry"
    )]
    authorization_lifetime: Option<u64>,
    /// Last slot the authorization is good in, in place of
    /// `--authorization-lifetime`. Pass the same slot in every run of one
    /// command (with `--authorization-signature` or `--signer`), so that each
    /// run builds the same authorization.
    #[arg(long, value_name = "SLOT")]
    authorization_expiry: Option<u64>,
}

/// How many slots after the current one an authorization is good for by
/// default: as long as a recent blockhash lasts.
const DEFAULT_LIFETIME_SLOTS: u64 = 150;

impl AuthorizationArgs {
    /// The keys of the root registered in `reg`.
    fn registered(&self, s: &Session, reg: &Registry) -> Result<Commitment, String> {
        let c = match &self.registered_key_file {
            Some(path) => read_key_file(path)?
                .commitment()
                .map_err(|e| e.to_string())?,
            None => {
                let seed = s.seed.as_ref().ok_or(
                    "this wallet has no seed to rebuild the registered root from: give \
                     --registered-key-file",
                )?;
                let key_set = self.registered_keys.clone().unwrap_or_default();
                veprintln!("rebuilding the registered root ({key_set})...");
                checked_commitment(&RustCryptoBackend, seed, &key_set).map_err(|e| e.to_string())?
            }
        };
        if c.wallet != s.wallet.to_bytes() || c.root() != reg.root {
            return Err(match &self.registered_key_file {
                Some(path) => format!(
                    "{} is not the key file of the registered root",
                    path.display()
                ),
                None => format!(
                    "the registered root is not the root of the wallet seed with the keys {}: \
                     give its key file with --registered-key-file, or its key set with \
                     --registered-keys",
                    c.key_set
                ),
            });
        }
        Ok(c)
    }

    /// When an authorization for `reg` expires: after the slot
    /// `--authorization-expiry`, which must not have passed, else
    /// `--authorization-lifetime` or [`DEFAULT_LIFETIME_SLOTS`] slots after
    /// the current one.
    pub(crate) fn expiry(&self, s: &Session, reg: &Registry) -> Result<Expiry, String> {
        let now = s.client.slot()?;
        let slot = match self.authorization_expiry {
            Some(slot) if slot < now => {
                return Err(format!(
                    "--authorization-expiry {slot} has passed: the current slot is {now}"
                ))
            }
            Some(slot) => slot,
            None => now.saturating_add(
                self.authorization_lifetime
                    .unwrap_or(DEFAULT_LIFETIME_SLOTS),
            ),
        };
        let lifetime = authorization::lifetime(reg, slot).ok_or_else(|| {
            format!(
                "an authorization cannot expire at slot {slot}: at most {} slots after slot {}, \
                 which the registry was created or last updated in",
                u32::MAX,
                u64::from_le_bytes(reg.updated_slot)
            )
        })?;
        veprintln!("authorization expires after slot {slot} (current slot {now})");
        Ok(Expiry { slot, lifetime })
    }

    /// The authorization, good until `expiry`, of the instruction whose
    /// message is `message`, by the ML-DSA-44 key of the root registered in
    /// `reg`. The signature is `--authorization-signature` if given, else
    /// made with the key derived from the wallet seed.
    pub(crate) fn authorize(
        &self,
        s: &Session,
        reg: &Registry,
        expiry: &Expiry,
        message: &[u8],
    ) -> Result<Authorized, String> {
        let c = self.registered(s, reg)?;
        let signature = match &self.authorization_signature {
            Some(path) => {
                let signature = read_base64_file(path)?;
                let key = &c.authorizing_key().public_key;
                if !RustCryptoBackend.verify(SCHEME, key, message, &signature) {
                    return Err(format!(
                        "{}: not the {} key's signature of the authorization message \
                         (base64):\n{}\nThe message names its expiry slot: pass the \
                         `--authorization-expiry` of the run that printed the signed message",
                        path.display(),
                        SCHEME.name(),
                        encode_base64(message)
                    ));
                }
                signature
            }
            None => self.sign(s, &c, expiry.slot, message)?,
        };
        let (authorization, proof) = c
            .authorization(&signature, expiry.lifetime)
            .map_err(|e| e.to_string())?;
        Ok(Authorized {
            authorization,
            key_set: c.key_set,
            proof,
            expiry_slot: expiry.slot,
        })
    }

    /// Signs `message`, which names `expiry_slot`, with the ML-DSA-44 key of
    /// `c`, if the wallet seed derives it.
    fn sign(
        &self,
        s: &Session,
        c: &Commitment,
        expiry_slot: u64,
        message: &[u8],
    ) -> Result<Vec<u8>, String> {
        let backend = RustCryptoBackend;
        let key = c.authorizing_key();
        if let Some(seed) = s.seed.as_ref().filter(|_| !key.imported) {
            let pair = backend
                .keypair_from_seed(SCHEME, &seed.keygen_seed(SCHEME))
                .map_err(|e| e.to_string())?;
            if pair.public_key == key.public_key {
                return backend
                    .sign(SCHEME, &pair.secret_key, message)
                    .map_err(|e| e.to_string());
            }
        }
        Err(format!(
            "the {name} key of the registered root does not derive from the wallet seed here. \
             Its holder signs the authorization message (base64):\n{}\nfor example with \
             `solana-pq-keys sign --scheme {SCHEME} --secret-key FILE --message FILE`. Then run \
             the same command with `--authorization-signature SIGNATURE_FILE \
             --authorization-expiry {expiry_slot}`, by slot {expiry_slot}. If signing takes \
             longer, start again with a later `--authorization-expiry`",
            encode_base64(message),
            name = SCHEME.name(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use {crate::Cli, clap::Parser};

    #[test]
    fn authorization_flags_fit_update_and_close() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let ok = |cmd: &str, extra: &[&str]| {
            Cli::try_parse_from(["x", cmd, "--wallet-address", a].iter().chain(extra)).is_ok()
        };
        for cmd in ["update", "close"] {
            assert!(ok(cmd, &["--registered-key-file", "f"]), "{cmd}");
            assert!(ok(cmd, &["--registered-keys", "0x0101,0x0201"]), "{cmd}");
            assert!(ok(cmd, &["--authorization-signature", "f"]), "{cmd}");
            assert!(ok(cmd, &["--authorization-expiry", "9"]), "{cmd}");
            assert!(ok(cmd, &["--authorization-lifetime", "300"]), "{cmd}");
            assert!(!ok(cmd, &["--authorization-lifetime", "0"]), "{cmd}");
            // A lifetime counts from the current slot, an expiry names a slot.
            assert!(
                !ok(
                    cmd,
                    &[
                        "--authorization-lifetime",
                        "300",
                        "--authorization-expiry",
                        "9"
                    ]
                ),
                "{cmd}"
            );
            // One key per scheme.
            assert!(!ok(cmd, &["--registered-keys", "0x0101,0x0101"]), "{cmd}");
            // One root has one key set.
            assert!(
                !ok(
                    cmd,
                    &[
                        "--registered-key-file",
                        "f",
                        "--registered-keys",
                        "0x0101,0x0201"
                    ]
                ),
                "{cmd}"
            );
        }
        // `register` has no registered root to authorize with.
        assert!(!ok("register", &["--registered-keys", "0x0101,0x0201"]));
    }
}
