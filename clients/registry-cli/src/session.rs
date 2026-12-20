//! The connection and signers of an on-chain command.

use {
    crate::{
        chain::{Auth, Client, NetArgs, OfflineArgs, Sent, SignerArgs},
        verbose::vprintln,
    },
    solana_address::Address,
    solana_keypair::Keypair,
    solana_pq_key_registry_cli_common::{keys::KeyArgs, wallet::WalletArgs},
    solana_pq_key_registry_interface::lock::LockNonce,
    solana_pq_key_registry_keys::{derive::WalletSeed, keyfile::encode_base64, tree::Commitment},
};

/// The connection and signers of an on-chain command.
pub(crate) struct Session {
    pub(crate) client: Client,
    pub(crate) wallet: Address,
    /// The wallet's keypair; `None` if it is signed for elsewhere.
    pub(crate) keypair: Option<Keypair>,
    /// The wallet's seed; `None` if this tool cannot read it.
    pub(crate) seed: Option<WalletSeed>,
    pub(crate) payer: Option<Keypair>,
    /// `--nonce-authority`: its address and, for a keypair file, the keypair.
    nonce_authority: Option<(Address, Option<Keypair>)>,
    offline: OfflineArgs,
}

impl Session {
    /// Loads the signers and connects. With `--verbose` it prints the wallet and
    /// its registry.
    pub(crate) fn open(
        net: &NetArgs,
        wallet: &WalletArgs,
        signer: &SignerArgs,
    ) -> Result<Self, String> {
        let (address, keypair) = wallet.load()?;
        let seed = keypair.as_ref().map(WalletSeed::from_keypair);
        let payer = signer.fee_payer()?;
        let nonce_authority = signer.nonce_authority()?;
        let client = Client::new(net)?;
        vprintln!("wallet:   {address}");
        vprintln!("registry: {}", client.registry_address(&address));
        Ok(Self {
            client,
            wallet: address,
            keypair,
            seed,
            payer,
            nonce_authority,
            offline: signer.offline.clone(),
        })
    }

    pub(crate) fn auth(&self) -> Auth<'_> {
        Auth {
            wallet: self.wallet,
            keypair: self.keypair.as_ref(),
            payer: self.payer.as_ref(),
            nonce_authority: self
                .nonce_authority
                .as_ref()
                .map(|(address, keypair)| (*address, keypair.as_ref())),
            offline: &self.offline,
        }
    }
}

/// The registry instruction a command sends.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    Register,
    Update,
    Close,
}

impl Kind {
    /// `update` and `close` contain the current unlock, which the protocol
    /// counts as public from the moment the transaction is broadcast. An
    /// unsent one already carries it, so it is exposed wherever the printed
    /// transaction goes, yet the lock is not rotated.
    pub(crate) fn reveals_unlock(self) -> bool {
        self != Kind::Register
    }
}

/// Prints the result of a transaction and tells whether it was sent. One
/// that was only signed is for a second run with `--signer`; `nonce` is the
/// new lock's, which that run needs to rebuild the same transaction.
pub(crate) fn report(sent: Sent, kind: Kind, done: &str, nonce: Option<&LockNonce>) -> bool {
    match sent {
        Sent::Confirmed(sig) => {
            println!("{done}: {sig}");
            true
        }
        Sent::SignOnly {
            blockhash,
            nonce: durable,
            message,
            signed,
            missing,
        } => {
            println!("not sent (--sign-only)");
            println!("blockhash: {blockhash}");
            if let Some(account) = durable {
                println!("nonce account: {account}");
            }
            println!("message to sign (base64): {message}");
            let rerun_flags = nonce.map_or_else(String::new, |n| {
                let n = encode_base64(n);
                println!("lock-nonce: {n}");
                format!(" --lock-nonce {n}")
            });
            for (key, sig) in &signed {
                println!("signed here: {key}={sig}");
            }
            for key in &missing {
                println!("missing: {key}");
            }
            let when = match durable {
                Some(_) => "Then, at any time until the nonce account is advanced,",
                None => "Then, within 30 seconds,",
            };
            println!(
                "Sign the message with each missing signer. {when} run the same command again \
                 without --sign-only, with `--blockhash {blockhash}{rerun_flags}` and one \
                 `--signer ADDRESS=SIGNATURE` (base58) per missing signer."
            );
            if let Some(account) = durable {
                println!(
                    "To cancel the signed transaction, advance the nonce account: \
                     `solana new-nonce {account}`"
                );
            }
            if kind.reveals_unlock() {
                println!(
                    "warning: this transaction contains the current unlock. Keep the message \
                     private until it is sent; if it is shown, logged or lost unsent, run \
                     `update` with a new lock to rotate it"
                );
            }
            false
        }
    }
}

/// Writes the key file and the secret files of `c` once `sent` is confirmed,
/// and reports the transaction. An unsent root is not in use, so its files
/// would describe a root that is not on chain.
pub(crate) fn finish(
    keys: &KeyArgs,
    sent: Sent,
    kind: Kind,
    done: &str,
    c: &Commitment,
    nonce: Option<&LockNonce>,
    seed: Option<&WalletSeed>,
) -> Result<(), String> {
    if report(sent, kind, done, nonce) {
        return keys.write_outputs(c, seed);
    }
    if keys.key_file.is_some() {
        println!(
            "no key file written: the root is not registered yet. After the transaction \
             is sent, rebuild it with `solana-pq-keys root --key-file` and the same keys"
        );
    }
    if keys.secret_dir.is_some() {
        println!(
            "no secret files written: the root is not registered yet. After the transaction \
             is sent, write them with `solana-pq-keys root --secret-dir` and the same keys"
        );
    }
    Ok(())
}
