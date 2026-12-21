//! The wallet: a keypair file, a mnemonic, or an address only.

use {
    crate::secret::{read_line_secret, read_private_file, PassphraseArg},
    clap::{ArgGroup, Args},
    solana_address::Address,
    solana_derivation_path::DerivationPath,
    solana_keypair::{seed_derivable::keypair_from_seed_and_derivation_path, Keypair},
    solana_pq_key_registry_keys::derive::WalletSeed,
    solana_signer::Signer,
    std::path::{Path, PathBuf},
    zeroize::Zeroizing,
};

/// The wallet: a keypair file, or a BIP39 mnemonic and an account index. Its
/// ed25519 seed is what the PQ keys are derived from (see docs/PROTOCOL.md).
/// A wallet whose seed this tool cannot read is given by `--wallet-address`:
/// every key must then be imported, the lock must come from a passphrase, and
/// the transaction is signed elsewhere.
///
/// The mnemonic and the BIP39 passphrase are never command-line arguments,
/// which would leak into shell history and the process list: each is asked for
/// on the terminal (`ASK`) or read from a file only its owner can read.
#[derive(Args)]
#[command(next_help_heading = "Wallet")]
#[command(group = ArgGroup::new("wallet_source")
    .required(true)
    .args(["keypair", "wallet_address", "mnemonic"]))]
pub struct WalletArgs {
    /// Wallet keypair file (`solana-keygen` JSON). Use this for wallets
    /// without a derivation path, such as those from `solana-keygen new`.
    #[arg(long)]
    pub keypair: Option<PathBuf>,
    /// The address of a wallet whose seed this tool cannot read, such as a
    /// hardware wallet. Needs `--import-key` for every key.
    #[arg(long, value_parser = parse_wallet_address)]
    pub wallet_address: Option<Address>,
    /// The wallet's BIP39 mnemonic (English): `ASK` asks for it on the
    /// terminal, anything else is a file that holds the words (only you can
    /// read it). The wallet is derived at Solana path
    /// `m/44'/501'/<account-index>'/0'`.
    #[arg(long, value_name = "ASK|FILE")]
    pub mnemonic: Option<PassphraseArg>,
    /// BIP39 passphrase ("25th word"), if the wallet uses one: `ASK` or the
    /// file whose first line it is. Without it, the passphrase is empty.
    #[arg(long, value_name = "ASK|FILE", conflicts_with_all = ["keypair", "wallet_address"])]
    pub bip39_passphrase: Option<PassphraseArg>,
    /// Account index of the derivation path, with `--mnemonic`.
    #[arg(long, default_value_t = 0, conflicts_with_all = ["keypair", "wallet_address"])]
    pub account_index: u32,
}

/// Reads a Solana keypair file (`solana-keygen` JSON).
pub fn read_keypair(path: &Path) -> Result<Keypair, String> {
    solana_keypair::read_keypair_file(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A wallet address is an ed25519 public key. An off-curve address, such as a
/// PDA, cannot sign, so the transaction could never be completed.
fn parse_wallet_address(s: &str) -> Result<Address, String> {
    let address: Address = s.parse().map_err(|e| format!("{e}"))?;
    if !address.is_on_curve() {
        return Err(format!(
            "{address} is off the ed25519 curve, so it cannot sign"
        ));
    }
    Ok(address)
}

impl WalletArgs {
    /// The wallet keypair: `--keypair`, else derived from `--mnemonic`.
    pub fn keypair(&self) -> Result<Keypair, String> {
        if let Some(path) = &self.keypair {
            return read_keypair(path);
        }
        let source = self
            .mnemonic
            .as_ref()
            .ok_or("this wallet is given by address only: it has no keypair")?;
        // A file may break the words over lines: only the words count.
        let words = Zeroizing::new(match source {
            PassphraseArg::File(path) => read_private_file(path)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            PassphraseArg::Ask => {
                let words = read_line_secret(source, "Mnemonic: ", false)?;
                words.split_whitespace().collect::<Vec<_>>().join(" ")
            }
        });
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, &*words)
            .map_err(|e| format!("invalid mnemonic: {e}"))?;
        let passphrase = match &self.bip39_passphrase {
            Some(arg) => read_line_secret(arg, "BIP39 passphrase: ", false)?,
            None => Zeroizing::new(String::new()),
        };
        let seed = Zeroizing::new(m.to_seed(&*passphrase));
        let path = DerivationPath::new_bip44(Some(self.account_index), Some(0));
        keypair_from_seed_and_derivation_path(&seed[..], Some(path)).map_err(|e| e.to_string())
    }

    /// The wallet address and its keypair, or `None` for a wallet given by
    /// address only. Loads the keypair once.
    pub fn load(&self) -> Result<(Address, Option<Keypair>), String> {
        match self.wallet_address {
            Some(address) => Ok((address, None)),
            None => {
                let keypair = self.keypair()?;
                Ok((keypair.pubkey(), Some(keypair)))
            }
        }
    }

    /// The wallet address and, unless it is given by address only, its seed.
    /// For commands that need no signer.
    pub fn identity(&self) -> Result<(Address, Option<WalletSeed>), String> {
        let (address, keypair) = self.load()?;
        Ok((address, keypair.as_ref().map(WalletSeed::from_keypair)))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_pq_key_registry_keys::{
            backend::RustCryptoBackend, keyfile::encode_base64, keyset::KeySet, tree,
        },
    };

    fn private_file(name: &str, text: &str, mode: u32) -> PathBuf {
        let path = std::env::temp_dir().join(format!("pq-wallet-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .unwrap();
        #[cfg(not(unix))]
        let _ = mode;
        path
    }

    #[test]
    fn mnemonic_to_root_vector() {
        // The words may span lines in the file.
        let file = private_file(
            "mnemonic",
            "abandon abandon abandon abandon abandon abandon\nabandon abandon abandon abandon \
             abandon about\n",
            0o600,
        );
        let wallet = WalletArgs {
            keypair: None,
            mnemonic: Some(PassphraseArg::File(file.clone())),
            bip39_passphrase: None,
            account_index: 0,
            wallet_address: None,
        }
        .keypair()
        .unwrap();
        let seed = WalletSeed::from_keypair(&wallet);
        let commitment =
            tree::checked_commitment(&RustCryptoBackend, &seed, &KeySet::default()).unwrap();
        // The well-known address of this mnemonic at m/44'/501'/0'/0'.
        assert_eq!(
            wallet.pubkey().to_string(),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert_eq!(
            encode_base64(commitment.root().as_ref()),
            "FPOSYQUte0dzIj7Gc/9dCoPf5fIZ/izA1rBtB/hrPqI="
        );
        let _ = std::fs::remove_file(file);
    }

    /// A mnemonic file others can read is refused, and a BIP39 passphrase
    /// file changes the wallet.
    #[cfg(unix)]
    #[test]
    fn mnemonic_file_must_be_private_and_the_passphrase_counts() {
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon about\n";
        let args = |m: PathBuf, p: Option<PathBuf>| WalletArgs {
            keypair: None,
            mnemonic: Some(PassphraseArg::File(m)),
            bip39_passphrase: p.map(PassphraseArg::File),
            account_index: 0,
            wallet_address: None,
        };
        let open = private_file("open", words, 0o644);
        assert!(args(open.clone(), None)
            .keypair()
            .unwrap_err()
            .contains("too open"));
        let m = private_file("words", words, 0o600);
        let p = private_file("pass", "TREZOR\n", 0o600);
        let plain = args(m.clone(), None).keypair().unwrap().pubkey();
        let with = args(m.clone(), Some(p.clone())).keypair().unwrap().pubkey();
        assert_ne!(plain, with);
        let bad = private_file("bad", "not a mnemonic\n", 0o600);
        assert!(args(bad.clone(), None)
            .keypair()
            .unwrap_err()
            .contains("invalid mnemonic"));
        for f in [open, m, p, bad] {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn wallet_address_must_be_on_curve() {
        let on_curve = Keypair::new().pubkey();
        assert_eq!(parse_wallet_address(&on_curve.to_string()), Ok(on_curve));
        let (pda, _) = Address::derive_program_address(&[b"x"], &Address::new_unique()).unwrap();
        assert!(parse_wallet_address(&pda.to_string()).is_err());
        assert!(parse_wallet_address("not an address").is_err());
    }

    /// Exactly one wallet source, and the mnemonic-only flags only with a
    /// mnemonic.
    #[test]
    fn wallet_source_flags_exclude_each_other() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            wallet: WalletArgs,
        }
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let ok = |args: &[&str]| Cli::try_parse_from(["x"].iter().chain(args)).is_ok();
        assert!(ok(&["--keypair", "k"]));
        assert!(ok(&["--wallet-address", a]));
        assert!(ok(&[
            "--mnemonic",
            "m",
            "--account-index",
            "1",
            "--bip39-passphrase",
            "ASK"
        ]));
        assert!(!ok(&[]));
        assert!(!ok(&["--keypair", "k", "--wallet-address", a]));
        assert!(!ok(&["--keypair", "k", "--mnemonic", "m"]));
        assert!(!ok(&["--wallet-address", a, "--mnemonic", "m"]));
        assert!(!ok(&["--wallet-address", a, "--bip39-passphrase", "p"]));
        assert!(!ok(&["--keypair", "k", "--account-index", "1"]));
    }
}
