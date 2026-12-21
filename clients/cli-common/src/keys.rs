//! The keys a command commits, and the key file.

use {
    crate::{import::ImportSpec, wallet::WalletArgs},
    clap::{Args, ValueEnum},
    solana_address::Address,
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keys::{
        backend::{RustCryptoBackend, SignatureBackend},
        derive::WalletSeed,
        kat,
        keyfile::{encode_base64, KeyFile},
        keyset::KeySet,
        tree::{self, Commitment},
    },
    std::{fs, io::Write, path::PathBuf, time::Instant},
};

/// What `--secret-dir` stores for each derived key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SecretFormat {
    /// The seed that the scheme's deterministic key generation takes (the
    /// HKDF output of docs/PROTOCOL.md): small, and it regenerates the secret
    /// key and the public key.
    #[default]
    Seed,
    /// The scheme's expanded secret key, ready to sign with.
    SecretKey,
}

impl SecretFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::SecretKey => "sk",
        }
    }
}

/// Which keys to derive, and for which wallet.
#[derive(Args)]
pub struct KeyArgs {
    #[command(flatten)]
    pub wallet: WalletArgs,
    /// Schemes to commit a key of: comma-separated scheme IDs in hex, each at
    /// most once, ML-DSA-44 (`0x0101`) among them (e.g. `0x0101,0x0301`).
    /// Defaults to ML-DSA-44, FN-DSA-R3-512 and SLH-DSA-SHA2-128s. Back up a
    /// non-default value with the wallet: it is needed to rebuild the root.
    #[arg(long, default_value_t = KeySet::default(), help_heading = "Keys")]
    pub keys: KeySet,
    /// Commit a key generated elsewhere instead of deriving it, as
    /// `SCHEME_ID:PUBLIC_KEY_FILE:SIGNATURE_FILE`; repeatable. For
    /// advanced use only: the wallet backup does not cover it, so keep the
    /// key file. See docs/PROTOCOL.md, "Imported keys".
    #[arg(long = "import-key", value_name = "SPEC", help_heading = "Keys")]
    pub import_keys: Vec<ImportSpec>,
    /// Write the wallet, key set, root and every public key to this JSON
    /// file (no secrets; proofs follow from the keys). Refuses to overwrite
    /// an existing file.
    #[arg(long, help_heading = "Keys")]
    pub key_file: Option<PathBuf>,
    /// Also write the secret of every derived key to this directory, one
    /// base64 file `SCHEME.seed` or `.sk` each (see `--secret-format`),
    /// so a key can be used without the wallet seed. Created owner-only; never
    /// overwrites. Imported keys are skipped: this tool never held them. These
    /// files are secrets: whoever reads one can sign with that key.
    /// Directory must not already exist; the command creates it.
    #[arg(long, value_name = "DIR", help_heading = "Keys")]
    pub secret_dir: Option<PathBuf>,
    /// What `--secret-dir` stores: `seed`, the input of the scheme's
    /// deterministic key generation, or `secret-key`, the expanded secret key.
    #[arg(
        long,
        value_enum,
        default_value_t,
        requires = "secret_dir",
        help_heading = "Keys"
    )]
    pub secret_format: SecretFormat,
}

impl KeyArgs {
    /// The only way this tool produces a root: derive and self-check every
    /// key of the wallet of `seed`. Fails first if the key file or the secret
    /// directory to write exists already, so that is found before anything is
    /// sent; the caller writes them with [`Self::write_outputs`] once the root
    /// is in use. With `verbose` it prints the self-check progress.
    pub fn checked_commitment(
        &self,
        address: &Address,
        seed: Option<&WalletSeed>,
        verbose: bool,
    ) -> Result<Commitment, String> {
        if let Some(path) = self.key_file.as_ref().filter(|p| p.exists()) {
            return Err(format!("{}: key file exists already", path.display()));
        }
        if let Some(dir) = self.secret_dir.as_ref().filter(|d| d.exists()) {
            return Err(format!(
                "{}: secret directory exists already",
                dir.display()
            ));
        }
        let schemes: Vec<SchemeId> = self.keys.schemes().collect();
        kat::check(&RustCryptoBackend, &schemes).map_err(|e| e.to_string())?;
        if verbose {
            eprintln!("self-checking {} keys ({})...", self.keys.len(), self.keys);
        }
        let start = Instant::now();
        let imported = self
            .import_keys
            .iter()
            .map(ImportSpec::load)
            .collect::<Result<Vec<_>, _>>()?;
        let c = tree::checked_commitment_with(
            &RustCryptoBackend,
            address.to_bytes(),
            seed,
            &self.keys,
            &imported,
        )
        .map_err(|e| format!("self-check failed: {e}"))?;
        if verbose {
            eprintln!("self-check ok ({:.2?})", start.elapsed());
        }
        Ok(c)
    }

    /// The scheme of every key this tool derives: all of the key set but the
    /// imported ones.
    fn derived_schemes(&self) -> Vec<SchemeId> {
        self.keys
            .schemes()
            .filter(|s| !self.import_keys.iter().any(|i| i.scheme == *s))
            .collect()
    }

    /// The file of the key of each of `schemes` under `--secret-dir`; none
    /// without it.
    fn secret_files(&self, schemes: &[SchemeId]) -> Vec<PathBuf> {
        let Some(dir) = &self.secret_dir else {
            return Vec::new();
        };
        schemes
            .iter()
            .map(|scheme| {
                dir.join(format!(
                    "{}.{}",
                    scheme.name(),
                    self.secret_format.extension()
                ))
            })
            .collect()
    }

    /// Writes what was asked for: the key file of `c`, and the secrets of
    /// its derived keys.
    pub fn write_outputs(&self, c: &Commitment, seed: Option<&WalletSeed>) -> Result<(), String> {
        self.write_key_file(c)?;
        self.write_secrets(seed)
    }

    /// Writes `--secret-dir`, if one was requested. Never overwrites.
    fn write_secrets(&self, seed: Option<&WalletSeed>) -> Result<(), String> {
        let Some(dir) = &self.secret_dir else {
            return Ok(());
        };
        let schemes = self.derived_schemes();
        if schemes.is_empty() {
            return Ok(());
        }
        let seed = seed.ok_or("--secret-dir needs the wallet seed to derive the keys from")?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        for (scheme, path) in schemes.iter().zip(self.secret_files(&schemes)) {
            let keygen_seed = seed.keygen_seed(*scheme);
            let secret = match self.secret_format {
                SecretFormat::Seed => keygen_seed,
                SecretFormat::SecretKey => {
                    RustCryptoBackend
                        .keypair_from_seed(*scheme, &keygen_seed)
                        .map_err(|e| e.to_string())?
                        .secret_key
                }
            };
            let text = zeroize::Zeroizing::new(encode_base64(&secret) + "\n");
            create_private(&path, text.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        eprintln!("wrote {} secret files to {}", schemes.len(), dir.display());
        Ok(())
    }

    /// Writes the key file of `c`, if one was requested. Never overwrites.
    pub fn write_key_file(&self, c: &Commitment) -> Result<(), String> {
        let Some(path) = &self.key_file else {
            return Ok(());
        };
        // The key file is as sensitive as a wallet backup: owner-only.
        create_private(path, KeyFile::from_commitment(c).to_json().as_bytes()).map_err(|e| {
            format!(
                "{}: {e}. Rebuild it with `solana-pq-keys root --key-file`.",
                path.display()
            )
        })?;
        eprintln!("wrote key file {}", path.display());
        Ok(())
    }
}

/// Creates `path` readable by its owner only and writes `bytes`. Never
/// overwrites.
pub fn create_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use {super::*, clap::Parser, solana_pq_key_registry_keys::keyfile::decode_base64};

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        keys: KeyArgs,
    }

    /// `--secret-dir` writes one owner-only file per derived key. A seed file
    /// regenerates exactly the secret key and public key of the `sk` file and
    /// the committed key, and nothing is overwritten.
    #[test]
    fn secret_dir_seed_regenerates_the_secret_key() {
        let base = std::env::temp_dir().join(format!("pq-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let words = base.join("words");
        fs::write(
            &words,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&words, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let args = |format: &str, dir: &str| {
            let cli = Cli::try_parse_from([
                "x",
                "--mnemonic",
                words.to_str().unwrap(),
                "--keys",
                "0x0101,0x0201",
                "--secret-dir",
                base.join(dir).to_str().unwrap(),
                "--secret-format",
                format,
            ])
            .unwrap();
            cli.keys
        };
        let run = |args: &KeyArgs| {
            let (address, seed) = args.wallet.identity().unwrap();
            let c = args
                .checked_commitment(&address, seed.as_ref(), false)
                .unwrap();
            args.write_outputs(&c, seed.as_ref()).unwrap();
            c
        };
        let c = run(&args("seed", "seeds"));
        run(&args("secret-key", "sks"));
        for key in &c.keys {
            let read = |dir: &str, ext: &str| {
                let path = base.join(dir).join(format!("{}.{ext}", key.scheme.name()));
                #[cfg(unix)]
                assert_eq!(
                    std::os::unix::fs::PermissionsExt::mode(
                        &fs::metadata(&path).unwrap().permissions()
                    ) & 0o777,
                    0o600
                );
                decode_base64(fs::read_to_string(path).unwrap().trim()).unwrap()
            };
            let seed = read("seeds", "seed");
            assert_eq!(seed.len(), key.scheme.keygen_seed_len());
            let kp = RustCryptoBackend
                .keypair_from_seed(key.scheme, &seed)
                .unwrap();
            assert_eq!(kp.public_key, key.public_key);
            assert_eq!(*kp.secret_key, read("sks", "sk"));
        }
        // A second run refuses to overwrite, before anything is derived.
        let again = args("seed", "seeds");
        let (address, seed) = again.wallet.identity().unwrap();
        assert!(again
            .checked_commitment(&address, seed.as_ref(), false)
            .err()
            .is_some_and(|e| e.contains("exists already")));
        let _ = fs::remove_dir_all(&base);
    }
}
