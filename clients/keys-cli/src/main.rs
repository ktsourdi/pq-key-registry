//! `solana-pq-keys` command line tool: key management that works offline,
//! like `solana-keygen` next to `solana`. It derives and self-checks the keys
//! of a wallet, prints their root, and can store their secrets. It has no
//! network code: registering the root is `solana-pq-key-registry`.

use {
    clap::{ArgGroup, Parser, Subcommand},
    solana_hash::Hash,
    solana_pq_key_registry_cli_common::{
        import::read_base64_file,
        keys::{create_private, KeyArgs},
        parse_root, read_key_file,
        secret::read_private_file,
    },
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keys::{
        backend::{os_random, RustCryptoBackend, SignatureBackend},
        kat,
        keyfile::{decode_base64, encode_base64},
        tree::SELF_CHECK_MESSAGE,
    },
    std::{
        fs,
        path::{Path, PathBuf},
        process::ExitCode,
    },
    zeroize::Zeroizing,
};

/// A scheme ID in hex, e.g. `0x0101`, for clap.
fn parse_scheme(s: &str) -> Result<SchemeId, String> {
    s.parse().map_err(|e| format!("{e}"))
}

#[derive(Parser)]
#[command(
    version,
    about = "Post-quantum key management, offline: derive, self-check and store keys. \
             Registering a root is `solana-pq-key-registry`"
)]
struct Cli {
    /// Also print the progress of the self-check.
    #[arg(long, short, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List supported signature schemes and their IDs.
    Schemes,
    /// Check the signature backend against every known-answer vector.
    Kat,
    /// Self-check every key and print the resulting root. With `--key-file`,
    /// also write the public keys; with `--secret-dir`, the secrets.
    Root(KeyArgs),
    /// Self-check every key and compare against an expected root.
    SelfCheck {
        #[command(flatten)]
        keys: KeyArgs,
        /// Expected root, base64.
        #[arg(long, value_parser = parse_root)]
        root: Hash,
    },
    /// Check a key file offline: rebuild the root from its keys. Needs no
    /// secret.
    CheckKeyFile {
        /// Path to the key file.
        path: PathBuf,
    },
    /// Make a key pair from fresh randomness, outside any wallet. Writes
    /// `PREFIX.pk` (public key) and `PREFIX.sk` (the secret key), in base64.
    /// The wallet's backup does not cover it: keep `PREFIX.sk`.
    NewKey {
        /// Signature scheme ID in hex, see `schemes`.
        #[arg(long, value_parser = parse_scheme)]
        scheme: SchemeId,
        /// Path prefix of the files. Never overwrites.
        #[arg(long)]
        out: String,
        /// Also write `PREFIX.sig`, the key's base64 signature of the
        /// self-check message, which `--import-key` needs.
        #[arg(long)]
        self_check_signature: bool,
    },
    /// Sign a message with a secret key made by `new-key`, and print the
    /// signature in base64.
    #[command(group(ArgGroup::new("signed").required(true).args(["message", "self_check"])))]
    Sign {
        /// Signature scheme ID in hex, see `schemes`.
        #[arg(long, value_parser = parse_scheme)]
        scheme: SchemeId,
        /// File with the base64 secret key.
        #[arg(long)]
        secret_key: PathBuf,
        /// File with the message to sign, in base64 on one line, as
        /// `base64 -w0` writes it.
        #[arg(long)]
        message: Option<PathBuf>,
        /// Sign the self-check message instead of a file.
        #[arg(long)]
        self_check: bool,
    },
    /// Check a signature against a public key, offline: the self-check
    /// signature that `--import-key` needs, or a signature of a file. Prints
    /// `ok`, or fails.
    #[command(group(ArgGroup::new("signed").required(true).args(["message", "self_check"])))]
    Verify {
        /// Signature scheme ID in hex, see `schemes`.
        #[arg(long, value_parser = parse_scheme)]
        scheme: SchemeId,
        /// File with the base64 public key.
        #[arg(long)]
        public_key: PathBuf,
        /// File with the base64 signature.
        #[arg(long)]
        signature: PathBuf,
        /// File with the signed message, in base64 on one line, as
        /// `base64 -w0` writes it.
        #[arg(long)]
        message: Option<PathBuf>,
        /// Check a signature of the self-check message instead of a file.
        #[arg(long)]
        self_check: bool,
    },
}

/// Makes a key pair from fresh randomness and writes `PREFIX.pk` and
/// `PREFIX.sk`, and with `self_check_signature` also `PREFIX.sig`. Refuses to
/// overwrite.
fn new_key(scheme: SchemeId, prefix: &str, self_check_signature: bool) -> Result<(), String> {
    // Refuse if any of the three files exists, with the flag or without: a
    // `PREFIX.sig` left beside a new key pair would not verify against it.
    let pk_path = PathBuf::from(format!("{prefix}.pk"));
    let sig_path = PathBuf::from(format!("{prefix}.sig"));
    let sk_path = PathBuf::from(format!("{prefix}.sk"));
    if let Some(p) = [&pk_path, &sig_path, &sk_path]
        .into_iter()
        .find(|p| p.exists())
    {
        return Err(format!("{}: exists already", p.display()));
    }
    let backend = RustCryptoBackend;
    let mut seed = Zeroizing::new(vec![0u8; scheme.keygen_seed_len()]);
    os_random(&mut seed);
    let kp = backend
        .keypair_from_seed(scheme, &seed)
        .map_err(|e| e.to_string())?;
    let signature = backend
        .sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)
        .map_err(|e| e.to_string())?;
    if !backend.verify(scheme, &kp.public_key, SELF_CHECK_MESSAGE, &signature) {
        return Err("the new key does not verify its own signature".into());
    }
    let files: Vec<(&Path, &[u8])> = if self_check_signature {
        vec![
            (&pk_path, &kp.public_key),
            (&sig_path, &signature),
            (&sk_path, &kp.secret_key),
        ]
    } else {
        vec![(&pk_path, &kp.public_key), (&sk_path, &kp.secret_key)]
    };
    for (i, (path, bytes)) in files.iter().enumerate() {
        let text = Zeroizing::new(encode_base64(bytes) + "\n");
        if let Err(e) = create_private(path, text.as_bytes()) {
            // Leave no partial set: a public key without its secret key is
            // useless, and a rerun would refuse the files left behind.
            for (done, _) in &files[..i] {
                let _ = fs::remove_file(done);
            }
            return Err(format!("{}: {e}", path.display()));
        }
    }
    for (path, _) in &files {
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}

/// The base64 signature of the self-check message, or of the base64 file
/// `message`.
fn sign(scheme: SchemeId, secret_key: &Path, message: Option<&PathBuf>) -> Result<String, String> {
    let text = read_private_file(secret_key)?;
    let secret_key = Zeroizing::new(
        decode_base64(text.trim())
            .ok_or_else(|| format!("{}: not base64", secret_key.display()))?,
    );
    let message = match message {
        Some(path) => read_base64_file(path)?,
        None => SELF_CHECK_MESSAGE.to_vec(),
    };
    let signature = RustCryptoBackend
        .sign(scheme, &secret_key, &message)
        .map_err(|e| e.to_string())?;
    Ok(encode_base64(&signature))
}

/// Checks `signature` of the self-check message, or of the base64 file
/// `message`, against `public_key`.
fn verify(
    scheme: SchemeId,
    public_key: &PathBuf,
    signature: &PathBuf,
    message: Option<&PathBuf>,
) -> Result<(), String> {
    let public_key = read_base64_file(public_key)?;
    let signature = read_base64_file(signature)?;
    let message = match message {
        Some(path) => read_base64_file(path)?,
        None => SELF_CHECK_MESSAGE.to_vec(),
    };
    if public_key.len() != scheme.public_key_len() {
        return Err(format!(
            "the public key has {} bytes, a {} key has {}",
            public_key.len(),
            scheme.name(),
            scheme.public_key_len()
        ));
    }
    if !RustCryptoBackend.verify(scheme, &public_key, &message, &signature) {
        return Err("the signature does not verify".into());
    }
    Ok(())
}

fn run(cli: Cli) -> Result<(), String> {
    let verbose = cli.verbose;
    match cli.command {
        Command::Schemes => {
            for s in SchemeId::ALL {
                println!(
                    "{s}  {:<18} pk={:>5}B  sig<={:>5}B",
                    s.name(),
                    s.public_key_len(),
                    s.max_signature_len()
                );
            }
            Ok(())
        }
        Command::Kat => {
            kat::check_all(&RustCryptoBackend).map_err(|e| e.to_string())?;
            println!("ok: every scheme matches its known answers");
            Ok(())
        }
        Command::Root(args) => {
            let (address, seed) = args.wallet.identity()?;
            let c = args.checked_commitment(&address, seed.as_ref(), verbose)?;
            println!("{}", encode_base64(c.root().as_ref()));
            args.write_outputs(&c, seed.as_ref())
        }
        Command::SelfCheck { keys, root } => {
            let (address, seed) = keys.wallet.identity()?;
            let c = keys.checked_commitment(&address, seed.as_ref(), verbose)?;
            if c.root() != root {
                return Err("rebuilt root does not match expected root".into());
            }
            println!("ok");
            keys.write_outputs(&c, seed.as_ref())
        }
        Command::CheckKeyFile { path } => {
            let f = read_key_file(&path)?;
            println!("ok: {} keys ({}), root {}", f.keys.len(), f.key_set, f.root);
            println!("wallet: {}", f.wallet);
            Ok(())
        }
        Command::NewKey {
            scheme,
            out,
            self_check_signature,
        } => new_key(scheme, &out, self_check_signature),
        Command::Sign {
            scheme,
            secret_key,
            message,
            ..
        } => {
            println!("{}", sign(scheme, &secret_key, message.as_ref())?);
            Ok(())
        }
        Command::Verify {
            scheme,
            public_key,
            signature,
            message,
            ..
        } => {
            verify(scheme, &public_key, &signature, message.as_ref())?;
            println!("ok");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `new-key --self-check-signature` writes a key pair whose signature
    /// verifies, `sign` reproduces the self-check signature from the secret
    /// key, and `sign` refuses a message file that is not base64.
    #[test]
    fn new_key_then_sign() {
        let dir = std::env::temp_dir().join(format!("pq-new-key-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("k").display().to_string();
        let scheme = SchemeId::MlDsa44;
        new_key(scheme, &prefix, true).unwrap();
        let file = |ext: &str| PathBuf::from(format!("{prefix}.{ext}"));
        let pk = read_base64_file(&file("pk")).unwrap();
        let sig = read_base64_file(&file("sig")).unwrap();
        assert!(RustCryptoBackend.verify(scheme, &pk, SELF_CHECK_MESSAGE, &sig));
        // Signing is deterministic, so `sign` gives the same signature.
        assert_eq!(
            sign(scheme, &file("sk"), None).unwrap(),
            encode_base64(&sig)
        );
        // A second run refuses to overwrite.
        assert!(new_key(scheme, &prefix, true).is_err());
        // Another message gives another signature that verifies.
        fs::write(dir.join("m"), encode_base64(b"hello")).unwrap();
        let other = sign(scheme, &file("sk"), Some(&dir.join("m"))).unwrap();
        let other = solana_pq_key_registry_keys::keyfile::decode_base64(&other).unwrap();
        assert!(RustCryptoBackend.verify(scheme, &pk, b"hello", &other));
        // A message file that is not base64.
        fs::write(dir.join("raw"), "not base64!").unwrap();
        let err = sign(scheme, &file("sk"), Some(&dir.join("raw"))).unwrap_err();
        assert!(err.contains("not base64"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `verify` accepts what `new-key` and `sign` write, and refuses a wrong
    /// message, a message that is not base64, a tampered signature and a
    /// public key of the wrong scheme.
    #[test]
    fn verify_checks_the_signature_and_the_key() {
        let dir = std::env::temp_dir().join(format!("pq-verify-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("k").display().to_string();
        let scheme = SchemeId::MlDsa44;
        new_key(scheme, &prefix, true).unwrap();
        let file = |ext: &str| PathBuf::from(format!("{prefix}.{ext}"));
        // The self-check signature of `new-key`.
        verify(scheme, &file("pk"), &file("sig"), None).unwrap();
        // A signature of a file, made by `sign`.
        fs::write(dir.join("m"), encode_base64(b"hello")).unwrap();
        let sig = sign(scheme, &file("sk"), Some(&dir.join("m"))).unwrap();
        fs::write(dir.join("m.sig"), sig + "\n").unwrap();
        verify(
            scheme,
            &file("pk"),
            &dir.join("m.sig"),
            Some(&dir.join("m")),
        )
        .unwrap();
        // The same signature is not one of the self-check message.
        assert!(verify(scheme, &file("pk"), &dir.join("m.sig"), None).is_err());
        // Another message.
        fs::write(dir.join("other"), encode_base64(b"bye")).unwrap();
        assert!(verify(
            scheme,
            &file("pk"),
            &dir.join("m.sig"),
            Some(&dir.join("other"))
        )
        .is_err());
        // A message file that is not base64.
        fs::write(dir.join("raw"), "not base64!").unwrap();
        let err = verify(
            scheme,
            &file("pk"),
            &dir.join("m.sig"),
            Some(&dir.join("raw")),
        )
        .unwrap_err();
        assert!(err.contains("not base64"), "{err}");
        // A tampered signature.
        let mut bytes = read_base64_file(&file("sig")).unwrap();
        bytes[0] ^= 1;
        fs::write(dir.join("bad.sig"), encode_base64(&bytes)).unwrap();
        assert!(verify(scheme, &file("pk"), &dir.join("bad.sig"), None).is_err());
        // A public key of another scheme has the wrong length.
        let err = verify(SchemeId::MlDsa65, &file("pk"), &file("sig"), None).unwrap_err();
        assert!(err.contains("bytes"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Without `--self-check-signature`, `new-key` writes only the key pair,
    /// and the signature `sign --self-check` makes from it verifies.
    #[test]
    fn new_key_without_signature() {
        let dir = std::env::temp_dir().join(format!("pq-new-key-nosig-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("k").display().to_string();
        let scheme = SchemeId::MlDsa44;
        new_key(scheme, &prefix, false).unwrap();
        let file = |ext: &str| PathBuf::from(format!("{prefix}.{ext}"));
        assert!(file("pk").exists() && file("sk").exists());
        assert!(!file("sig").exists());
        fs::write(file("sig"), sign(scheme, &file("sk"), None).unwrap()).unwrap();
        verify(scheme, &file("pk"), &file("sig"), None).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `new-key` refuses a prefix whose `PREFIX.sig` exists, even without
    /// `--self-check-signature`: the old signature would sit beside a key pair
    /// it does not verify against.
    #[test]
    fn new_key_refuses_existing_signature() {
        let dir = std::env::temp_dir().join(format!("pq-new-key-oldsig-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("k").display().to_string();
        let file = |ext: &str| PathBuf::from(format!("{prefix}.{ext}"));
        fs::write(file("sig"), "old\n").unwrap();
        let err = new_key(SchemeId::MlDsa44, &prefix, false).unwrap_err();
        assert!(err.contains("exists already"), "{err}");
        assert!(!file("pk").exists() && !file("sk").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `verify`, like `sign`, needs exactly one of `--self-check` and
    /// `--message`, and the error without either names both.
    #[test]
    fn verify_needs_self_check_or_message() {
        for (cmd, key) in [("verify", "--public-key"), ("sign", "--secret-key")] {
            let parse = |extra: &[&str]| {
                let mut args = vec!["x", cmd, "--scheme", "0x0101", key, "k"];
                if cmd == "verify" {
                    args.extend_from_slice(&["--signature", "k.sig"]);
                }
                args.extend_from_slice(extra);
                Cli::try_parse_from(args)
            };
            assert!(parse(&["--self-check"]).is_ok());
            assert!(parse(&["--message", "m"]).is_ok());
            assert!(parse(&["--self-check", "--message", "m"]).is_err());
            let err = parse(&[]).err().unwrap().to_string();
            assert!(
                err.contains("--self-check") && err.contains("--message"),
                "{err}"
            );
        }
    }

    /// Malformed roots are refused by clap, before any work.
    #[test]
    fn roots_are_parsed_by_clap() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let root = encode_base64(&[7; 32]);
        let ok = |root: &str| {
            Cli::try_parse_from(["x", "self-check", "--wallet-address", a, "--root", root]).is_ok()
        };
        assert!(ok(&root));
        assert!(!ok("AAAA"));
        assert!(!ok("not base64!"));
    }
}
