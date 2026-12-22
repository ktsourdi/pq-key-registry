//! `solana-pq-key-registry` command line tool: the on-chain commands. Key
//! generation and the offline checks are in `solana-pq-keys`, which never
//! talks to the network.

mod verbose;

mod authorize;
mod chain;
mod session;

use {
    chain::{Client, NetArgs, SignerArgs},
    clap::{Args, Parser, Subcommand},
    solana_address::Address,
    solana_hash::Hash,
    solana_pq_key_registry_cli_common::{
        keys::KeyArgs, parse_root, read_key_file, wallet::WalletArgs,
    },
    solana_pq_key_registry_interface::authorization::{close_message, update_message},
    solana_pq_key_registry_keys::keyfile::encode_base64,
    std::{path::PathBuf, process::ExitCode},
};

use crate::{
    authorize::AuthorizationArgs,
    session::{finish, report, Session},
    verbose::vprintln,
};

#[derive(Parser)]
#[command(
    version,
    about = "Post-quantum key registry: register, update, close and look up a wallet's root. \
Key generation and offline checks are in `solana-pq-keys`"
)]
struct Cli {
    /// Also print the wallet and registry addresses, the roots and the
    /// progress of the self-check.
    #[arg(long, short, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

/// Arguments of `register` and `update`.
#[derive(Args)]
struct SendArgs {
    #[command(flatten)]
    keys: KeyArgs,
    #[command(flatten)]
    net: NetArgs,
    #[command(flatten)]
    signer: SignerArgs,
}

/// Arguments of `update`: those of `register`, and the registered keys.
#[derive(Args)]
struct UpdateArgs {
    #[command(flatten)]
    send: SendArgs,
    #[command(flatten)]
    authorization: AuthorizationArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Self-check every key, then register the resulting root for the
    /// wallet.
    ///
    /// There is deliberately no way to pass a root in: the registered root is
    /// always the one this command has just rebuilt and self-checked.
    Register(SendArgs),
    /// Self-check every key, then replace the wallet's registered root with
    /// the resulting one. Takes no root as input, like `register`. The
    /// ML-DSA-44 key of the registered root authorizes it.
    Update(UpdateArgs),
    /// Delete the wallet's registry and reclaim its rent deposit. The wallet
    /// then has no registered root. The ML-DSA-44 key of the registered root
    /// authorizes it.
    Close {
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        wallet: WalletArgs,
        #[command(flatten)]
        signer: SignerArgs,
        /// Where the rent deposit goes. Default: the wallet.
        #[arg(long)]
        destination: Option<Address>,
        #[command(flatten)]
        authorization: AuthorizationArgs,
    },
    /// Show a wallet's registered root. Needs no secret. With `--key-file`
    /// or `--root`, fails unless the registered root matches.
    Status {
        #[command(flatten)]
        net: NetArgs,
        /// Wallet address. Default: the wallet recorded in `--key-file`.
        #[arg(long, required_unless_present = "key_file")]
        wallet: Option<Address>,
        /// Key file to compare against (it is verified first).
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Root to compare against, base64 (e.g. from `root`).
        #[arg(long, value_parser = parse_root)]
        root: Option<Hash>,
    },
}

fn register(args: SendArgs) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    if let Some(reg) = s.client.fetch(&s.wallet)? {
        return Err(format!(
            "already registered (root {}); use `update`",
            encode_base64(reg.root.as_ref())
        ));
    }
    s.client
        .check_authorization_fits(&s.wallet, &args.keys.keys)?;
    let c = args
        .keys
        .checked_commitment(&s.wallet, s.seed.as_ref(), verbose::is_verbose())?;
    let root = c.root();
    vprintln!("root:     {}", encode_base64(root.as_ref()));
    vprintln!("keys:     {}", args.keys.keys);
    let sent = s.client.create(&s.auth(), root)?;
    finish(&args.keys, sent, "registered", &c, s.seed.as_ref())
}

fn update(
    UpdateArgs {
        send: args,
        authorization,
    }: UpdateArgs,
) -> Result<(), String> {
    let s = Session::open(&args.net, &args.keys.wallet, &args.signer)?;
    let current = s
        .client
        .fetch(&s.wallet)?
        .ok_or("not registered; use `register`")?;
    s.client
        .check_authorization_fits(&s.wallet, &args.keys.keys)?;
    let c = args
        .keys
        .checked_commitment(&s.wallet, s.seed.as_ref(), verbose::is_verbose())?;
    let root = c.root();
    vprintln!("old root: {}", encode_base64(current.root.as_ref()));
    vprintln!("new root: {}", encode_base64(root.as_ref()));
    vprintln!("keys:     {}", args.keys.keys);
    if root == current.root {
        // Nothing to authorize: an `Update` to the same root would only cost
        // its fee and publish the authorizing public key.
        println!("root unchanged: nothing sent");
        if args.signer.sign_only() {
            // As in `finish`: otherwise the run without `--sign-only` would
            // fail, as it never overwrites what this one wrote.
            return Ok(());
        }
        return args.keys.write_outputs(&c, s.seed.as_ref());
    }
    s.client
        .wait_past_slot(u64::from_le_bytes(current.updated_slot))?;
    let expiry = authorization.expiry(&s, &current)?;
    let message =
        update_message(&s.client.program_id(), &current, &expiry.lifetime, &root).concat();
    let authorized = authorization.authorize(&s, &current, &expiry, &message)?;
    let sent = s.client.update(&s.auth(), root, authorized)?;
    finish(&args.keys, sent, "updated", &c, s.seed.as_ref())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Register(args) => register(args),
        Command::Update(args) => update(args),
        Command::Close {
            net,
            wallet,
            signer,
            destination,
            authorization,
        } => {
            let s = Session::open(&net, &wallet, &signer)?;
            let current = s.client.fetch(&s.wallet)?.ok_or("not registered")?;
            s.client
                .wait_past_slot(u64::from_le_bytes(current.updated_slot))?;
            let destination = destination.unwrap_or(s.wallet);
            let expiry = authorization.expiry(&s, &current)?;
            let message = close_message(
                &s.client.program_id(),
                &current,
                &expiry.lifetime,
                &destination.to_bytes(),
            )
            .concat();
            let authorized = authorization.authorize(&s, &current, &expiry, &message)?;
            let sent = s.client.close(&s.auth(), &destination, authorized)?;
            report(sent, &format!("closed, deposit sent to {destination}"));
            Ok(())
        }
        Command::Status {
            net,
            wallet,
            key_file,
            root,
        } => {
            let file = key_file.as_deref().map(read_key_file).transpose()?;
            let file_wallet = file
                .as_ref()
                .map(|f| f.wallet().map_err(|e| e.to_string()))
                .transpose()?;
            let wallet = match (wallet, file_wallet) {
                (Some(w), Some(fw)) if w != fw => {
                    return Err(format!(
                        "--wallet {w} differs from the key file's wallet {fw}"
                    ))
                }
                (Some(w), _) | (None, Some(w)) => w,
                (None, None) => unreachable!("clap requires --wallet or --key-file"),
            };
            let client = Client::new(&net)?;
            println!("wallet:   {wallet}");
            println!("registry: {}", client.registry_address(&wallet));
            let registered = client.fetch(&wallet)?.map(|r| r.root);
            match registered {
                Some(r) => println!("root:     {}", encode_base64(r.as_ref())),
                None => println!("root:     (not registered)"),
            }
            let mut expected = Vec::new();
            if let (Some(path), Some(f)) = (&key_file, &file) {
                expected.push((
                    format!("key file {}", path.display()),
                    f.root().map_err(|e| e.to_string())?,
                ));
            }
            if let Some(r) = &root {
                expected.push(("--root".to_string(), *r));
            }
            for (what, want) in expected {
                if registered != Some(want) {
                    return Err(format!("registered root does not match {what}"));
                }
                println!("matches {what}");
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    verbose::set(cli.verbose);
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

    /// Malformed roots and signatures are refused by clap, before any work.
    #[test]
    fn roots_and_signatures_are_parsed_by_clap() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let root = encode_base64(&[7; 32]);
        let ok = |args: &[&str]| Cli::try_parse_from(args.iter()).is_ok();
        assert!(ok(&["x", "status", "--wallet", a, "--root", &root]));
        assert!(!ok(&["x", "status", "--wallet", a, "--root", "AAAA"]));
        assert!(!ok(&[
            "x",
            "status",
            "--wallet",
            a,
            "--root",
            "not base64!"
        ]));
    }

    /// `--sign-only` and `--signer` exclude each other, and
    /// `--nonce-authority` needs `--nonce`.
    #[test]
    fn sign_only_excludes_signer() {
        let a = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
        let ok = |extra: &[&str]| {
            Cli::try_parse_from(["x", "close", "--wallet-address", a].iter().chain(extra)).is_ok()
        };
        let sig = solana_signature::Signature::default().to_string();
        let signer = format!("{a}={sig}");
        assert!(ok(&["--sign-only"]));
        assert!(ok(&["--signer", &signer]));
        assert!(!ok(&["--sign-only", "--signer", &signer]));
        assert!(ok(&["--nonce", a, "--nonce-authority", a]));
        assert!(!ok(&["--nonce-authority", a]));
    }
}
