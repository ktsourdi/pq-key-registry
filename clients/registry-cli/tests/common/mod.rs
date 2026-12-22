//! Shared by the CLI tests: a local `solana-test-validator` with the registry
//! program, a fixture with a wallet whose seed the tool cannot read, its nonce
//! accounts, and the commands under test.
//!
//! The validator loads `solana_pq_key_registry_program.so` from `SBF_OUT_DIR`
//! (`target/deploy`, set in `.cargo/config.toml`). Build it first: `make
//! build-sbf-program`. `solana-test-validator` must be on `PATH`.

#![allow(dead_code)]

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    solana_address::Address,
    solana_commitment_config::CommitmentConfig,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_keypair::{write_keypair_file, Keypair},
    solana_nonce::{state::State, versions::Versions},
    solana_pq_key_registry_interface::{
        authorization::SCHEME, find_registry_address, state::Registry,
    },
    solana_pq_key_registry_keys::{
        backend::{KeyPair, RustCryptoBackend, SignatureBackend},
        keyset::KeySet,
        tree::{checked_commitment_with, Commitment, ImportedKey, SELF_CHECK_MESSAGE},
    },
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::client_error::Error as ClientError,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_system_interface::instruction::{advance_nonce_account, create_nonce_account, transfer},
    solana_transaction::Transaction,
    std::{
        fs,
        net::TcpListener,
        path::{Path, PathBuf},
        process::{Child, Command, Output, Stdio},
        thread,
        time::{Duration, Instant},
    },
    tempfile::TempDir,
    wincode::ZeroCopy,
};

#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

/// How long the validator may take to make its first block.
const STARTUP: Duration = Duration::from_secs(30);

/// A `solana-test-validator` on ports of its own, killed on drop.
pub struct TestValidator {
    child: Child,
    pub url: String,
    /// Deleted after the validator is killed: fields drop after `drop` runs.
    ledger: TempDir,
}

/// Free ports for the validator's RPC and its faucet. The validator also
/// serves WebSocket on the port after the RPC port, so that one is free too,
/// and the faucet port is neither. All three are held until they are all
/// found, so the second search cannot return a port of the first.
fn free_ports() -> (u16, u16) {
    let bind = |port: u16| TcpListener::bind(("127.0.0.1", port));
    loop {
        let rpc = bind(0).unwrap();
        let rpc_port = rpc.local_addr().unwrap().port();
        let Some(_websocket) = rpc_port.checked_add(1).and_then(|port| bind(port).ok()) else {
            continue;
        };
        let faucet = bind(0).unwrap();
        return (rpc_port, faucet.local_addr().unwrap().port());
    }
}

impl TestValidator {
    /// Starts a validator with the registry program at `program_id` and with
    /// `mint` funded, and waits until it makes blocks.
    pub fn start(program_id: &Address, mint: &Address) -> Self {
        let out_dir = std::env::var_os("SBF_OUT_DIR").expect("SBF_OUT_DIR is not set");
        let program = Path::new(&out_dir).join("solana_pq_key_registry_program.so");
        assert!(
            program.exists(),
            "{} not found: build it with `make build-sbf-program`",
            program.display()
        );
        let ledger = TempDir::new().unwrap();
        let (rpc_port, faucet_port) = free_ports();
        let mut command = Command::new("solana-test-validator");
        command
            .arg("--ledger")
            .arg(ledger.path())
            .args(["--rpc-port", &rpc_port.to_string()])
            .args(["--faucet-port", &faucet_port.to_string()])
            .args(["--mint", &mint.to_string()])
            .args(["--bpf-program", &program_id.to_string()])
            .arg(&program)
            .args(["--reset", "--quiet"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Kill the validator if the test process dies without running `drop`.
        #[cfg(target_os = "linux")]
        // SAFETY: `prctl` is async-signal-safe, as `pre_exec` requires.
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .expect("cannot run `solana-test-validator`: is the Solana CLI on PATH?");
        let mut validator = Self {
            child,
            url: format!("http://127.0.0.1:{rpc_port}"),
            ledger,
        };
        // Built before waiting, so that a panic here still kills it.
        validator.wait_until_ready();
        validator
    }

    fn wait_until_ready(&mut self) {
        let rpc = RpcClient::new_with_commitment(self.url.clone(), CommitmentConfig::confirmed());
        let start = Instant::now();
        while !rpc.get_slot().is_ok_and(|slot| slot > 0) {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("solana-test-validator exited ({status}) before it was ready");
            }
            assert!(
                start.elapsed() < STARTUP,
                "solana-test-validator was not ready within {STARTUP:?}"
            );
            thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for TestValidator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Fixture {
    pub dir: PathBuf,
    pub program_id: Address,
    /// Stands in for a hardware wallet: the CLI is given its address only.
    /// Funded at genesis, it pays the fees and the deposit.
    pub wallet: Keypair,
    pub rpc: RpcClient,
    pub validator: TestValidator,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pq-reg-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let program_id = Address::new_unique();
        let wallet = Keypair::new();
        let validator = TestValidator::start(&program_id, &wallet.pubkey());
        let rpc =
            RpcClient::new_with_commitment(validator.url.clone(), CommitmentConfig::confirmed());
        Self {
            dir,
            program_id,
            wallet,
            rpc,
            validator,
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Where `register` writes the key file, which `update` and `close` read.
    pub fn key_file(&self) -> PathBuf {
        self.path("keys.json")
    }

    /// The imported ML-DSA-44 key, which only its holder can sign with.
    pub fn holder_key(&self) -> KeyPair {
        RustCryptoBackend
            .keypair_from_seed(SCHEME, &[7u8; 32])
            .unwrap()
    }

    /// The ML-DSA-44 key that `update` moves the wallet to, imported too.
    pub fn new_key(&self) -> KeyPair {
        RustCryptoBackend
            .keypair_from_seed(SCHEME, &[8u8; 32])
            .unwrap()
    }

    /// The holder's signature of `message`, written to the file `name` in
    /// base64.
    pub fn holder_signs(&self, message: &[u8], name: &str) -> PathBuf {
        let sig = RustCryptoBackend
            .sign(SCHEME, &self.holder_key().secret_key, message)
            .unwrap();
        fs::write(self.path(name), BASE64.encode(&sig)).unwrap();
        self.path(name)
    }

    /// The imported key's holder makes the key and its self-check signature
    /// (`key.pk`, `key.sig`), and so does the holder of the key that `update`
    /// moves to (`new.pk`, `new.sig`); the wallet's keypair is written for `wallet_sign`,
    /// which stands in for the hardware wallet. Both stand-ins live here, not
    /// in the released tool, because the holder's secret key is never needed.
    pub fn holder_files(&self) {
        fs::write(
            self.path("key.pk"),
            BASE64.encode(&self.holder_key().public_key),
        )
        .unwrap();
        self.holder_signs(SELF_CHECK_MESSAGE, "key.sig");
        let new = self.new_key();
        fs::write(self.path("new.pk"), BASE64.encode(&new.public_key)).unwrap();
        fs::write(
            self.path("new.sig"),
            BASE64.encode(Self::self_check_signature(&new)),
        )
        .unwrap();
        write_keypair_file(&self.wallet, self.path("wallet.json")).unwrap();
    }

    fn self_check_signature(key: &KeyPair) -> Vec<u8> {
        RustCryptoBackend
            .sign(SCHEME, &key.secret_key, SELF_CHECK_MESSAGE)
            .unwrap()
    }

    /// The keys `register` commits: the imported key alone.
    pub fn commitment(&self) -> Commitment {
        self.commitment_to(self.holder_key())
    }

    /// The root `update` moves the wallet to: of the new key alone.
    pub fn new_root(&self) -> Hash {
        self.new_commitment().root()
    }

    /// The keys `update` commits: the new key alone.
    pub fn new_commitment(&self) -> Commitment {
        self.commitment_to(self.new_key())
    }

    /// The commitment of the wallet to the imported key `key` alone.
    fn commitment_to(&self, key: KeyPair) -> Commitment {
        let imported = ImportedKey {
            scheme: SCHEME,
            self_check_signature: Self::self_check_signature(&key),
            public_key: key.public_key,
        };
        let key_set: KeySet = "0x0101".parse().unwrap();
        checked_commitment_with(
            &RustCryptoBackend,
            self.wallet.pubkey().to_bytes(),
            None,
            &key_set,
            &[imported],
        )
        .unwrap()
    }

    pub fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_solana-pq-key-registry"))
            .args(args)
            .args([
                "-u",
                &self.validator.url,
                "--program-id",
                &self.program_id.to_string(),
            ])
            .output()
            .unwrap()
    }

    /// The wallet's registry on chain and its balance, or `None` if there is
    /// no registry.
    pub fn registry(&self) -> Option<(Registry, u64)> {
        let (address, _) = find_registry_address(&self.program_id, &self.wallet.pubkey());
        let account = self
            .rpc
            .get_account_with_commitment(&address, self.rpc.commitment())
            .unwrap()
            .value?;
        assert_eq!(account.owner, self.program_id);
        let registry = Registry::from_bytes(&account.data).unwrap().clone();
        Some((registry, account.lamports))
    }

    /// Sends `instructions` in a transaction that the wallet pays for and
    /// signs, with `signers`.
    fn send(
        &self,
        instructions: &[Instruction],
        signers: &[&Keypair],
    ) -> Result<Signature, ClientError> {
        let mut all = vec![&self.wallet];
        all.extend_from_slice(signers);
        let tx = Transaction::new_signed_with_payer(
            instructions,
            Some(&self.wallet.pubkey()),
            &all,
            self.rpc.get_latest_blockhash()?,
        );
        self.rpc.send_and_confirm_transaction(&tx)
    }

    /// Sends all the wallet has elsewhere, so that it can pay for nothing.
    pub fn empty_wallet(&self) {
        let wallet = self.wallet.pubkey();
        // The fee of a transaction with one signature.
        let balance = self.rpc.get_balance(&wallet).unwrap();
        let left = balance.checked_sub(5_000).unwrap();
        self.send(&[transfer(&wallet, &Address::new_unique(), left)], &[])
            .unwrap();
        assert_eq!(self.rpc.get_balance(&wallet).unwrap(), 0);
    }

    /// Creates a nonce account of `authority`, paid for by the wallet, and
    /// returns its address.
    pub fn nonce_account(&self, authority: &Address) -> Address {
        let nonce = Keypair::new();
        let rent = self
            .rpc
            .get_minimum_balance_for_rent_exemption(State::size())
            .unwrap();
        let create = create_nonce_account(&self.wallet.pubkey(), &nonce.pubkey(), authority, rent);
        self.send(&create, &[&nonce]).unwrap();
        nonce.pubkey()
    }

    /// The durable nonce that the nonce account `address` holds.
    pub fn durable_nonce(&self, address: &Address) -> Hash {
        let data = self.rpc.get_account_data(address).unwrap();
        let versions: Versions = wincode::deserialize(&data).unwrap();
        let State::Initialized(nonce) = versions.state() else {
            panic!("nonce account {address} is not initialized");
        };
        nonce.blockhash()
    }

    /// Advances the nonce account `address`, whose authority is the wallet.
    pub fn advance_nonce(&self, address: &Address) {
        let before = self.durable_nonce(address);
        let advance = advance_nonce_account(address, &self.wallet.pubkey());
        // A nonce account is not advanced twice under one blockhash, so this
        // fails until the validator makes a block after the last advance.
        let start = Instant::now();
        while self.send(std::slice::from_ref(&advance), &[]).is_err() {
            assert!(start.elapsed() < STARTUP, "nonce account was not advanced");
            thread::sleep(Duration::from_millis(100));
        }
        assert_ne!(self.durable_nonce(address), before);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The value printed after `label` on its line.
pub fn field(output: &str, label: &str) -> String {
    output
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in:\n{output}"))
        .trim()
        .to_string()
}

/// `command` of the wallet with `extra` arguments. `register` takes the
/// imported key and writes the key file; `update` takes the new key; `update`
/// and `close` read the key file.
fn wallet_command(f: &Fixture, command: &str, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let key_file = f.key_file().display().to_string();
    let import = |key: &str| {
        format!(
            "0x0101:{}:{}",
            f.path(&format!("{key}.pk")).display(),
            f.path(&format!("{key}.sig")).display()
        )
    };
    let (key, new) = (import("key"), import("new"));
    let mut args = vec![command, "--wallet-address", &address];
    match command {
        "register" => args.extend_from_slice(&["--keys", "0x0101", "--import-key", &key]),
        "update" => args.extend_from_slice(&["--keys", "0x0101", "--import-key", &new]),
        _ => {}
    }
    args.extend_from_slice(&[
        if command == "register" {
            "--key-file"
        } else {
            "--registered-key-file"
        },
        &key_file,
    ]);
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// `register` of the wallet with `extra` arguments, such as `--sign-only`.
pub fn register(f: &Fixture, extra: &[&str]) -> Output {
    wallet_command(f, "register", extra)
}

/// `update` of the wallet to the new key, with `extra` arguments.
pub fn update(f: &Fixture, extra: &[&str]) -> Output {
    wallet_command(f, "update", extra)
}

/// `close` of the wallet, with `extra` arguments.
pub fn close(f: &Fixture, extra: &[&str]) -> Output {
    wallet_command(f, "close", extra)
}

/// `register`, `update` or `close`.
pub type WalletCommand = fn(&Fixture, &[&str]) -> Output;

/// A transaction that `--sign-only` built and did not send: what the first
/// run printed, and the second run, which sends it.
pub struct Unsent<'a> {
    f: &'a Fixture,
    command: WalletCommand,
    flags: Vec<String>,
    /// All that the first run printed.
    pub printed: String,
    /// The message that the missing signers sign.
    pub message: Vec<u8>,
    pub blockhash: String,
}

/// Runs `command` with `--sign-only` and `flags`, which must succeed.
pub fn sign_only<'a>(f: &'a Fixture, command: WalletCommand, flags: &[&str]) -> Unsent<'a> {
    let out = command(f, &[&["--sign-only"], flags].concat());
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    Unsent {
        f,
        command,
        flags: flags.iter().map(|flag| flag.to_string()).collect(),
        message: BASE64
            .decode(field(&printed, "message to sign (base64):"))
            .unwrap(),
        blockhash: field(&printed, "blockhash:"),
        printed,
    }
}

impl Unsent<'_> {
    /// The signature of `keypair` on the message, made elsewhere, as a
    /// hardware wallet makes it.
    pub fn signature(&self, keypair: &Keypair) -> String {
        keypair.sign_message(&self.message).to_string()
    }

    /// The `--signer` value with the signature of `keypair`.
    pub fn signer(&self, keypair: &Keypair) -> String {
        format!("{}={}", keypair.pubkey(), self.signature(keypair))
    }

    /// The second run: the same flags, with the printed blockhash and
    /// the signatures of `signers`.
    pub fn send(&self, signers: &[&Keypair]) -> Output {
        let signers: Vec<String> = signers.iter().map(|keypair| self.signer(keypair)).collect();
        let mut args: Vec<&str> = self.flags.iter().map(String::as_str).collect();
        args.extend_from_slice(&["--blockhash", &self.blockhash]);
        for signer in &signers {
            args.extend_from_slice(&["--signer", signer]);
        }
        (self.command)(self.f, &args)
    }
}

/// Registers the wallet in two steps, as `register.rs` does, and returns its
/// registry.
pub fn registered(f: &Fixture) -> Registry {
    let out = sign_only(f, register, &[]).send(&[&f.wallet]);
    assert!(out.status.success(), "{}", text(&out));
    f.registry().expect("no registry on chain").0
}

/// The authorization message a command printed for the key's holder: the
/// line after the one that announces it.
pub fn authorization_message(output: &str) -> Vec<u8> {
    let mut lines = output.lines();
    lines
        .find(|l| l.ends_with("authorization message (base64):"))
        .unwrap_or_else(|| panic!("no authorization message in:\n{output}"));
    BASE64.decode(lines.next().unwrap().trim()).unwrap()
}

/// The `--authorization-expiry` a command printed with the authorization
/// message: the last slot the authorization is good in.
pub fn authorization_expiry(output: &str) -> u64 {
    let (_, rest) = output
        .split_once("--authorization-expiry ")
        .unwrap_or_else(|| panic!("no authorization expiry in:\n{output}"));
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap();
    digits.parse().unwrap()
}

/// `flags`, and those that authorize `command` with them: the key's holder
/// signs the message that the command prints, and the expiry slot in it is
/// repeated. The lifetime leaves time for slow test runs.
pub fn authorized(f: &Fixture, command: WalletCommand, flags: &[&str]) -> Vec<String> {
    let printed = text(&command(
        f,
        &[&["--authorization-lifetime", "1000"], flags].concat(),
    ));
    let signature = f.holder_signs(&authorization_message(&printed), "auth.sig");
    let mut all: Vec<String> = flags.iter().map(|flag| flag.to_string()).collect();
    all.extend([
        "--authorization-signature".to_string(),
        signature.display().to_string(),
        "--authorization-expiry".to_string(),
        authorization_expiry(&printed).to_string(),
    ]);
    all
}

/// `flags` as arguments of a command, followed by `extra`.
pub fn with<'a>(flags: &'a [String], extra: &[&'a str]) -> Vec<&'a str> {
    let mut all: Vec<&str> = flags.iter().map(String::as_str).collect();
    all.extend_from_slice(extra);
    all
}
