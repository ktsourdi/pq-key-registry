//! Shared by the offline signing tests: a mock JSON-RPC node, a fixture with a
//! wallet whose seed the tool cannot read, and the commands under test.

#![allow(dead_code)]

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    serde_json::{json, Value},
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_pq_key_registry_interface::{
        authorization::SCHEME,
        state::{Registry, ACCOUNT_LEN},
    },
    solana_pq_key_registry_keys::{
        backend::{KeyPair, RustCryptoBackend, SignatureBackend},
        keyfile::KeyFile,
        keyset::KeySet,
        tree::{checked_commitment_with, Commitment, ImportedKey, SELF_CHECK_MESSAGE},
    },
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::{
        fs,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        path::{Path, PathBuf},
        process::{Command, Output},
        sync::{Arc, Mutex},
        thread,
    },
};

/// A JSON-RPC node that answers what the CLI asks of an empty cluster and
/// records the transactions it is sent.
pub struct MockRpc {
    pub url: String,
    pub node: Arc<Shared>,
}

/// The sent transactions; the registry's owner and data, served for any
/// other address; other accounts by address, with their owner and data; and
/// whether `sendTransaction` fails, as when the node rejects a transaction.
pub type Shared = (
    Mutex<Vec<VersionedTransaction>>,
    Mutex<Option<(Address, Vec<u8>)>>,
    Mutex<Vec<(Address, Address, Vec<u8>)>>,
    Mutex<bool>,
);

/// The slot the node is at.
pub const SLOT: u64 = 100;
/// The slot the registry of [`registered_with`] was created or last updated in.
pub const UPDATED_SLOT: u64 = 3;
/// The lifetime of an authorization for that registry that expires after
/// `slot`.
pub const fn lifetime_at(slot: u64) -> [u8; 4] {
    (slot.saturating_sub(UPDATED_SLOT) as u32).to_le_bytes()
}
/// The lifetime of an authorization made at [`SLOT`] with the default validity.
pub const LIFETIME: [u8; 4] = lifetime_at(SLOT + 150);

pub fn respond(method: &str, params: &Value, node: &Shared) -> Result<Value, String> {
    let (sent, registry, accounts, refuse_sends) = node;
    let ctx = |value: Value| json!({ "context": { "slot": 1 }, "value": value });
    let asked = params[0].as_str().unwrap_or("");
    let other = accounts
        .lock()
        .unwrap()
        .iter()
        .find(|(address, ..)| address.to_string() == asked)
        .map(|(_, owner, data)| (*owner, data.clone()));
    Ok(match method {
        "getAccountInfo" => ctx(match other.or_else(|| registry.lock().unwrap().clone()) {
            None => Value::Null,
            Some((owner, data)) => json!({
                "lamports": 1_684_320, "owner": owner.to_string(),
                "data": [BASE64.encode(&data), "base64"],
                "executable": false, "rentEpoch": 0, "space": data.len(),
            }),
        }),
        "getBalance" => ctx(json!(0)),
        "getMinimumBalanceForRentExemption" => json!(1_684_320),
        "getLatestBlockhash" => ctx(json!({
            "blockhash": Address::new_from_array([7; 32]).to_string(),
            "lastValidBlockHeight": 1000,
        })),
        "getBlockHeight" => json!(10),
        "getSlot" => json!(SLOT),
        "isBlockhashValid" => ctx(json!(true)),
        "sendTransaction" if *refuse_sends.lock().unwrap() => {
            return Err("mock RPC: transaction refused".into())
        }
        "sendTransaction" => {
            let b64 = params[0].as_str().ok_or("no transaction")?;
            let bytes = BASE64.decode(b64).map_err(|e| e.to_string())?;
            let tx: VersionedTransaction =
                wincode::deserialize(&bytes).map_err(|e| e.to_string())?;
            let sig = tx.signatures[0].to_string();
            sent.lock().unwrap().push(tx);
            json!(sig)
        }
        "getSignatureStatuses" => ctx(json!([{
            "slot": 1, "confirmations": null, "err": null,
            "status": { "Ok": null }, "confirmationStatus": "finalized",
        }])),
        other => return Err(format!("mock RPC: unexpected method {other}")),
    })
}

pub fn serve(mut stream: TcpStream, node: &Shared) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (header_end, len) = loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..at]).to_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (at.saturating_add(4), len);
        }
    };
    let body_end = header_end.saturating_add(len);
    while buf.len() < body_end {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req: Value = serde_json::from_slice(&buf[header_end..body_end]).unwrap();
    let reply = |r: &Value| match respond(r["method"].as_str().unwrap_or(""), &r["params"], node) {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": r["id"], "result": result }),
        Err(message) => {
            json!({ "jsonrpc": "2.0", "id": r["id"], "error": { "code": -32601, "message": message } })
        }
    };
    let body = match req.as_array() {
        Some(batch) => Value::Array(batch.iter().map(reply).collect()),
        None => reply(&req),
    }
    .to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

impl MockRpc {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node: Arc<Shared> = Arc::default();
        let shared = node.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = shared.clone();
                thread::spawn(move || serve(stream, &shared));
            }
        });
        Self { url, node }
    }
}

pub struct Fixture {
    pub dir: PathBuf,
    pub rpc: MockRpc,
    pub program_id: Address,
    /// Stands in for a hardware wallet: the CLI is given its address only.
    pub wallet: Keypair,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pq-reg-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            rpc: MockRpc::start(),
            program_id: Address::new_unique(),
            wallet: Keypair::new(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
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
    pub fn new_root(&self) -> solana_hash::Hash {
        self.commitment_to(self.new_key()).root()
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
                &self.rpc.url,
                "--program-id",
                &self.program_id.to_string(),
            ])
            .output()
            .unwrap()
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

/// `register` of the wallet with `extra` arguments, such as `--sign-only`.
pub fn register(f: &Fixture, key_file: &Path, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let import = format!(
        "0x0101:{}:{}",
        f.path("key.pk").display(),
        f.path("key.sig").display()
    );
    let mut args = vec![
        "register",
        "--wallet-address",
        &address,
        "--keys",
        "0x0101",
        "--import-key",
        &import,
        "--key-file",
        key_file.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// Makes the node hold a registry with `root` for the wallet, and returns
/// it.
pub fn registered_with(f: &Fixture, root: solana_hash::Hash) -> Registry {
    let reg = Registry {
        account_version: 1,
        bump: 0,
        wallet: f.wallet.pubkey().to_bytes(),
        root,
        updated_slot: UPDATED_SLOT.to_le_bytes(),
    };
    let mut data = Vec::with_capacity(ACCOUNT_LEN);
    wincode::serialize_into(&mut data, &reg).unwrap();
    *f.rpc.node.1.lock().unwrap() = Some((f.program_id, data));
    reg
}

/// Makes the node hold the registry `register` creates, writes its key file
/// (`registered.json`), and returns the registry.
pub fn registered(f: &Fixture) -> Registry {
    let c = f.commitment();
    fs::write(
        f.path("registered.json"),
        KeyFile::from_commitment(&c).to_json(),
    )
    .unwrap();
    registered_with(f, c.root())
}

/// Makes `address` an initialized nonce account of `authority` that holds
/// the durable nonce `durable`.
pub fn nonce_account(f: &Fixture, address: Address, authority: Address, durable: [u8; 32]) {
    let mut data = vec![0u8; 80];
    data[0] = 1;
    data[4] = 1;
    data[8..40].copy_from_slice(&authority.to_bytes());
    data[40..72].copy_from_slice(&durable);
    data[72..80].copy_from_slice(&5000u64.to_le_bytes());
    let system = Address::new_from_array([0; 32]);
    let mut accounts = f.rpc.node.2.lock().unwrap();
    accounts.retain(|(a, ..)| *a != address);
    accounts.push((address, system, data));
}

/// `update` of the wallet to the new key, with `extra` arguments.
pub fn update(f: &Fixture, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let import = format!(
        "0x0101:{}:{}",
        f.path("new.pk").display(),
        f.path("new.sig").display()
    );
    let registered = f.path("registered.json").display().to_string();
    let mut args = vec![
        "update",
        "--wallet-address",
        &address,
        "--keys",
        "0x0101",
        "--import-key",
        &import,
        "--registered-key-file",
        &registered,
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// `close` of the wallet, with `extra` arguments.
pub fn close(f: &Fixture, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let registered = f.path("registered.json").display().to_string();
    let mut args = vec![
        "close",
        "--wallet-address",
        &address,
        "--registered-key-file",
        &registered,
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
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
