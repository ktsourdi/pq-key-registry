//! Shared by the offline signing tests: a mock JSON-RPC node, a fixture with a
//! wallet whose seed the tool cannot read, and the commands under test.

#![allow(dead_code)]

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    serde_json::{json, Value},
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keys::{
        backend::{RustCryptoBackend, SignatureBackend},
        tree::SELF_CHECK_MESSAGE,
    },
    solana_signer::Signer,
    solana_transaction::Transaction,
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
    Mutex<Vec<Transaction>>,
    Mutex<Option<(Address, Vec<u8>)>>,
    Mutex<Vec<(Address, Address, Vec<u8>)>>,
    Mutex<bool>,
);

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
        "isBlockhashValid" => ctx(json!(true)),
        "sendTransaction" if *refuse_sends.lock().unwrap() => {
            return Err("mock RPC: transaction refused".into())
        }
        "sendTransaction" => {
            let b64 = params[0].as_str().ok_or("no transaction")?;
            let bytes = BASE64.decode(b64).map_err(|e| e.to_string())?;
            let tx: Transaction = wincode::deserialize(&bytes).map_err(|e| e.to_string())?;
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

    /// The imported key's holder makes the key and its self-check signature
    /// (`key.pk`, `key.sig`); the wallet's keypair is written for `wallet_sign`,
    /// which stands in for the hardware wallet. Both stand-ins live here, not
    /// in the released tool, because the holder's secret key is never needed.
    pub fn holder_files(&self) {
        let backend = RustCryptoBackend;
        let scheme: SchemeId = "0x0101".parse().unwrap();
        let kp = backend
            .keypair_from_seed(scheme, &vec![7u8; scheme.keygen_seed_len()])
            .unwrap();
        let sig = backend
            .sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)
            .unwrap();
        fs::write(self.path("key.pk"), BASE64.encode(&kp.public_key)).unwrap();
        fs::write(self.path("key.sig"), BASE64.encode(&sig)).unwrap();
        write_keypair_file(&self.wallet, self.path("wallet.json")).unwrap();
        let pass = self.path("pass");
        fs::write(&pass, "correct horse battery staple\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).unwrap();
        }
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
    let pass = f.path("pass").display().to_string();
    let mut args = vec![
        "register",
        "--wallet-address",
        &address,
        "--keys",
        "0x0101",
        "--import-key",
        &import,
        "--lock-passphrase",
        &pass,
        "--key-file",
        key_file.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// Makes the registry hold the lock of the passphrase in `holder_files`, and
/// returns its nonce.
pub fn registered(f: &Fixture) -> [u8; 16] {
    use solana_pq_key_registry_interface::state::{Registry, ACCOUNT_LEN};
    use solana_pq_key_registry_keys::derive::LockSecret;

    let address = f.wallet.pubkey();
    let nonce = [5u8; 16];
    let secret =
        LockSecret::from_passphrase("correct horse battery staple", &address.to_bytes()).unwrap();
    let reg = Registry {
        account_version: 1,
        bump: 0,
        wallet: address.to_bytes(),
        root: solana_hash::Hash::new_from_array([1; 32]),
        lock_nonce: nonce,
        lock: secret.lock(&nonce),
    };
    let mut data = Vec::with_capacity(ACCOUNT_LEN);
    wincode::serialize_into(&mut data, &reg).unwrap();
    *f.rpc.node.1.lock().unwrap() = Some((f.program_id, data));
    nonce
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

/// `update` of the wallet to the imported key, with `extra` arguments.
pub fn update(f: &Fixture, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let import = format!(
        "0x0101:{}:{}",
        f.path("key.pk").display(),
        f.path("key.sig").display()
    );
    let pass = f.path("pass").display().to_string();
    let mut args = vec![
        "update",
        "--wallet-address",
        &address,
        "--keys",
        "0x0101",
        "--import-key",
        &import,
        "--lock-passphrase",
        &pass,
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}

/// `close` of the wallet, with `extra` arguments.
pub fn close(f: &Fixture, extra: &[&str]) -> Output {
    let address = f.wallet.pubkey().to_string();
    let pass = f.path("pass").display().to_string();
    let mut args = vec![
        "close",
        "--wallet-address",
        &address,
        "--lock-passphrase",
        &pass,
    ];
    args.extend_from_slice(extra);
    f.cli(&args)
}
