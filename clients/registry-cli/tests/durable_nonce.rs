//! Offline signing with a durable nonce (`--nonce`): the transaction advances
//! the nonce account first and its blockhash is the durable nonce, so the
//! signature does not expire after about 150 slots. Runs the real binary
//! against a mock JSON-RPC node.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_signer::Signer,
    solana_transaction::Transaction,
};

/// `SystemInstruction::AdvanceNonceAccount`, bincode.
const ADVANCE_NONCE: [u8; 4] = [4, 0, 0, 0];

/// The first instruction of `tx` advances `nonce`, signed by `authority`.
fn advances(tx: &Transaction, nonce: &Address, authority: &Address) -> bool {
    let keys = &tx.message.account_keys;
    let Some(ix) = tx.message.instructions.first() else {
        return false;
    };
    let account = |i: usize| keys[usize::from(ix.accounts[i])];
    keys[usize::from(ix.program_id_index)] == Address::new_from_array([0; 32])
        && ix.data == ADVANCE_NONCE
        && account(0) == *nonce
        && account(2) == *authority
}

/// `update` with `--nonce`: `--sign-only` prints the durable nonce as the
/// blockhash, and the second run, with that `--blockhash` and `--lock-nonce`,
/// checks it against the nonce account, rebuilds the same transaction and
/// sends it. Without `--blockhash`, `--lock-nonce` is refused. The wallet
/// pays, so it is also the default nonce authority.
#[test]
fn update_with_a_durable_nonce_sign_only_then_signer() {
    let f = Fixture::new("nonce-update");
    f.holder_files();
    registered(&f);
    let wallet = f.wallet.pubkey();
    let nonce = Address::new_unique();
    let durable = [9u8; 32];
    nonce_account(&f, nonce, wallet, durable);
    let nonce_arg = nonce.to_string();

    let out = update(&f, &["--sign-only", "--nonce", &nonce_arg]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    let blockhash = field(&printed, "blockhash:");
    assert_eq!(blockhash, Address::new_from_array(durable).to_string());
    assert_eq!(field(&printed, "nonce account:"), nonce_arg);
    assert!(
        printed.contains("until the nonce account is advanced"),
        "{printed}"
    );
    assert!(!printed.contains("30 seconds"), "{printed}");
    assert!(
        printed.contains(&format!("solana new-nonce {nonce}")),
        "{printed}"
    );
    assert_eq!(field(&printed, "missing:"), wallet.to_string());
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let lock_nonce = field(&printed, "lock-nonce:");
    let signature = f.wallet.sign_message(&message).to_string();
    let signer = format!("{wallet}={signature}");

    let without_blockhash = [
        "--nonce",
        &nonce_arg,
        "--lock-nonce",
        &lock_nonce,
        "--signer",
        &signer,
    ];
    let out = update(&f, &without_blockhash);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("--blockhash"), "{}", text(&out));
    assert!(f.rpc.node.0.lock().unwrap().is_empty());

    let out = update(
        &f,
        &[
            "--nonce",
            &nonce_arg,
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &lock_nonce,
            "--signer",
            &signer,
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let sent = f.rpc.node.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let tx = &sent[0];
    assert_eq!(tx.message_data(), message);
    assert_eq!(tx.message.recent_blockhash.to_bytes(), durable);
    assert!(advances(tx, &nonce, &wallet));
    let data = tx.message_data();
    assert!(tx.signatures[0].verify(wallet.as_ref(), &data));
}

/// A send that fails with `--nonce` says the signed transaction can still
/// land until the nonce account is advanced, and how to cancel it; without
/// `--nonce` it does not.
#[test]
fn a_failed_send_with_a_durable_nonce_says_how_to_cancel() {
    let f = Fixture::new("nonce-send-fails");
    f.holder_files();
    registered(&f);
    let wallet = f.wallet.pubkey();
    let nonce = Address::new_unique();
    nonce_account(&f, nonce, wallet, [9; 32]);
    let nonce_arg = nonce.to_string();
    *f.rpc.node.3.lock().unwrap() = true;

    // Signs the `--sign-only` message of `update` with `flags` and sends it.
    let rerun = |flags: &[&str]| {
        let mut first = vec!["--sign-only"];
        first.extend_from_slice(flags);
        let printed = text(&update(&f, &first));
        let message = BASE64
            .decode(field(&printed, "message to sign (base64):"))
            .unwrap();
        let blockhash = field(&printed, "blockhash:");
        let lock_nonce = field(&printed, "lock-nonce:");
        let signer = format!("{wallet}={}", f.wallet.sign_message(&message));
        let mut second = flags.to_vec();
        second.extend_from_slice(&[
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &lock_nonce,
            "--signer",
            &signer,
        ]);
        update(&f, &second)
    };

    let out = rerun(&["--nonce", &nonce_arg]);
    let printed = text(&out);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("transaction refused"), "{printed}");
    assert!(
        printed.contains(&format!(
            "it still can for as long as nonce account {nonce} is not advanced"
        )),
        "{printed}"
    );
    assert!(
        printed.contains(&format!("solana new-nonce {nonce}")),
        "{printed}"
    );
    assert!(printed.contains("revealed the current unlock"), "{printed}");

    let out = rerun(&[]);
    let printed = text(&out);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("transaction refused"), "{printed}");
    assert!(!printed.contains("new-nonce"), "{printed}");
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A nonce authority given as a keypair file signs here; the wallet, given
/// by address, is still missing.
#[test]
fn register_with_a_nonce_authority_keypair() {
    let f = Fixture::new("nonce-authority");
    f.holder_files();
    let key_file = f.path("keys.json");
    let authority = Keypair::new();
    write_keypair_file(&authority, f.path("authority.json")).unwrap();
    let nonce = Address::new_unique();
    nonce_account(&f, nonce, authority.pubkey(), [8; 32]);
    let authority_file = f.path("authority.json").display().to_string();

    let out = register(
        &f,
        &key_file,
        &[
            "--sign-only",
            "--nonce",
            &nonce.to_string(),
            "--nonce-authority",
            &authority_file,
        ],
    );
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    assert!(
        field(&printed, "signed here:").starts_with(&format!("{}=", authority.pubkey())),
        "{printed}"
    );
    assert_eq!(field(&printed, "missing:"), f.wallet.pubkey().to_string());
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let signature = f.wallet.sign_message(&message).to_string();
    let blockhash = field(&printed, "blockhash:");
    let lock_nonce = field(&printed, "lock-nonce:");
    let out = register(
        &f,
        &key_file,
        &[
            "--nonce",
            &nonce.to_string(),
            "--nonce-authority",
            &authority_file,
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &lock_nonce,
            "--signer",
            &format!("{}={signature}", f.wallet.pubkey()),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let sent = f.rpc.node.0.lock().unwrap();
    assert_eq!(sent[0].message_data(), message);
    assert!(advances(&sent[0], &nonce, &authority.pubkey()));
}

/// A nonce account of another authority, one advanced since `--sign-only`,
/// or an account that is no nonce account is refused before anything is sent.
#[test]
fn a_wrong_or_advanced_nonce_account_is_refused() {
    let f = Fixture::new("nonce-refused");
    f.holder_files();
    registered(&f);
    let nonce = Address::new_unique();
    let nonce_arg = nonce.to_string();

    nonce_account(&f, nonce, Address::new_unique(), [9; 32]);
    let out = close(&f, &["--sign-only", "--nonce", &nonce_arg]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--nonce-authority"), "{}", text(&out));

    nonce_account(&f, nonce, f.wallet.pubkey(), [9; 32]);
    let stale = Address::new_from_array([1; 32]).to_string();
    let out = close(
        &f,
        &["--sign-only", "--nonce", &nonce_arg, "--blockhash", &stale],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("advanced since"), "{}", text(&out));

    // The mock serves the registry for any other address.
    let out = close(
        &f,
        &["--sign-only", "--nonce", &Address::new_unique().to_string()],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("not a nonce account"), "{}", text(&out));
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A nonce account advanced between `--sign-only` and the second run without
/// `--blockhash`: the signature no longer matches, and the error says the
/// nonce account may have been advanced.
#[test]
fn an_advanced_nonce_without_blockhash_is_named_in_the_error() {
    let f = Fixture::new("nonce-advanced");
    f.holder_files();
    registered(&f);
    let wallet = f.wallet.pubkey();
    let nonce = Address::new_unique();
    let nonce_arg = nonce.to_string();
    nonce_account(&f, nonce, wallet, [9; 32]);

    let out = close(&f, &["--sign-only", "--nonce", &nonce_arg]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let signature = f.wallet.sign_message(&message).to_string();

    nonce_account(&f, nonce, wallet, [10; 32]);
    let out = close(
        &f,
        &[
            "--nonce",
            &nonce_arg,
            "--signer",
            &format!("{wallet}={signature}"),
        ],
    );
    let printed = text(&out);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("invalid signature"), "{printed}");
    assert!(
        printed.contains(&format!("nonce account {nonce} was advanced since")),
        "{printed}"
    );
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A nonce authority given by address is missing after `--sign-only`, like
/// the wallet, and its signature comes back with `--signer`.
#[test]
fn register_with_a_nonce_authority_address_and_signer() {
    let f = Fixture::new("nonce-authority-address");
    f.holder_files();
    let key_file = f.path("keys.json");
    let authority = Keypair::new();
    let nonce = Address::new_unique();
    nonce_account(&f, nonce, authority.pubkey(), [7; 32]);
    let nonce_arg = nonce.to_string();
    let authority_arg = authority.pubkey().to_string();

    let out = register(
        &f,
        &key_file,
        &[
            "--sign-only",
            "--nonce",
            &nonce_arg,
            "--nonce-authority",
            &authority_arg,
        ],
    );
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    assert!(!printed.contains("signed here:"), "{printed}");
    let missing: Vec<&str> = printed
        .lines()
        .filter_map(|l| l.strip_prefix("missing: "))
        .collect();
    assert_eq!(missing.len(), 2, "{printed}");
    assert!(missing.contains(&authority_arg.as_str()), "{printed}");
    assert!(
        missing.contains(&f.wallet.pubkey().to_string().as_str()),
        "{printed}"
    );
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let lock_nonce = field(&printed, "lock-nonce:");
    let wallet_sig = f.wallet.sign_message(&message).to_string();
    let authority_sig = authority.sign_message(&message).to_string();

    let out = register(
        &f,
        &key_file,
        &[
            "--nonce",
            &nonce_arg,
            "--nonce-authority",
            &authority_arg,
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &lock_nonce,
            "--signer",
            &format!("{}={wallet_sig}", f.wallet.pubkey()),
            "--signer",
            &format!("{authority_arg}={authority_sig}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let sent = f.rpc.node.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].message_data(), message);
    assert_eq!(sent[0].message.recent_blockhash.to_bytes(), [7; 32]);
    assert!(advances(&sent[0], &nonce, &authority.pubkey()));
}
