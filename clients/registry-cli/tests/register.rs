//! `register` for a wallet whose seed the tool cannot read: `--sign-only`
//! prints the message to sign, and a second run with `--blockhash` and
//! `--signer` rebuilds the same transaction and sends it. Runs the real
//! binary against a local test validator.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    serial_test::serial,
    solana_address::Address,
    solana_keypair::Keypair,
    solana_pq_key_registry_interface::state::ACCOUNT_LEN,
    solana_signer::Signer,
};

#[test]
#[serial]
fn register_without_the_seed_then_sign_only_and_signer() {
    let f = Fixture::new("ok");
    f.holder_files();
    let key_file = f.path("keys.json");
    let address = f.wallet.pubkey().to_string();

    // Nothing can be sent: the wallet's signature is missing.
    let out = register(&f, &key_file, &[]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--sign-only"), "{}", text(&out));

    let out = register(&f, &key_file, &["--sign-only"]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    assert!(printed.contains("not sent"), "{printed}");
    assert!(f.registry().is_none());
    // An unsent root has no key file yet, so a rerun is not blocked.
    assert!(!key_file.exists());
    assert!(printed.contains("no key file written"), "{printed}");
    assert_eq!(field(&printed, "missing:"), address);

    // The wallet signs the message elsewhere; the same command with the
    // printed blockhash and the signature rebuilds the transaction and sends it.
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let nonce = field(&printed, "lock-nonce:").to_string();
    assert!(
        printed.contains(&format!("--lock-nonce {nonce}")),
        "{printed}"
    );
    let signature = f.wallet.sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--lock-nonce",
            &nonce,
            "--signer",
            &format!("{address}={signature}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(key_file.exists());
    // The very transaction that was signed landed: the wallet pays the fee,
    // so its signature is the transaction's.
    assert_eq!(field(&text(&out), "registered:"), signature);

    // The registry holds the wallet, the lock of the passphrase under the
    // printed nonce, and the rent-exempt deposit; its root is the key file's.
    let (registry, lamports) = f.registry().expect("no registry on chain");
    assert_eq!(registry.wallet, f.wallet.pubkey().to_bytes());
    assert_eq!(BASE64.encode(registry.lock_nonce), nonce);
    assert_eq!(registry.lock, f.passphrase_lock(&registry.lock_nonce));
    let rent = f
        .rpc
        .get_minimum_balance_for_rent_exemption(ACCOUNT_LEN)
        .unwrap();
    assert_eq!(lamports, rent);
    let out = f.cli(&["status", "--key-file", key_file.to_str().unwrap()]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("matches key file"), "{}", text(&out));
}

#[test]
#[serial]
fn signer_refuses_a_signature_of_another_key() {
    let f = Fixture::new("bad");
    f.holder_files();
    let key_file = f.path("keys.json");
    let printed = text(&register(&f, &key_file, &["--sign-only"]));
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let address = f.wallet.pubkey().to_string();

    let forged = Keypair::new().sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{address}={forged}"),
        ],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("invalid signature"), "{}", text(&out));
    // Without a signature at all, the hint is another one.
    let out = register(&f, &key_file, &["--blockhash", &blockhash]);
    assert!(text(&out).contains("missing signature"), "{}", text(&out));
    // Not a required signer.
    let other = Address::new_unique();
    let sig = f.wallet.sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{other}={sig}"),
        ],
    );
    assert!(
        text(&out).contains("not a required signer"),
        "{}",
        text(&out)
    );
    // A signature made for another blockhash does not fit.
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &Address::new_unique().to_string(),
            "--signer",
            &format!("{address}={sig}"),
        ],
    );
    assert!(text(&out).contains("invalid signature"), "{}", text(&out));
    assert!(f.registry().is_none());
}
