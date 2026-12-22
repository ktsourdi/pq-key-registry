//! `register` for a wallet whose seed the tool cannot read: `--sign-only`
//! prints the message to sign, and a second run with `--blockhash` and
//! `--signer` rebuilds the same transaction and sends it. Runs the real
//! binary against a mock JSON-RPC node.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    solana_address::Address,
    solana_keypair::Keypair,
    solana_signer::Signer,
};

#[test]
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
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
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
    let signature = f.wallet.sign_message(&message).to_string();
    let out = register(
        &f,
        &key_file,
        &[
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{address}={signature}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("registered:"), "{}", text(&out));
    assert!(key_file.exists());

    // The node got the very transaction that was signed, for the registry
    // program, with `Create` last.
    let sent = f.rpc.node.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let tx = &sent[0];
    assert_eq!(tx.message.serialize(), message);
    assert!(tx.signatures[0].verify(f.wallet.pubkey().as_ref(), &message));
    let last = tx.message.instructions().last().unwrap();
    assert_eq!(
        tx.message.static_account_keys()[usize::from(last.program_id_index)],
        f.program_id
    );
}

#[test]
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
    // `Create` carries no authorization, so no expiry to repeat.
    assert!(
        !text(&out).contains("--authorization-expiry"),
        "{}",
        text(&out)
    );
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
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A key set whose root could not authorize an `Update` or a `Close` is
/// refused before anything is sent: its registry could never be changed.
#[test]
fn register_and_update_refuse_keys_that_could_not_authorize() {
    let f = Fixture::new("too-many-keys");
    let address = f.wallet.pubkey().to_string();
    // Nine schemes: the proof of leaf 0 has four siblings.
    let keys = "0x0101,0x0102,0x0103,0x0201,0x0202,0x0301,0x0302,0x0303,0x0304";
    let refused = |command: &str| {
        let out = f.cli(&[command, "--wallet-address", &address, "--keys", keys]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("could never be replaced or closed"),
            "{}",
            text(&out)
        );
    };
    refused("register");
    registered(&f);
    refused("update");
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}
