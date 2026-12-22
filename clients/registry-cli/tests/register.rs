//! `register` for a wallet whose seed the tool cannot read: `--sign-only`
//! prints the message to sign, and a second run with `--blockhash` and
//! `--signer` rebuilds the same transaction and sends it. Runs the real
//! binary against a local test validator.

mod common;

use {
    common::*, serial_test::serial, solana_address::Address, solana_keypair::Keypair,
    solana_pq_key_registry_interface::state::ACCOUNT_LEN, solana_signer::Signer,
};

#[test]
#[serial]
fn register_without_the_seed_then_sign_only_and_signer() {
    let f = Fixture::new("ok");
    f.holder_files();
    let key_file = f.key_file();
    let address = f.wallet.pubkey().to_string();

    // Nothing can be sent: the wallet's signature is missing.
    let out = register(&f, &[]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--sign-only"), "{}", text(&out));

    let unsent = sign_only(&f, register, &[]);
    let printed = &unsent.printed;
    assert!(printed.contains("not sent"), "{printed}");
    assert!(f.registry().is_none());
    // An unsent root has no key file yet, so a rerun is not blocked.
    assert!(!key_file.exists());
    assert!(printed.contains("no key file written"), "{printed}");
    assert_eq!(field(printed, "missing:"), address);

    // The wallet signs the message elsewhere; the same command with the
    // printed blockhash and the signature rebuilds the transaction and sends it.
    let out = unsent.send(&[&f.wallet]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(key_file.exists());
    // The very transaction that was signed landed: the wallet pays the fee,
    // so its signature is the transaction's.
    assert_eq!(
        field(&text(&out), "registered:"),
        unsent.signature(&f.wallet)
    );

    // The registry holds the wallet, the root of the imported key and the
    // rent-exempt deposit; its root is the key file's.
    let (registry, lamports) = f.registry().expect("no registry on chain");
    assert_eq!(registry.wallet, f.wallet.pubkey().to_bytes());
    assert_eq!(registry.root, f.commitment().root());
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
    let unsent = sign_only(&f, register, &[]);
    let blockhash = &unsent.blockhash;
    let address = f.wallet.pubkey().to_string();

    let forged = unsent.signature(&Keypair::new());
    let out = register(
        &f,
        &[
            "--blockhash",
            blockhash,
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
    let out = register(&f, &["--blockhash", blockhash]);
    assert!(text(&out).contains("missing signature"), "{}", text(&out));
    // Not a required signer.
    let other = Address::new_unique();
    let sig = unsent.signature(&f.wallet);
    let out = register(
        &f,
        &[
            "--blockhash",
            blockhash,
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

/// A key set whose root could not authorize an `Update` or a `Close` is
/// refused before anything is sent: its registry could never be changed.
#[test]
#[serial]
fn register_and_update_refuse_keys_that_could_not_authorize() {
    let f = Fixture::new("too-many-keys");
    f.holder_files();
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
    assert!(f.registry().is_none());
    let registry = registered(&f);
    refused("update");
    assert_eq!(f.registry().unwrap().0, registry);
}
