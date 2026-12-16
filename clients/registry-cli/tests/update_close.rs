//! `update` and `close` for a wallet whose seed the tool cannot read, with the
//! lock under a passphrase, signed in two steps. Runs the real binary against a
//! local test validator.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    serial_test::serial,
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_signer::Signer,
};

/// An `update` or `close` left unsent contains the current unlock, and says
/// so; `register` has nothing to warn about.
#[test]
#[serial]
fn an_unsent_update_warns_that_it_contains_the_unlock() {
    let f = Fixture::new("warn");
    f.holder_files();
    registered(&f);
    let before = f.registry();

    let update = update(&f, &["--sign-only"]);
    let printed = text(&update);
    assert!(update.status.success(), "{printed}");
    assert!(printed.contains("not sent"), "{printed}");
    assert!(printed.contains("contains the current unlock"), "{printed}");

    let close = close(&f, &["--sign-only"]);
    assert!(
        text(&close).contains("contains the current unlock"),
        "{}",
        text(&close)
    );
    assert_eq!(f.registry(), before);
}

/// A failure before anything is sent reveals no unlock, so it must not say so.
#[test]
#[serial]
fn a_missing_signature_is_not_reported_as_a_revealed_unlock() {
    let f = Fixture::new("local");
    f.holder_files();
    registered(&f);
    let before = f.registry();

    for out in [close(&f, &[]), update(&f, &[])] {
        let printed = text(&out);
        assert!(!out.status.success(), "{printed}");
        assert!(printed.contains("missing signature"), "{printed}");
        assert!(!printed.contains("revealed"), "{printed}");
    }
    assert_eq!(f.registry(), before);
}

/// A `--signer` for an address that is signed here would replace a valid
/// signature, so it is refused, and so is the same address twice.
#[test]
#[serial]
fn signer_refuses_an_address_that_is_already_signed() {
    let f = Fixture::new("dup");
    f.holder_files();
    let key_file = f.path("keys.json");
    let payer = Keypair::new();
    write_keypair_file(&payer, f.path("payer.json")).unwrap();
    let fee_payer = f.path("payer.json").display().to_string();
    let hash = Address::new_unique().to_string();
    let sig = payer.sign_message(b"x").to_string();

    let out = register(
        &f,
        &key_file,
        &[
            "--fee-payer",
            &fee_payer,
            "--blockhash",
            &hash,
            "--signer",
            &format!("{}={sig}", payer.pubkey()),
        ],
    );
    assert!(text(&out).contains("already signed"), "{}", text(&out));

    let wallet = f.wallet.pubkey();
    let twice = format!("{wallet}={sig}");
    let out = register(
        &f,
        &key_file,
        &["--blockhash", &hash, "--signer", &twice, "--signer", &twice],
    );
    assert!(text(&out).contains("given twice"), "{}", text(&out));
    assert!(f.registry().is_none());
}

/// `update` is rebuilt from the blockhash and the nonce that `--sign-only`
/// printed, and sent with the wallet's signature; `close` has no nonce.
#[test]
#[serial]
fn update_and_close_sign_only_then_signer() {
    let f = Fixture::new("update");
    f.holder_files();
    registered(&f);
    let (before, deposit) = f.registry().unwrap();
    let address = f.wallet.pubkey().to_string();

    let printed = text(&update(&f, &["--sign-only"]));
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let nonce = field(&printed, "lock-nonce:").to_string();
    let signature = f.wallet.sign_message(&message).to_string();
    let out = update(
        &f,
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
    assert_eq!(field(&text(&out), "updated:"), signature);
    // The same keys, so the same root; a new lock under the same passphrase,
    // with the printed nonce.
    let (after, _) = f.registry().unwrap();
    assert_eq!(after.root, before.root);
    assert_eq!(BASE64.encode(after.lock_nonce), nonce);
    assert_ne!(after.lock_nonce, before.lock_nonce);
    assert_eq!(after.lock, f.passphrase_lock(&after.lock_nonce));

    // An empty account receives the deposit, so its balance is exactly that.
    let destination = Address::new_unique().to_string();
    let printed = text(&close(&f, &["--sign-only", "--destination", &destination]));
    assert!(!printed.contains("--lock-nonce"), "{printed}");
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let blockhash = field(&printed, "blockhash:");
    let signature = f.wallet.sign_message(&message).to_string();
    let out = close(
        &f,
        &[
            "--destination",
            &destination,
            "--blockhash",
            &blockhash,
            "--signer",
            &format!("{address}={signature}"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(f.registry().is_none());
    assert_eq!(
        f.rpc.get_balance(&destination.parse().unwrap()).unwrap(),
        deposit
    );
}

/// The lock that is registered now has a public unlock, so `update` refuses
/// its nonce for the next lock.
#[test]
#[serial]
fn update_refuses_the_current_lock_nonce() {
    let f = Fixture::new("current");
    f.holder_files();
    let current = registered(&f);
    let out = update(
        &f,
        &[
            "--sign-only",
            "--blockhash",
            &Address::new_unique().to_string(),
            "--lock-nonce",
            &BASE64.encode(current),
        ],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("is the current one"), "{}", text(&out));
}
