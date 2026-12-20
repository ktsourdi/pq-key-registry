//! Offline signing with a durable nonce (`--nonce`): the transaction advances
//! the nonce account first and its blockhash is the durable nonce, so the
//! signature does not expire after about 150 slots. Runs the real binary
//! against a local test validator.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    serial_test::serial,
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_signer::Signer,
};

/// `update` with `--nonce`: `--sign-only` prints the durable nonce as the
/// blockhash, and the second run, with that `--blockhash` and `--lock-nonce`,
/// checks it against the nonce account, rebuilds the same transaction and
/// sends it. Without `--blockhash`, `--lock-nonce` is refused. The wallet
/// pays, so it is also the default nonce authority.
#[test]
#[serial]
fn update_with_a_durable_nonce_sign_only_then_signer() {
    let f = Fixture::new("nonce-update");
    f.holder_files();
    registered(&f);
    let before = f.registry();
    let wallet = f.wallet.pubkey();
    let nonce = f.nonce_account(&wallet);
    let durable = f.durable_nonce(&nonce);
    let nonce_arg = nonce.to_string();

    let out = update(&f, &["--sign-only", "--nonce", &nonce_arg]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    let blockhash = field(&printed, "blockhash:");
    assert_eq!(blockhash, durable.to_string());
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
    assert_eq!(f.registry(), before);
    assert_eq!(f.durable_nonce(&nonce), durable);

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
    // The very transaction that was signed landed: it advanced the nonce
    // account and set the lock with the printed nonce.
    assert_eq!(field(&text(&out), "updated:"), signature);
    assert_ne!(f.durable_nonce(&nonce), durable);
    let (after, _) = f.registry().unwrap();
    assert_eq!(BASE64.encode(after.lock_nonce), lock_nonce);
}

/// What the node says of a transaction whose fee payer has no account.
const REFUSED: &str = "Attempt to debit an account but found no record of a prior credit";

/// A send that fails with `--nonce` says the signed transaction can still
/// land until the nonce account is advanced, and how to cancel it; without
/// `--nonce` it does not. The node refuses the transaction because its fee
/// payer has no funds.
#[test]
#[serial]
fn a_failed_send_with_a_durable_nonce_says_how_to_cancel() {
    let f = Fixture::new("nonce-send-fails");
    f.holder_files();
    registered(&f);
    let before = f.registry();
    let wallet = f.wallet.pubkey();
    let payer = Keypair::new();
    write_keypair_file(&payer, f.path("payer.json")).unwrap();
    let payer_file = f.path("payer.json").display().to_string();
    // The fee payer is the default nonce authority.
    let nonce = f.nonce_account(&payer.pubkey());
    let durable = f.durable_nonce(&nonce);
    let nonce_arg = nonce.to_string();

    // Signs the `--sign-only` message of `update` with `flags` and sends it,
    // paid for by the empty fee payer.
    let rerun = |flags: &[&str]| {
        let flags = [&["--fee-payer", &payer_file], flags].concat();
        let mut first = vec!["--sign-only"];
        first.extend_from_slice(&flags);
        let printed = text(&update(&f, &first));
        let message = BASE64
            .decode(field(&printed, "message to sign (base64):"))
            .unwrap();
        let blockhash = field(&printed, "blockhash:");
        let lock_nonce = field(&printed, "lock-nonce:");
        let signer = format!("{wallet}={}", f.wallet.sign_message(&message));
        let mut second = flags.clone();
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
    assert!(printed.contains(REFUSED), "{printed}");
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
    assert!(printed.contains(REFUSED), "{printed}");
    assert!(!printed.contains("new-nonce"), "{printed}");
    assert_eq!(f.registry(), before);
    assert_eq!(f.durable_nonce(&nonce), durable);
}

/// A nonce authority given as a keypair file signs here; the wallet, given
/// by address, is still missing.
#[test]
#[serial]
fn register_with_a_nonce_authority_keypair() {
    let f = Fixture::new("nonce-authority");
    f.holder_files();
    let key_file = f.path("keys.json");
    let authority = Keypair::new();
    write_keypair_file(&authority, f.path("authority.json")).unwrap();
    let nonce = f.nonce_account(&authority.pubkey());
    let durable = f.durable_nonce(&nonce);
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
    assert_eq!(field(&text(&out), "registered:"), signature);
    assert!(f.registry().is_some());
    assert_ne!(f.durable_nonce(&nonce), durable);
}

/// A nonce account of another authority, one that does not hold the
/// `--blockhash` of `--sign-only`, or an account that is no nonce account is
/// refused before anything is sent.
#[test]
#[serial]
fn a_wrong_or_advanced_nonce_account_is_refused() {
    let f = Fixture::new("nonce-refused");
    f.holder_files();
    registered(&f);
    let before = f.registry();
    let wallet = f.wallet.pubkey();

    let nonce_arg = f.nonce_account(&Address::new_unique()).to_string();
    let out = close(&f, &["--sign-only", "--nonce", &nonce_arg]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--nonce-authority"), "{}", text(&out));

    let nonce_arg = f.nonce_account(&wallet).to_string();
    let stale = Address::new_from_array([1; 32]).to_string();
    let out = close(
        &f,
        &["--sign-only", "--nonce", &nonce_arg, "--blockhash", &stale],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("advanced since"), "{}", text(&out));

    // The wallet is an account of the system program, but holds no nonce.
    let out = close(&f, &["--sign-only", "--nonce", &wallet.to_string()]);
    assert!(!out.status.success());
    assert!(text(&out).contains("not a nonce account"), "{}", text(&out));
    assert_eq!(f.registry(), before);
}

/// A nonce account advanced between `--sign-only` and the second run without
/// `--blockhash`: the signature no longer matches, and the error says the
/// nonce account may have been advanced.
#[test]
#[serial]
fn an_advanced_nonce_without_blockhash_is_named_in_the_error() {
    let f = Fixture::new("nonce-advanced");
    f.holder_files();
    registered(&f);
    let before = f.registry();
    let wallet = f.wallet.pubkey();
    let nonce = f.nonce_account(&wallet);
    let nonce_arg = nonce.to_string();

    let out = close(&f, &["--sign-only", "--nonce", &nonce_arg]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    let message = BASE64
        .decode(field(&printed, "message to sign (base64):"))
        .unwrap();
    let signature = f.wallet.sign_message(&message).to_string();

    f.advance_nonce(&nonce);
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
    assert_eq!(f.registry(), before);
}

/// A nonce authority given by address is missing after `--sign-only`, like
/// the wallet, and its signature comes back with `--signer`.
#[test]
#[serial]
fn register_with_a_nonce_authority_address_and_signer() {
    let f = Fixture::new("nonce-authority-address");
    f.holder_files();
    let key_file = f.path("keys.json");
    let authority = Keypair::new();
    let nonce = f.nonce_account(&authority.pubkey());
    let durable = f.durable_nonce(&nonce);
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
    assert_eq!(field(&text(&out), "registered:"), wallet_sig);
    assert!(f.registry().is_some());
    assert_ne!(f.durable_nonce(&nonce), durable);
}
