//! Offline signing with a durable nonce (`--nonce`): the transaction advances
//! the nonce account first and its blockhash is the durable nonce, so the
//! signature does not expire after about 150 slots. Runs the real binary
//! against a local test validator.

mod common;

use {
    common::*,
    serial_test::serial,
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_signer::Signer,
};

/// `update` with `--nonce`: `--sign-only` prints the durable nonce as the
/// blockhash, and the second run, with that `--blockhash`, checks it against
/// the nonce account, rebuilds the same transaction and sends it. The wallet
/// pays, so it is also the default nonce authority.
#[test]
#[serial]
fn update_with_a_durable_nonce_sign_only_then_signer() {
    let f = Fixture::new("nonce-update");
    f.holder_files();
    registered(&f);
    let auth = authorized(&f, update, &[]);
    let wallet = f.wallet.pubkey();
    let nonce = f.nonce_account(&wallet);
    let durable = f.durable_nonce(&nonce);
    let nonce_arg = nonce.to_string();

    let unsent = sign_only(&f, update, &with(&auth, &["--nonce", &nonce_arg]));
    let printed = &unsent.printed;
    assert_eq!(unsent.blockhash, durable.to_string());
    assert_eq!(field(printed, "nonce account:"), nonce_arg);
    assert!(
        printed.contains("until the nonce account is advanced"),
        "{printed}"
    );
    assert!(!printed.contains("30 seconds"), "{printed}");
    assert!(
        printed.contains(&format!("solana new-nonce {nonce}")),
        "{printed}"
    );
    assert_eq!(field(printed, "missing:"), wallet.to_string());

    let out = unsent.send(&[&f.wallet]);
    assert!(out.status.success(), "{}", text(&out));
    // The very transaction that was signed landed: it advanced the nonce
    // account and set the new root.
    assert_eq!(field(&text(&out), "updated:"), unsent.signature(&f.wallet));
    assert_ne!(f.durable_nonce(&nonce), durable);
    assert_eq!(f.registry().unwrap().0.root, f.new_root());
}

/// What the node says of a transaction whose fee payer has no account.
const REFUSED: &str = "Attempt to debit an account but found no record of a prior credit";

/// A send that fails with `--nonce` says the signed transaction can still
/// land until the nonce account is advanced, and how to cancel it; without
/// `--nonce` it does not. The node refuses the transaction because the wallet,
/// which pays for it, has no funds. (Another fee payer, a nonce and an
/// authorization together do not fit in a transaction.)
#[test]
#[serial]
fn a_failed_send_with_a_durable_nonce_says_how_to_cancel() {
    let f = Fixture::new("nonce-send-fails");
    f.holder_files();
    registered(&f);
    let before = f.registry();
    let auth = authorized(&f, update, &[]);
    let nonce = f.nonce_account(&f.wallet.pubkey());
    let durable = f.durable_nonce(&nonce);
    let nonce_arg = nonce.to_string();
    f.empty_wallet();

    // Signs the `--sign-only` message of `update` with `flags` and sends it.
    let rerun = |flags: &[&str]| sign_only(&f, update, &with(&auth, flags)).send(&[&f.wallet]);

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
    let authority = Keypair::new();
    write_keypair_file(&authority, f.path("authority.json")).unwrap();
    let nonce = f.nonce_account(&authority.pubkey());
    let durable = f.durable_nonce(&nonce);
    let authority_file = f.path("authority.json").display().to_string();

    let unsent = sign_only(
        &f,
        register,
        &[
            "--nonce",
            &nonce.to_string(),
            "--nonce-authority",
            &authority_file,
        ],
    );
    let printed = &unsent.printed;
    assert!(
        field(printed, "signed here:").starts_with(&format!("{}=", authority.pubkey())),
        "{printed}"
    );
    assert_eq!(field(printed, "missing:"), f.wallet.pubkey().to_string());
    let out = unsent.send(&[&f.wallet]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        field(&text(&out), "registered:"),
        unsent.signature(&f.wallet)
    );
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
    let auth = authorized(&f, close, &[]);
    let close = |extra: &[&str]| close(&f, &with(&auth, extra));

    let nonce_arg = f.nonce_account(&Address::new_unique()).to_string();
    let out = close(&["--sign-only", "--nonce", &nonce_arg]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--nonce-authority"), "{}", text(&out));

    let nonce_arg = f.nonce_account(&wallet).to_string();
    let stale = Address::new_from_array([1; 32]).to_string();
    let out = close(&["--sign-only", "--nonce", &nonce_arg, "--blockhash", &stale]);
    assert!(!out.status.success());
    assert!(text(&out).contains("advanced since"), "{}", text(&out));

    // The wallet is an account of the system program, but holds no nonce.
    let out = close(&["--sign-only", "--nonce", &wallet.to_string()]);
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
    let auth = authorized(&f, close, &[]);
    let nonce = f.nonce_account(&f.wallet.pubkey());
    let nonce_arg = nonce.to_string();
    let flags = with(&auth, &["--nonce", &nonce_arg]);

    let unsent = sign_only(&f, close, &flags);

    f.advance_nonce(&nonce);
    let out = close(
        &f,
        &[&flags[..], &["--signer", &unsent.signer(&f.wallet)]].concat(),
    );
    let printed = text(&out);
    assert!(!out.status.success(), "{printed}");
    assert!(printed.contains("invalid signature"), "{printed}");
    // The authorization's expiry is in the message too.
    assert!(printed.contains("`--authorization-expiry`"), "{printed}");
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
    let authority = Keypair::new();
    let nonce = f.nonce_account(&authority.pubkey());
    let durable = f.durable_nonce(&nonce);
    let nonce_arg = nonce.to_string();
    let authority_arg = authority.pubkey().to_string();

    let unsent = sign_only(
        &f,
        register,
        &["--nonce", &nonce_arg, "--nonce-authority", &authority_arg],
    );
    let printed = &unsent.printed;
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

    let out = unsent.send(&[&f.wallet, &authority]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        field(&text(&out), "registered:"),
        unsent.signature(&f.wallet)
    );
    assert!(f.registry().is_some());
    assert_ne!(f.durable_nonce(&nonce), durable);
}
