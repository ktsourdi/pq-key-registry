//! `update` and `close`, authorized by the ML-DSA-44 key of the registered
//! root: derived from the wallet seed, or, for a wallet whose seed the tool
//! cannot read, signed with elsewhere by its holder. Runs the real binary
//! against a local test validator, where the program checks the authorization.

mod common;

use {
    common::*,
    serial_test::serial,
    solana_address::Address,
    solana_keypair::{write_keypair_file, Keypair},
    solana_pq_key_registry_interface::{
        authorization::{close_message, lifetime, update_message},
        state::Registry,
    },
    solana_pq_key_registry_keys::{
        backend::RustCryptoBackend, derive::WalletSeed, keyfile::KeyFile, keyset::KeySet,
        tree::checked_commitment,
    },
    solana_signer::Signer,
    std::fs,
};

/// The message that authorizes a `close` of `reg` to `destination` until the
/// slot `expiry`.
fn close_message_until(f: &Fixture, reg: &Registry, expiry: u64, destination: &Address) -> Vec<u8> {
    close_message(
        &f.program_id.to_bytes(),
        reg,
        &lifetime(reg, expiry).unwrap(),
        &destination.to_bytes(),
    )
    .concat()
}

/// Without a key it can sign with, the tool prints the message for the
/// key's holder and sends nothing.
#[test]
#[serial]
fn update_and_close_print_the_message_for_the_key_holder() {
    let f = Fixture::new("message");
    f.holder_files();
    let reg = registered(&f);

    let out = update(&f, &["--sign-only"]);
    assert!(!out.status.success());
    let printed = text(&out);
    assert!(printed.contains("--authorization-signature"), "{printed}");
    let until = lifetime(&reg, authorization_expiry(&printed)).unwrap();
    assert_eq!(
        authorization_message(&printed),
        update_message(&f.program_id.to_bytes(), &reg, &until, &f.new_root()).concat()
    );

    let destination = Address::new_unique();
    let out = close(&f, &["--destination", &destination.to_string()]);
    assert!(!out.status.success());
    let printed = text(&out);
    assert_eq!(
        authorization_message(&printed),
        close_message_until(&f, &reg, authorization_expiry(&printed), &destination)
    );
    assert_eq!(f.registry().unwrap().0, reg);
}

/// The holder signs the authorization message, then the wallet signs the
/// transaction that `--sign-only` printed. The program accepts both.
#[test]
#[serial]
fn update_with_the_holders_signature_then_signer() {
    let f = Fixture::new("update");
    f.holder_files();
    let reg = registered(&f);
    let (_, deposit) = f.registry().unwrap();
    let auth = authorized(&f, update, &[]);
    let auth = with(&auth, &[]);

    // The wallet's signature is still missing.
    let out = update(&f, &auth);
    assert!(text(&out).contains("missing signature"), "{}", text(&out));

    let unsent = sign_only(&f, update, &auth);
    assert_eq!(f.registry().unwrap().0, reg);
    let out = unsent.send(&[&f.wallet]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(field(&text(&out), "updated:"), unsent.signature(&f.wallet));

    let (updated, lamports) = f.registry().unwrap();
    assert_eq!(updated.root, f.new_root());
    assert_ne!(updated.root, reg.root);
    assert!(u64::from_le_bytes(updated.updated_slot) > u64::from_le_bytes(reg.updated_slot));
    assert_eq!(lamports, deposit);
}

/// As for `update`; the registry is gone, and its deposit is returned.
#[test]
#[serial]
fn close_with_the_holders_signature_then_signer() {
    let f = Fixture::new("close");
    f.holder_files();
    registered(&f);
    let (_, deposit) = f.registry().unwrap();
    // An empty account receives the deposit, so its balance is exactly that.
    let destination = Address::new_unique();
    let auth = authorized(&f, close, &["--destination", &destination.to_string()]);
    let auth = with(&auth, &[]);

    let out = close(&f, &auth);
    assert!(text(&out).contains("missing signature"), "{}", text(&out));

    let unsent = sign_only(&f, close, &auth);
    assert!(f.registry().is_some());
    let out = unsent.send(&[&f.wallet]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains(&unsent.signature(&f.wallet)),
        "{}",
        text(&out)
    );
    assert!(f.registry().is_none());
    assert_eq!(f.rpc.get_balance(&destination).unwrap(), deposit);
}

/// The authorization names the slot it expires after: 150 slots after the
/// current one, `--authorization-lifetime` slots after it, or
/// `--authorization-expiry`, which every later run of the command must then
/// be given.
#[test]
#[serial]
fn the_authorization_expires_after_the_given_slot() {
    let f = Fixture::new("expiry");
    f.holder_files();
    let reg = registered(&f);
    let wallet = f.wallet.pubkey();

    // The validator's slot moves on, so the current slot of a run is one
    // between the slots before and after it.
    for (flags, slots) in [
        (&[][..], 150),
        (&["--authorization-lifetime", "9000"][..], 9_000),
    ] {
        let before = f.rpc.get_slot().unwrap();
        let printed = text(&close(&f, flags));
        let after = f.rpc.get_slot().unwrap();
        let expiry = authorization_expiry(&printed);
        assert!(
            (before + slots..=after + slots).contains(&expiry),
            "{before} {after} {printed}"
        );
        assert_eq!(
            authorization_message(&printed),
            close_message_until(&f, &reg, expiry, &wallet)
        );
    }

    let later = f.rpc.get_slot().unwrap() + 9_000;
    let expiry = later.to_string();
    let message = close_message_until(&f, &reg, later, &wallet);
    let printed = text(&close(&f, &["--authorization-expiry", &expiry]));
    assert_eq!(authorization_message(&printed), message);
    assert_eq!(authorization_expiry(&printed), later);

    let signature = f.holder_signs(&message, "auth.sig").display().to_string();
    let with_signature = ["--authorization-signature", &signature];
    let unsent = sign_only(
        &f,
        close,
        &[&with_signature[..], &["--authorization-expiry", &expiry]].concat(),
    );
    assert_eq!(field(&unsent.printed, "authorization expiry:"), expiry);

    // Without the expiry slot of the signed message, another message is
    // built.
    let out = text(&close(&f, &with_signature));
    assert!(out.contains("not the MlDsa44 key's signature"), "{out}");
    assert!(out.contains("--authorization-expiry"), "{out}");

    // A slot that has passed.
    let passed = u64::from_le_bytes(reg.updated_slot).to_string();
    let out = text(&close(&f, &["--authorization-expiry", &passed]));
    assert!(out.contains("has passed"), "{out}");
    assert_eq!(f.registry().unwrap().0, reg);
}

#[test]
#[serial]
fn a_wrong_authorization_is_refused_before_anything_is_sent() {
    let f = Fixture::new("wrong");
    f.holder_files();
    let reg = registered(&f);

    // A signature of another message.
    let file = f
        .holder_signs(b"another message", "auth.sig")
        .display()
        .to_string();
    for out in [
        update(&f, &["--authorization-signature", &file]),
        close(&f, &["--authorization-signature", &file]),
    ] {
        assert!(!out.status.success());
        assert!(
            text(&out).contains("not the MlDsa44 key's signature"),
            "{}",
            text(&out)
        );
    }

    // The key file is of another root than the registered one.
    let other = KeyFile::from_commitment(&f.new_commitment()).to_json();
    fs::write(f.key_file(), other).unwrap();
    for out in [update(&f, &[]), close(&f, &[])] {
        assert!(!out.status.success());
        assert!(
            text(&out).contains("not the key file of the registered root"),
            "{}",
            text(&out)
        );
    }
    // No key file, and no seed to rebuild the registered root from.
    let out = f.cli(&["close", "--wallet-address", &f.wallet.pubkey().to_string()]);
    assert!(
        text(&out).contains("--registered-key-file"),
        "{}",
        text(&out)
    );
    assert_eq!(f.registry().unwrap().0, reg);
}

/// A wallet whose seed is at hand needs no file: the registered root is
/// rebuilt from the seed, and its first ML-DSA-44 key signs.
#[test]
#[serial]
fn a_seed_wallet_authorizes_with_a_derived_key() {
    let f = Fixture::new("seed");
    write_keypair_file(&f.wallet, f.path("wallet.json")).unwrap();
    let keypair = f.path("wallet.json").display().to_string();
    let seed = WalletSeed::from_keypair(&f.wallet);
    let root_of = |keys: &str| {
        let key_set: KeySet = keys.parse().unwrap();
        checked_commitment(&RustCryptoBackend, &seed, &key_set)
            .unwrap()
            .root()
    };

    // The default key set is registered; `update` moves to another one.
    let out = f.cli(&["register", "--keypair", &keypair]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        f.registry().unwrap().0.root,
        root_of("0x0101,0x0201,0x0301")
    );
    let out = f.cli(&["update", "--keypair", &keypair, "--keys", "0x0101,0x0201"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(f.registry().unwrap().0.root, root_of("0x0101,0x0201"));

    // Now that one is registered, and the tool must be told so.
    let out = f.cli(&["close", "--keypair", &keypair]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--registered-keys"), "{}", text(&out));
    assert!(f.registry().is_some());
    let out = f.cli(&[
        "close",
        "--keypair",
        &keypair,
        "--registered-keys",
        "0x0101,0x0201",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(f.registry().is_none());
}

/// An `update` to the registered root sends nothing, so it needs no
/// authorization, and writes the key file of the root, but not with
/// `--sign-only`, which writes nothing.
#[test]
#[serial]
fn an_update_to_the_registered_root_sends_nothing() {
    let f = Fixture::new("unchanged");
    f.holder_files();
    // Register the key that `update` moves to.
    for (new, key) in [("new.pk", "key.pk"), ("new.sig", "key.sig")] {
        fs::copy(f.path(new), f.path(key)).unwrap();
    }
    let reg = registered(&f);
    assert_eq!(reg.root, f.new_root());

    let written = f.path("written.json");
    let key_file = written.display().to_string();
    let out = update(&f, &["--key-file", &key_file, "--sign-only"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("root unchanged"), "{}", text(&out));
    assert!(!written.exists());

    let out = update(&f, &["--key-file", &key_file]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("root unchanged"), "{}", text(&out));
    assert_eq!(f.registry().unwrap().0, reg);
    let file = KeyFile::from_json(&fs::read_to_string(written).unwrap()).unwrap();
    assert_eq!(file.root().unwrap(), reg.root);
}

/// A `--signer` for an address that is signed here would replace a valid
/// signature, so it is refused, and so is the same address twice.
#[test]
#[serial]
fn signer_refuses_an_address_that_is_already_signed() {
    let f = Fixture::new("dup");
    f.holder_files();
    let payer = Keypair::new();
    write_keypair_file(&payer, f.path("payer.json")).unwrap();
    let fee_payer = f.path("payer.json").display().to_string();
    let hash = Address::new_unique().to_string();
    let sig = payer.sign_message(b"x").to_string();

    let out = register(
        &f,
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
        &["--blockhash", &hash, "--signer", &twice, "--signer", &twice],
    );
    assert!(text(&out).contains("given twice"), "{}", text(&out));
    assert!(f.registry().is_none());
}
