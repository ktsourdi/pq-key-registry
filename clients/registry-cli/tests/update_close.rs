//! `update` and `close`, authorized by the ML-DSA-44 key of the registered
//! root: derived from the wallet seed, or, for a wallet whose seed the tool
//! cannot read, signed with elsewhere by its holder. Runs the real binary
//! against a mock JSON-RPC node.

mod common;

use {
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    common::*,
    solana_address::Address,
    solana_hash::Hash,
    solana_keypair::{write_keypair_file, Keypair},
    solana_message::{v1, VersionedMessage},
    solana_pq_key_registry_interface::{
        authorization::{close_message, update_message, Authorization, SCHEME},
        instruction::{CloseData, UpdateData},
        key_set::EncodedKeySet,
        state::Registry,
    },
    solana_pq_key_registry_keys::{
        backend::{RustCryptoBackend, SignatureBackend},
        derive::WalletSeed,
        keyset::KeySet,
        tree::checked_commitment,
    },
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    wincode::ZeroCopy,
};

/// The data of the registry instruction of `tx`, after its discriminator,
/// which must be `discriminator`. The transaction is v1, so it fits, and asks
/// in its message for the compute units the ML-DSA-44 verification needs.
fn instruction_data(tx: &VersionedTransaction, discriminator: u8) -> &[u8] {
    let VersionedMessage::V1(message) = &tx.message else {
        panic!("a v1 transaction expected");
    };
    assert_eq!(message.config.compute_unit_limit, Some(1_400_000));
    assert!(wincode::serialize(tx).unwrap().len() <= v1::MAX_TRANSACTION_SIZE);
    let [ix] = &message.instructions[..] else {
        panic!("one instruction expected");
    };
    assert_eq!(ix.data[0], discriminator);
    &ix.data[1..]
}

/// Checks what the program checks: the key is in the root registered in
/// `reg`, with the key set and compact proof that follow the authorization,
/// and signed `message`.
fn assert_authorizes(
    authorization: &Authorization,
    key_set_and_proof: &[u8],
    reg: &Registry,
    message: &[u8],
) {
    let (key_set, proof) = EncodedKeySet::split_prefix(key_set_and_proof).unwrap();
    assert!(authorization.key_is_registered(reg, &key_set, proof));
    assert!(RustCryptoBackend.verify(
        SCHEME,
        &authorization.public_key,
        message,
        &authorization.signature
    ));
}

/// Without a key it can sign with, the tool prints the message for the
/// key's holder and sends nothing.
#[test]
fn update_and_close_print_the_message_for_the_key_holder() {
    let f = Fixture::new("message");
    f.holder_files();
    let reg = registered(&f);
    let program_id = f.program_id.to_bytes();

    let out = update(&f, &["--sign-only"]);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("--authorization-signature"),
        "{}",
        text(&out)
    );
    assert_eq!(
        authorization_message(&text(&out)),
        update_message(&program_id, &reg, &LIFETIME, &f.new_root()).concat()
    );

    let destination = Address::new_unique();
    let out = close(&f, &["--destination", &destination.to_string()]);
    assert!(!out.status.success());
    assert_eq!(
        authorization_message(&text(&out)),
        close_message(&program_id, &reg, &LIFETIME, &destination.to_bytes()).concat()
    );
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// The holder signs the authorization message, then the wallet signs the
/// transaction that `--sign-only` printed.
#[test]
fn update_and_close_with_the_holders_signature_then_signer() {
    let f = Fixture::new("update");
    f.holder_files();
    let reg = registered(&f);
    let address = f.wallet.pubkey().to_string();

    for command in [update, close] {
        let authorization_message = authorization_message(&text(&command(&f, &[])));
        let file = f
            .holder_signs(&authorization_message, "auth.sig")
            .display()
            .to_string();
        let authorization = file;

        // The wallet's signature is still missing.
        let out = command(&f, &["--authorization-signature", &authorization]);
        assert!(text(&out).contains("missing signature"), "{}", text(&out));

        let printed = text(&command(
            &f,
            &["--authorization-signature", &authorization, "--sign-only"],
        ));
        let message = BASE64
            .decode(field(&printed, "message to sign (base64):"))
            .unwrap();
        let blockhash = field(&printed, "blockhash:");
        let signature = f.wallet.sign_message(&message).to_string();
        let out = command(
            &f,
            &[
                "--authorization-signature",
                &authorization,
                "--blockhash",
                &blockhash,
                "--signer",
                &format!("{address}={signature}"),
            ],
        );
        assert!(out.status.success(), "{}", text(&out));
        let sent = f.rpc.node.0.lock().unwrap();
        let tx = sent.last().unwrap();
        assert_eq!(tx.message.serialize(), message);

        // The instruction carries the holder's authorization.
        let fixed = if sent.len() == 1 {
            core::mem::size_of::<UpdateData>()
        } else {
            core::mem::size_of::<CloseData>()
        };
        let (data, key_set) = instruction_data(tx, sent.len() as u8).split_at(fixed);
        let authorization = if sent.len() == 1 {
            let data = UpdateData::from_bytes(data).unwrap();
            assert_eq!(data.new_root, f.new_root());
            &data.authorization
        } else {
            &CloseData::from_bytes(data).unwrap().authorization
        };
        assert_eq!(authorization.lifetime, LIFETIME);
        assert_authorizes(authorization, key_set, &reg, &authorization_message);
    }
    assert_eq!(f.rpc.node.0.lock().unwrap().len(), 2);
}

/// The authorization names the slot it expires after: 150 slots after the
/// current one, `--authorization-lifetime` slots after it, or
/// `--authorization-expiry`, which every later run of the command must then
/// be given.
#[test]
fn the_authorization_expires_after_the_given_slot() {
    let f = Fixture::new("expiry");
    f.holder_files();
    let reg = registered(&f);
    let program_id = f.program_id.to_bytes();
    let wallet = f.wallet.pubkey().to_bytes();

    let out = text(&close(&f, &[]));
    assert_eq!(
        authorization_message(&out),
        close_message(&program_id, &reg, &LIFETIME, &wallet).concat()
    );

    let later = SLOT + 9_000;
    let expiry = later.to_string();
    let message = close_message(&program_id, &reg, &lifetime_at(later), &wallet).concat();
    for flags in [
        ["--authorization-expiry", &expiry],
        ["--authorization-lifetime", "9000"],
    ] {
        let out = text(&close(&f, &flags));
        assert_eq!(authorization_message(&out), message, "{flags:?}");
        assert!(
            out.contains(&format!("--authorization-expiry {later}")),
            "{out}"
        );
    }
    let signature = f.holder_signs(&message, "auth.sig").display().to_string();
    let with_signature = ["--authorization-signature", &signature];
    let printed = text(&close(
        &f,
        &[
            &with_signature[..],
            &["--authorization-expiry", &expiry, "--sign-only"],
        ]
        .concat(),
    ));
    assert_eq!(field(&printed, "authorization expiry:"), expiry);

    // Without the expiry slot of the signed message, another message is
    // built.
    let out = text(&close(&f, &with_signature));
    assert!(out.contains("not the MlDsa44 key's signature"), "{out}");
    assert!(out.contains("--authorization-expiry"), "{out}");

    // A slot that has passed.
    let out = text(&close(
        &f,
        &["--authorization-expiry", &(SLOT - 1).to_string()],
    ));
    assert!(out.contains("has passed"), "{out}");
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

#[test]
fn a_wrong_authorization_is_refused_before_anything_is_sent() {
    let f = Fixture::new("wrong");
    f.holder_files();
    registered(&f);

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
    registered_with(&f, Hash::new_from_array([1; 32]));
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
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}

/// A wallet whose seed is at hand needs no file: the registered root is
/// rebuilt from the seed, and its first ML-DSA-44 key signs.
#[test]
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
    let program_id = f.program_id.to_bytes();

    // The default key set is registered; `update` moves to another one.
    let reg = registered_with(&f, root_of("0x0101,0x0201,0x0301"));
    let out = f.cli(&["update", "--keypair", &keypair, "--keys", "0x0101,0x0201"]);
    assert!(out.status.success(), "{}", text(&out));
    {
        let sent = f.rpc.node.0.lock().unwrap();
        let (data, key_set) =
            instruction_data(&sent[0], 1).split_at(core::mem::size_of::<UpdateData>());
        let data = UpdateData::from_bytes(data).unwrap();
        assert_eq!(data.new_root, root_of("0x0101,0x0201"));
        // The key set, and the two siblings of leaf 0 that are not roots of
        // empty subtrees.
        assert_eq!(key_set[..7], [3, 1, 1, 1, 2, 1, 3]);
        assert_eq!(key_set.len(), 7 + 2 * 32);
        let message = update_message(&program_id, &reg, &LIFETIME, &data.new_root).concat();
        assert_authorizes(&data.authorization, key_set, &reg, &message);
    }

    // Now that one is registered, and the tool must be told so.
    let reg = registered_with(&f, root_of("0x0101,0x0201"));
    let out = f.cli(&["close", "--keypair", &keypair]);
    assert!(!out.status.success());
    assert!(text(&out).contains("--registered-keys"), "{}", text(&out));
    let out = f.cli(&[
        "close",
        "--keypair",
        &keypair,
        "--registered-keys",
        "0x0101,0x0201",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let sent = f.rpc.node.0.lock().unwrap();
    let (data, key_set) = instruction_data(&sent[1], 2).split_at(core::mem::size_of::<CloseData>());
    let message =
        close_message(&program_id, &reg, &LIFETIME, &f.wallet.pubkey().to_bytes()).concat();
    assert_authorizes(
        &CloseData::from_bytes(data).unwrap().authorization,
        key_set,
        &reg,
        &message,
    );
}

/// An `update` to the registered root sends nothing, so it needs no
/// authorization, and writes the key file of the root, but not with
/// `--sign-only`, which writes nothing.
#[test]
fn an_update_to_the_registered_root_sends_nothing() {
    let f = Fixture::new("unchanged");
    f.holder_files();
    let reg = registered_with(&f, f.new_root());
    let key_file = f.path("keys.json").display().to_string();
    let out = update(&f, &["--key-file", &key_file, "--sign-only"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("root unchanged"), "{}", text(&out));
    assert!(!f.path("keys.json").exists());

    let out = update(&f, &["--key-file", &key_file]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("root unchanged"), "{}", text(&out));
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
    let file = solana_pq_key_registry_keys::keyfile::KeyFile::from_json(
        &std::fs::read_to_string(f.path("keys.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(file.root().unwrap(), reg.root);
}

/// A `--signer` for an address that is signed here would replace a valid
/// signature, so it is refused, and so is the same address twice.
#[test]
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
    assert!(f.rpc.node.0.lock().unwrap().is_empty());
}
