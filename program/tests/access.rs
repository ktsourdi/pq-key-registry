//! Who may call `Update` and `Close`: top-level calls only, the owner, a key
//! of the registered root, and the right accounts.

mod common;

use {
    common::*,
    mollusk_svm::{
        program::{create_program_account_loader_v3, keyed_account_for_system_program},
        result::ProgramResult,
    },
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_pq_key_registry_interface::authorization::{close_message, update_message},
    solana_pq_key_registry_interface::{
        authorization::Authorization,
        error::RegistryError,
        instruction,
        key_set::EncodedKeySet,
        state::{Registry, ACCOUNT_VERSION},
    },
    solana_program_error::ProgramError,
};

#[test]
fn instructions_must_be_top_level() {
    let mut env = setup();
    // A program the wallet signs a transaction for. It sends a registry
    // instruction on through CPI with the wallet's signature, which carries
    // into the CPI.
    let caller = Address::new_unique();
    env.mollusk
        .add_program(&caller, "solana_pq_key_registry_cpi_caller");
    let program = (
        env.program_id,
        create_program_account_loader_v3(&env.program_id),
    );
    let program_id = env.program_id;
    let via_cpi = |ix: &Instruction| {
        let mut accounts = ix.accounts.clone();
        accounts.push(AccountMeta::new_readonly(program_id, false));
        Instruction {
            program_id: caller,
            accounts,
            data: ix.data.clone(),
        }
    };

    // `Create`.
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.create_ix(env.wallet, h(7))),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    let acct = r.get_account(&env.registry).unwrap();
    assert_eq!(acct.owner, solana_system_interface::program::id());
    assert!(acct.data.is_empty());

    // `Update` and `Close` with a valid authorization.
    let registered = env.registered(env.root);
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.update_ix(env.wallet, h(8), &registered)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&env.registry).unwrap(), &registered);

    let dest = Address::new_unique();
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.close_ix(env.wallet, dest, &registered)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            (dest, system_account(5)),
            program,
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&env.registry).unwrap(), &registered);

    // The same instructions as instructions of the transaction.
    let (r, updated) = env.update(
        &env.update_ix(env.wallet, env.root, &registered),
        &registered,
    );
    assert_eq!(r, ProgramResult::Success);
    // `Update` and `Close` refuse a registry updated in the current slot.
    env.mollusk.warp_to_slot(env.slot().saturating_add(1));
    let r = env.close(&env.close_ix(env.wallet, dest, &updated), &updated, dest);
    assert_eq!(r, ProgramResult::Success);
}

#[test]
fn update_and_close_check_ownership() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let other = Address::new_unique();

    // Another wallet cannot update or close this registry.
    let mut ix = env.update_ix(other, h(9), &acct);
    ix.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &ix,
        &[(other, system_account(SOL)), (env.registry, acct.clone())],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));
    let mut ix = env.close_ix(other, other, &acct);
    ix.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &ix,
        &[(other, system_account(SOL)), (env.registry, acct.clone())],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));

    // Zero root.
    let (r, _) = env.update(&env.update_ix(env.wallet, h(0), &acct), &acct);
    assert_eq!(r, custom(RegistryError::ZeroRoot));

    // Closing into the registry itself.
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, env.registry, &acct),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::InvalidDestination));

    // No registration.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, h(9), &acct),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, Account::default()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::Uninitialized));

    // Valid-looking registry data at an address that is not the PDA.
    let fake = Address::new_unique();
    let mut ix = env.update_ix(env.wallet, h(9), &acct);
    ix.accounts[1].pubkey = fake;
    let r = env.mollusk.process_instruction(
        &ix,
        &[(env.wallet, system_account(SOL)), (fake, acct.clone())],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // An account owned by another program.
    let mut foreign = acct.clone();
    foreign.owner = Address::new_unique();
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, h(9), &acct),
        &[(env.wallet, system_account(SOL)), (env.registry, foreign)],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::IllegalOwner)
    );
}

/// `Update` to `h(8)` and `Close` to a fresh destination of the registry in
/// state `registry`, each with the owner's authorization, and the key set
/// and compact proof that follow it, changed by `change`.
fn update_and_close_with(
    env: &Env,
    registry: &Account,
    change: impl Fn(&mut Authorization, &mut Vec<u8>),
) -> [ProgramResult; 2] {
    let dest = Address::new_unique();
    // With three keys, the proof of leaf 0 is two siblings.
    let following = [
        &KEY_SET[..],
        env.owner.proof[0].as_bytes(),
        env.owner.proof[1].as_bytes(),
    ]
    .concat();
    let changed = |mut authorization: Authorization| {
        let mut following = following.clone();
        change(&mut authorization, &mut following);
        (authorization, following)
    };
    // An instruction is built with what canonically follows, then given the
    // changed bytes.
    let with = |mut ix: Instruction, changed: Vec<u8>| {
        assert!(ix.data.ends_with(&following));
        ix.data
            .truncate(ix.data.len().saturating_sub(following.len()));
        ix.data.extend(changed);
        ix
    };
    let (authorization, set) = changed(env.authorize_update(registry, h(8)));
    let update = instruction::update(
        &env.program_id,
        &env.wallet,
        h(8),
        authorization,
        &key_set(),
        &env.owner.proof,
    );
    let (authorization, set_of_close) = changed(env.authorize_close(registry, dest));
    let close = instruction::close(
        &env.program_id,
        &env.wallet,
        &dest,
        authorization,
        &key_set(),
        &env.owner.proof,
    );
    [
        env.update(&with(update, set), registry).0,
        env.close(&with(close, set_of_close), registry, dest),
    ]
}

#[test]
fn update_and_close_need_a_key_of_the_root() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let both = |e: RegistryError| [custom(e), custom(e)];
    let ok = [ProgramResult::Success, ProgramResult::Success];
    assert_eq!(update_and_close_with(&env, &acct, |_, _| ()), ok);

    // Another key, with its own valid signature and a proof for its own tree.
    let stranger = Owner::new(2);
    let reg = registry_of(&acct);
    let dest = Address::new_unique();
    let program_id = env.program_id.to_bytes();
    let update = instruction::update(
        &env.program_id,
        &env.wallet,
        h(8),
        stranger.authorize(&update_message(&program_id, &reg, &LIFETIME, &h(8))),
        &key_set(),
        &stranger.proof,
    );
    assert_eq!(
        env.update(&update, &acct).0,
        custom(RegistryError::KeyNotInRoot)
    );
    let close = instruction::close(
        &env.program_id,
        &env.wallet,
        &dest,
        stranger.authorize(&close_message(
            &program_id,
            &reg,
            &LIFETIME,
            &dest.to_bytes(),
        )),
        &key_set(),
        &stranger.proof,
    );
    assert_eq!(
        env.close(&close, &acct, dest),
        custom(RegistryError::KeyNotInRoot)
    );

    // The owner's key with a changed proof, or with another key set: none
    // leads to the root.
    assert_eq!(
        update_and_close_with(&env, &acct, |_, f| f[KEY_SET.len()] ^= 1),
        both(RegistryError::KeyNotInRoot)
    );
    // A proof with a sibling too few or too many, the second being the root
    // of the empty subtree that the program computes itself.
    assert_eq!(
        update_and_close_with(&env, &acct, |_, f| f.truncate(KEY_SET.len() + 32)),
        both(RegistryError::KeyNotInRoot)
    );
    let empty = env.owner.proof[2];
    assert_eq!(
        update_and_close_with(&env, &acct, |_, f| f.extend(empty.as_bytes())),
        both(RegistryError::KeyNotInRoot)
    );
    assert_eq!(
        update_and_close_with(&env, &acct, |a, _| a.public_key[100] ^= 1),
        both(RegistryError::KeyNotInRoot)
    );
    assert_eq!(
        update_and_close_with(&env, &acct, |_, f| {
            f.splice(..KEY_SET.len(), [1, 1, 1]);
        }),
        both(RegistryError::KeyNotInRoot)
    );

    // Not a canonical key set: missing, truncated, without ML-DSA-44, or with
    // two ML-DSA-44 keys.
    for bad in [
        vec![],
        KEY_SET[..6].to_vec(),
        vec![1, 1, 2],
        vec![2, 1, 1, 1, 1],
    ] {
        assert!(EncodedKeySet::parse(&bad).is_err());
        assert_eq!(
            update_and_close_with(&env, &acct, |_, f| *f = bad.clone()),
            both(RegistryError::InvalidKeySet)
        );
    }
}

#[test]
fn update_and_close_need_a_signature_of_what_they_do() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let dest = Address::new_unique();

    // A changed signature.
    assert_eq!(
        update_and_close_with(&env, &acct, |a, _| a.signature[40] ^= 1),
        [
            custom(RegistryError::InvalidSignature),
            custom(RegistryError::InvalidSignature)
        ]
    );

    // A later expiry than the signed one.
    assert_eq!(
        update_and_close_with(&env, &acct, |a, _| a.lifetime[1] ^= 1),
        [
            custom(RegistryError::InvalidSignature),
            custom(RegistryError::InvalidSignature)
        ]
    );

    // An authorization of another root, of a `Close`, or of the same
    // `Update` by another program.
    let update_with = |authorization| {
        let ix = instruction::update(
            &env.program_id,
            &env.wallet,
            h(8),
            authorization,
            &key_set(),
            &env.owner.proof,
        );
        env.update(&ix, &acct).0
    };
    let reg = registry_of(&acct);
    assert_eq!(
        update_with(env.authorize_update(&acct, h(9))),
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        update_with(env.authorize_close(&acct, Address::new_from_array([8; 32]))),
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        update_with(
            env.owner
                .authorize(&update_message(&[9; 32], &reg, &LIFETIME, &h(8)))
        ),
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        update_with(env.authorize_update(&acct, h(8))),
        ProgramResult::Success
    );

    // An authorization of another destination, or of an `Update`.
    let close_with = |authorization| {
        let ix = instruction::close(
            &env.program_id,
            &env.wallet,
            &dest,
            authorization,
            &key_set(),
            &env.owner.proof,
        );
        env.close(&ix, &acct, dest)
    };
    assert_eq!(
        close_with(env.authorize_close(&acct, Address::new_unique())),
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        close_with(env.authorize_update(&acct, Hash::new_from_array(dest.to_bytes()))),
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        close_with(env.authorize_close(&acct, dest)),
        ProgramResult::Success
    );
}

/// An authorization is good for one state of the registry: every `Update`
/// moves it to a state it has never been in.
#[test]
fn an_authorization_cannot_be_replayed() {
    let mut env = setup();
    let first = env.registered(env.root);
    let update = env.update_ix(env.wallet, env.root, &first);
    let close = env.close_ix(env.wallet, env.wallet, &first);

    // The root is unchanged, so only the slot tells the states apart.
    let (r, second) = env.update(&update, &first);
    assert_eq!(r, ProgramResult::Success);
    let (before, after) = (registry_of(&first), registry_of(&second));
    assert_eq!(after.updated_slot, env.slot().to_le_bytes());
    assert_ne!(after.updated_slot, before.updated_slot);
    assert_eq!(
        Registry {
            updated_slot: before.updated_slot,
            ..after.clone()
        },
        before
    );
    // `Update` and `Close` refuse a registry updated in the current slot.
    env.mollusk.warp_to_slot(env.slot().saturating_add(1));
    assert_eq!(
        env.update(&update, &second).0,
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        env.close(&close, &second, env.wallet),
        custom(RegistryError::InvalidSignature)
    );

    // Closed and created again with the same root, in a later slot.
    let again = env.registered(env.root);
    let (before, after) = (registry_of(&first), registry_of(&again));
    assert_ne!(after.updated_slot, before.updated_slot);
    assert_eq!(
        Registry {
            updated_slot: before.updated_slot,
            ..after.clone()
        },
        before
    );
    assert_eq!(
        env.update(&update, &again).0,
        custom(RegistryError::InvalidSignature)
    );
    assert_eq!(
        env.close(&close, &again, env.wallet),
        custom(RegistryError::InvalidSignature)
    );
}

/// An authorization that did not land cannot be used long after, when the
/// registry is still in the state it was signed for.
#[test]
fn an_authorization_expires_after_its_slot() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let ok = [ProgramResult::Success, ProgramResult::Success];
    env.mollusk.warp_to_slot(EXPIRY_SLOT);
    assert_eq!(update_and_close_with(&env, &acct, |_, _| ()), ok);
    env.mollusk.warp_to_slot(EXPIRY_SLOT + 1);
    assert_eq!(
        update_and_close_with(&env, &acct, |_, _| ()),
        [
            custom(RegistryError::AuthorizationExpired),
            custom(RegistryError::AuthorizationExpired)
        ]
    );
}

/// `Update` moves the slot that expiries count from, so the registry can be
/// authorized for as long as it is updated, not only for 2^32 − 1 slots after
/// `Create`.
#[test]
fn an_expiry_counts_from_the_last_update() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let updated_in = FIRST_SLOT + 100;
    env.mollusk.warp_to_slot(updated_in);
    let update = env.update_ix(env.wallet, env.root, &acct);
    let (r, updated) = env.update(&update, &acct);
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(registry_of(&updated).updated_slot, updated_in.to_le_bytes());

    let expiry_slot = updated_in + (EXPIRY_SLOT - FIRST_SLOT);
    let ok = [ProgramResult::Success, ProgramResult::Success];
    env.mollusk.warp_to_slot(expiry_slot);
    assert_eq!(update_and_close_with(&env, &updated, |_, _| ()), ok);
    env.mollusk.warp_to_slot(expiry_slot + 1);
    assert_eq!(
        update_and_close_with(&env, &updated, |_, _| ()),
        [
            custom(RegistryError::AuthorizationExpired),
            custom(RegistryError::AuthorizationExpired)
        ]
    );
}

/// Otherwise a registry could be updated back to a root it had in the slot,
/// or closed and created again in it, back in a state it has been in.
#[test]
fn update_and_close_refuse_a_registry_created_in_this_slot() {
    let mut env = setup();
    let (r, acct) = env.create(env.funded(), env.root);
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(registry_of(&acct).updated_slot, FIRST_SLOT.to_le_bytes());
    assert_eq!(
        update_and_close_with(&env, &acct, |_, _| ()),
        [
            custom(RegistryError::UpdatedThisSlot),
            custom(RegistryError::UpdatedThisSlot)
        ]
    );
    env.mollusk.warp_to_slot(env.slot() + 1);
    assert_eq!(
        update_and_close_with(&env, &acct, |_, _| ()),
        [ProgramResult::Success, ProgramResult::Success]
    );
}

/// Nor in the slot it was updated in.
#[test]
fn update_and_close_refuse_a_registry_updated_in_this_slot() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let update = env.update_ix(env.wallet, env.root, &acct);
    let (r, updated) = env.update(&update, &acct);
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(
        update_and_close_with(&env, &updated, |_, _| ()),
        [
            custom(RegistryError::UpdatedThisSlot),
            custom(RegistryError::UpdatedThisSlot)
        ]
    );
    env.mollusk.warp_to_slot(env.slot() + 1);
    assert_eq!(
        update_and_close_with(&env, &updated, |_, _| ()),
        [ProgramResult::Success, ProgramResult::Success]
    );
}

#[test]
fn update_and_close_need_the_signature_and_accounts() {
    let mut env = setup();
    let acct = env.registered(env.root);
    let dest = Address::new_unique();
    let update_accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
    ];
    let close_accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
        (dest, system_account(5)),
    ];
    let failure = |e| ProgramResult::Failure(e);

    // The wallet did not sign.
    let mut ix = env.update_ix(env.wallet, h(8), &acct);
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::MissingRequiredSignature)
    );
    let mut ix = env.close_ix(env.wallet, dest, &acct);
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(&ix, &close_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::MissingRequiredSignature)
    );

    // The registry is not writable.
    let mut ix = env.update_ix(env.wallet, h(8), &acct);
    ix.accounts[1].is_writable = false;
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));

    // The destination is not writable.
    let mut ix = env.close_ix(env.wallet, dest, &acct);
    ix.accounts[2].is_writable = false;
    let r = env.mollusk.process_instruction(&ix, &close_accounts);
    assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));

    // Too few accounts.
    let mut ix = env.close_ix(env.wallet, dest, &acct);
    ix.accounts.pop();
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::NotEnoughAccountKeys)
    );

    // Data shorter than the fixed-length part, which the key set and two
    // siblings follow, or no instruction at all.
    let update = env.update_ix(env.wallet, h(8), &acct);
    let close = env.close_ix(env.wallet, dest, &acct);
    for (ix, accounts) in [
        (&update, &update_accounts[..]),
        (&close, &close_accounts[..]),
    ] {
        for len in [ix.data.len() - KEY_SET.len() - 2 * 32 - 1, 1, 0] {
            let mut ix = ix.clone();
            ix.data.truncate(len);
            let r = env.mollusk.process_instruction(&ix, accounts);
            assert_eq!(
                r.program_result,
                failure(ProgramError::InvalidInstructionData)
            );
        }
    }
    let mut ix = update;
    ix.data[0] = 3;
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::InvalidInstructionData)
    );
}

#[test]
fn update_and_close_reject_malformed_registry_data() {
    let mut env = setup();
    let registered = env.registered(env.root);
    let program_owned = |data: Vec<u8>| Account {
        data,
        ..registered.clone()
    };
    let with_version = |version: u8| {
        let mut data = registered.data.clone();
        data[0] = version;
        program_owned(data)
    };
    let mut shorter = registered.data.clone();
    shorter.pop();
    // Owned by the program and at the PDA, but not a registry that `Create`
    // initialized.
    for acct in [
        program_owned(Vec::new()),
        program_owned(shorter),
        with_version(0),
        with_version(ACCOUNT_VERSION + 1),
    ] {
        assert_eq!(
            env.update_and_close(env.registry, &acct, |_| ()),
            [
                ProgramResult::Failure(ProgramError::InvalidAccountData),
                ProgramResult::Failure(ProgramError::InvalidAccountData)
            ]
        );
    }
}

#[test]
fn close_checks_the_registry_like_update() {
    let mut env = setup();
    let registered = env.registered(env.root);
    let fail = |e: ProgramError| [ProgramResult::Failure(e.clone()), ProgramResult::Failure(e)];

    // No registration.
    assert_eq!(
        env.update_and_close(env.registry, &env.funded(), |_| ()),
        [
            custom(RegistryError::Uninitialized),
            custom(RegistryError::Uninitialized)
        ]
    );
    // An account owned by another program.
    let foreign = Account {
        owner: Address::new_unique(),
        ..registered.clone()
    };
    assert_eq!(
        env.update_and_close(env.registry, &foreign, |_| ()),
        fail(ProgramError::IllegalOwner)
    );
    // Valid-looking registry data at an address that is not the PDA.
    assert_eq!(
        env.update_and_close(Address::new_unique(), &registered, |_| ()),
        [
            custom(RegistryError::InvalidRegistryAddress),
            custom(RegistryError::InvalidRegistryAddress)
        ]
    );
    // The registry is not writable.
    assert_eq!(
        env.update_and_close(env.registry, &registered, |m| m.is_writable = false),
        fail(ProgramError::InvalidArgument)
    );
}

#[test]
fn create_and_update_need_their_accounts() {
    let env = setup();
    // `Create` without the System Program, `Update` without the registry.
    let mut create = env.create_ix(env.wallet, h(7));
    create.accounts.pop();
    let mut update = env.update_ix(env.wallet, h(8), &env.funded());
    update.accounts.pop();
    for ix in [create, update] {
        let r = env.mollusk.process_instruction(
            &ix,
            &[
                (env.wallet, system_account(SOL)),
                (env.registry, env.funded()),
            ],
        );
        assert_eq!(
            r.program_result,
            ProgramResult::Failure(ProgramError::NotEnoughAccountKeys)
        );
    }
}
