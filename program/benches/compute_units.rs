//! Compute units of each instruction, written to `benches/compute_units.md`.
//!
//! Runs the compiled program under Mollusk, like the tests: `cargo build-sbf
//! --manifest-path program/Cargo.toml` first, then `make bench-program`.
//!
//! `Create` searches for the PDA bump, paying for one address derivation per
//! candidate, so its cost depends on the wallet. About half of all wallets get
//! bump 255 and each lower bump is half as common, so the wallets benched, with
//! bumps 255, 254, 253 and 249, bound the cost for 1 in 2, 3 in 4, 7 in 8 and
//! 99 in 100 wallets.
//! `Update` and `Close` re-derive the PDA from the stored bump, so their cost
//! does not depend on it. Nearly all of it is the ML-DSA-44 verification,
//! which varies a little with the public key and the signature (rejection
//! sampling).

#[path = "../tests/common/mod.rs"]
mod common;

use {
    common::{h, key_set, registry_of, system_account, Owner, LIFETIME, SOL},
    mollusk_svm::{program::keyed_account_for_system_program, Mollusk},
    mollusk_svm_bencher::MolluskComputeUnitBencher,
    solana_address::Address,
    solana_pq_key_registry_interface::{
        authorization::{close_message, update_message},
        find_registry_address, instruction,
        state::ACCOUNT_LEN,
    },
};

const PROGRAM_ID: Address = Address::new_from_array([7; 32]);

/// The first wallet, counting up from zero, whose registry PDA has `bump`.
fn wallet_with_bump(bump: u8) -> (Address, Address) {
    (0u64..)
        .map(|i| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&i.to_le_bytes());
            Address::new_from_array(bytes)
        })
        .find_map(|wallet| {
            let (registry, b) = find_registry_address(&PROGRAM_ID, &wallet);
            (b == bump).then_some((wallet, registry))
        })
        .unwrap()
}

fn main() {
    let mut mollusk = Mollusk::new(&PROGRAM_ID, "solana_pq_key_registry_program");
    let owner = Owner::new(1);
    let deposit = mollusk.sysvars().rent.minimum_balance(ACCOUNT_LEN);

    // `Create` for each bump, against the PDA funded with the deposit.
    let creates = [255, 254, 253, 249].map(|bump| {
        let (wallet, registry) = wallet_with_bump(bump);
        let ix = instruction::create(&PROGRAM_ID, &wallet, owner.root(&wallet));
        let accounts = vec![
            (wallet, system_account(SOL)),
            (registry, system_account(deposit)),
            keyed_account_for_system_program(),
        ];
        (format!("create (bump {bump})"), ix, accounts)
    });

    // `Update` and `Close` start from the registry `Create` leaves, a slot
    // later: they refuse a registry created in the current slot.
    let (wallet, registry) = wallet_with_bump(255);
    let (_, create_ix, create_accounts) = &creates[0];
    let registered = mollusk
        .process_instruction(create_ix, create_accounts)
        .get_account(&registry)
        .unwrap()
        .clone();
    mollusk.warp_to_slot(mollusk.sysvars().clock.slot.saturating_add(1));
    let reg = registry_of(&registered);
    let program_id = PROGRAM_ID.to_bytes();
    let update_ix = instruction::update(
        &PROGRAM_ID,
        &wallet,
        h(2),
        owner.authorize(&update_message(&program_id, &reg, &LIFETIME, &h(2))),
        &key_set(),
        &owner.proof,
    );
    let accounts = vec![(wallet, system_account(SOL)), (registry, registered)];
    let close_ix = |destination: Address| {
        instruction::close(
            &PROGRAM_ID,
            &wallet,
            &destination,
            owner.authorize(&close_message(
                &program_id,
                &reg,
                &LIFETIME,
                &destination.to_bytes(),
            )),
            &key_set(),
            &owner.proof,
        )
    };
    // The CLI closes into the wallet unless given another destination.
    let close_to_wallet_ix = close_ix(wallet);
    let destination = Address::new_from_array([9; 32]);
    let close_elsewhere_ix = close_ix(destination);
    let mut close_elsewhere_accounts = accounts.clone();
    close_elsewhere_accounts.push((destination, system_account(0)));

    let mut bencher = MolluskComputeUnitBencher::new(mollusk);
    for (name, ix, accounts) in &creates {
        bencher = bencher.bench((name, ix, accounts));
    }
    bencher
        .bench(("update", &update_ix, &accounts))
        .bench(("close (to the wallet)", &close_to_wallet_ix, &accounts))
        .bench((
            "close (to another account)",
            &close_elsewhere_ix,
            &close_elsewhere_accounts,
        ))
        .must_pass(true)
        .execute();
}
