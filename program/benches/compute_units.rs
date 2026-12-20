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
//! does not depend on it.

use {
    mollusk_svm::{program::keyed_account_for_system_program, Mollusk},
    mollusk_svm_bencher::MolluskComputeUnitBencher,
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        find_registry_address, instruction, lock::lock_of, state::ACCOUNT_LEN,
    },
    solana_system_interface::program::ID as SYSTEM_PROGRAM_ID,
};

const PROGRAM_ID: Address = Address::new_from_array([7; 32]);
const SOL: u64 = 1_000_000_000;

const ROOT_0: Hash = Hash::new_from_array([0x01; 32]);
const ROOT_1: Hash = Hash::new_from_array([0x02; 32]);
const NONCE_0: [u8; 16] = [0x22; 16];
const UNLOCK_0: Hash = Hash::new_from_array([0x11; 32]);
const NONCE_1: [u8; 16] = [0x44; 16];
const UNLOCK_1: Hash = Hash::new_from_array([0x33; 32]);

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

fn system_account(lamports: u64) -> Account {
    Account::empty(lamports, &SYSTEM_PROGRAM_ID)
}

fn main() {
    let mollusk = Mollusk::new(&PROGRAM_ID, "solana_pq_key_registry_program");
    let deposit = mollusk.sysvars().rent.minimum_balance(ACCOUNT_LEN);

    // `Create` for each bump, against the PDA funded with the deposit.
    let creates = [255, 254, 253, 249].map(|bump| {
        let (wallet, registry) = wallet_with_bump(bump);
        let ix = instruction::create(
            &PROGRAM_ID,
            &wallet,
            ROOT_0,
            NONCE_0,
            lock_of(UNLOCK_0.as_bytes()),
        );
        let accounts = vec![
            (wallet, system_account(SOL)),
            (registry, system_account(deposit)),
            keyed_account_for_system_program(),
        ];
        (format!("create (bump {bump})"), ix, accounts)
    });

    // `Update` and `Close` start from the registry `Create` leaves.
    let (wallet, registry) = wallet_with_bump(255);
    let (_, create_ix, create_accounts) = &creates[0];
    let registered = mollusk
        .process_instruction(create_ix, create_accounts)
        .get_account(&registry)
        .unwrap()
        .clone();
    let update_ix = instruction::update(
        &PROGRAM_ID,
        &wallet,
        ROOT_1,
        UNLOCK_0,
        NONCE_1,
        lock_of(UNLOCK_1.as_bytes()),
    );
    let accounts = vec![(wallet, system_account(SOL)), (registry, registered)];
    // The CLI closes into the wallet unless given another destination.
    let close_ix = instruction::close(&PROGRAM_ID, &wallet, &wallet, UNLOCK_0);
    let destination = Address::new_from_array([9; 32]);
    let close_elsewhere_ix = instruction::close(&PROGRAM_ID, &wallet, &destination, UNLOCK_0);
    let mut close_elsewhere_accounts = accounts.clone();
    close_elsewhere_accounts.push((destination, system_account(0)));

    let mut bencher = MolluskComputeUnitBencher::new(mollusk);
    for (name, ix, accounts) in &creates {
        bencher = bencher.bench((name, ix, accounts));
    }
    bencher
        .bench(("update", &update_ix, &accounts))
        .bench(("close (to the wallet)", &close_ix, &accounts))
        .bench((
            "close (to another account)",
            &close_elsewhere_ix,
            &close_elsewhere_accounts,
        ))
        .must_pass(true)
        .execute();
}
