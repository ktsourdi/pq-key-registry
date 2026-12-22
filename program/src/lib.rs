#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! PQ key registry program.
//!
//! Binds a wallet address to a Merkle root committing to post-quantum public
//! keys. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md) for the protocol.
//!
//! The program stores only the root. `Update` and `Close` also need an
//! ML-DSA-44 signature by a key of the registered root, which the program
//! verifies, so a forged ed25519 signature alone cannot change or delete a
//! registered root.

use {
    core::mem::MaybeUninit,
    pinocchio::{
        cpi::{Seed, Signer},
        error::ProgramError,
        program_entrypoint,
        sysvars::{clock::Clock, rent::Rent, Sysvar},
        AccountView, Address, ProgramResult,
    },
    pinocchio_system::instructions::CreateAccountAllowPrefund,
    solana_hash::Hash,
    solana_ml_dsa::ml_dsa_44::{Signature, VerifyingKey},
    solana_pq_key_registry_interface::{
        authorization::{
            close_message, update_message, Authorization, Message, CLOSE_TAG, UPDATE_TAG,
        },
        error::RegistryError,
        instruction::{CloseData, CreateData, RegistryInstruction, UpdateData},
        key_set::EncodedKeySet,
        merkle::ZERO_ROOT,
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
        REGISTRY_SEED,
    },
    wincode::ZeroCopy,
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();
program_entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    // The wallet's signature carries into CPI, so without this any program
    // the wallet signs a transaction for could register its own root for the
    // wallet, in an inner instruction that wallet previews may not show.
    if stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(err(RegistryError::NotTopLevel));
    }
    let (discriminant, rest) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let instruction_discriminant =
        wincode::deserialize(&[*discriminant]).map_err(|_| ProgramError::InvalidInstructionData)?;
    match instruction_discriminant {
        RegistryInstruction::Create => {
            let CreateData { root } =
                CreateData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_create(program_id, accounts, root)
        }
        RegistryInstruction::Update => {
            let (data, key_set_and_proof) = split_fixed::<UpdateData>(rest)?;
            let UpdateData {
                new_root,
                authorization,
            } = UpdateData::from_bytes(data).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_update(
                program_id,
                accounts,
                new_root,
                authorization,
                key_set_and_proof,
            )
        }
        RegistryInstruction::Close => {
            let (data, key_set_and_proof) = split_fixed::<CloseData>(rest)?;
            let CloseData { authorization } =
                CloseData::from_bytes(data).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_close(program_id, accounts, authorization, key_set_and_proof)
        }
    }
}

/// Splits instruction data into the fixed-length `T` and what follows it, the
/// key set and the compact proof.
fn split_fixed<T>(data: &[u8]) -> Result<(&[u8], &[u8]), ProgramError> {
    data.split_at_checked(core::mem::size_of::<T>())
        .ok_or(ProgramError::InvalidInstructionData)
}

fn err(e: RegistryError) -> ProgramError {
    ProgramError::Custom(e.into())
}

/// The stack height of an instruction of the transaction itself; each CPI
/// adds one.
const TRANSACTION_LEVEL_STACK_HEIGHT: u64 = 1;

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn stack_height() -> u64 {
    // SAFETY: The syscall takes no arguments and only returns a value.
    unsafe { pinocchio::syscalls::sol_get_stack_height() }
}

/// Off-chain builds never run an instruction.
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn stack_height() -> u64 {
    0
}

fn check_registry_account(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
) -> Result<(), ProgramError> {
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if !registry.owned_by(program_id) {
        return Err(if registry.owned_by(&pinocchio_system::ID) {
            err(RegistryError::Uninitialized)
        } else {
            ProgramError::IllegalOwner
        });
    }
    Ok(())
}

/// Checks that `registry` is `wallet`'s initialized registry and returns its
/// contents.
fn load<'r>(
    registry_address: &Address,
    registry_data: &'r mut [u8],
    program_id: &Address,
    wallet: &AccountView,
) -> Result<&'r mut Registry, ProgramError> {
    let reg =
        Registry::from_bytes_mut(registry_data).map_err(|_| ProgramError::InvalidAccountData)?;
    if reg.account_version != ACCOUNT_VERSION {
        return Err(ProgramError::InvalidAccountData);
    }
    if reg.wallet != wallet.address().to_bytes() {
        return Err(err(RegistryError::WalletMismatch));
    }
    // The program only ever writes accounts at their PDA, so this cannot fail
    // for an account it owns. Checked anyway: it is cheap (one SHA-256).
    let expected = Address::derive_address(
        &[REGISTRY_SEED, wallet.address().as_ref()],
        Some(reg.bump),
        program_id,
    );
    if *registry_address != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    Ok(reg)
}

/// Checks that the key of `authorization` is the ML-DSA-44 key of the root
/// registered in `reg`, as the key set and the compact proof show.
fn check_key(
    reg: &Registry,
    authorization: &Authorization,
    key_set_and_proof: &[u8],
) -> Result<(), ProgramError> {
    let (key_set, proof) = EncodedKeySet::split_prefix(key_set_and_proof)
        .map_err(|_| err(RegistryError::InvalidKeySet))?;
    if !authorization.key_is_registered(reg, &key_set, proof) {
        return Err(err(RegistryError::KeyNotInRoot));
    }
    Ok(())
}

/// The length of the longest authorization message: the tag's length byte,
/// the tag, four 32-byte, one 8-byte and one 4-byte fields.
const MESSAGE_MAX_LEN: usize = 1 + UPDATE_TAG.len() + 4 * 32 + 8 + 4;
const _: () = assert!(CLOSE_TAG.len() <= UPDATE_TAG.len());

/// Checks that `reg` was not created or last updated in the slot `slot`. So
/// `Update` moves `updated_slot` forward and the registry never returns to a
/// state it has been in, and a registry created again after `Close` has a
/// later `updated_slot` than any state of the closed one: no signature for
/// one state is good for another.
fn check_not_updated_this_slot(reg: &Registry, slot: u64) -> ProgramResult {
    if slot <= u64::from_le_bytes(reg.updated_slot) {
        return Err(err(RegistryError::UpdatedThisSlot));
    }
    Ok(())
}

/// Checks that `authorization` has not expired for `reg` in the slot `slot`.
fn check_expiry(reg: &Registry, authorization: &Authorization, slot: u64) -> ProgramResult {
    if authorization.is_expired(reg, slot) {
        return Err(err(RegistryError::AuthorizationExpired));
    }
    Ok(())
}

/// Checks the signature of `authorization` on `message`, as
/// `ML-DSA.Verify(pk, M, sig, ctx = "")` with `M` the concatenation of the
/// parts of `message`.
fn check_signature(authorization: &Authorization, message: &Message) -> Result<(), ProgramError> {
    // Uninitialized: zeroing it would cost compute units, and only the bytes
    // written below are read.
    let mut buffer = [MaybeUninit::<u8>::uninit(); MESSAGE_MAX_LEN];
    let mut rest = &mut buffer[..];
    for part in message {
        let (to, after) = rest
            .split_at_mut_checked(part.len())
            .ok_or(err(RegistryError::InvalidSignature))?;
        to.write_copy_of_slice(part);
        rest = after;
    }
    let len = MESSAGE_MAX_LEN.saturating_sub(rest.len());
    // SAFETY: the loop wrote `buffer[..len]`.
    let message = unsafe { core::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), len) };
    let key = VerifyingKey::<false>::ref_from_bytes(&authorization.public_key)
        .map_err(|_| err(RegistryError::InvalidSignature))?;
    let signature = Signature::ref_from_bytes(&authorization.signature)
        .map_err(|_| err(RegistryError::InvalidSignature))?;
    key.verify(message, signature)
        .map_err(|_| err(RegistryError::InvalidSignature))
}

/// Accounts: `[s] wallet`, `[w] registry`, `[] system_program`.
///
/// Moves no lamports: the client funds the registry with a System Program
/// transfer earlier in the transaction (any account can pay). Lamports
/// already at the PDA count, so pre-funding cannot block registration.
///
/// Allocates and assigns the PDA with one System Program
/// `CreateAccountAllowPrefund` CPI, which needs the runtime feature
/// `create_account_allow_prefund`.
fn process_create(
    program_id: &Address,
    accounts: &mut [AccountView],
    root: &Hash,
) -> ProgramResult {
    let [wallet, registry, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if *root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    // The runtime lets a program invoke only programs passed to it, and the
    // allocation below is a System Program CPI.
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected, bump) =
        Address::derive_program_address(&[REGISTRY_SEED, wallet.address().as_ref()], program_id)
            .ok_or(ProgramError::InvalidSeeds)?;
    if *registry.address() != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    // Only an empty, system-owned account can be created. Anything else at
    // the PDA (in practice, an existing registration) is refused.
    if !registry.owned_by(&pinocchio_system::ID) || !registry.is_data_empty() {
        return Err(err(RegistryError::AlreadyInitialized));
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(REGISTRY_SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);
    if registry.lamports() < Rent::get()?.try_minimum_balance(ACCOUNT_LEN)? {
        return Err(ProgramError::AccountNotRentExempt);
    }
    CreateAccountAllowPrefund {
        to: registry,
        space: ACCOUNT_LEN as u64,
        owner: program_id,
        funding: None,
    }
    .invoke_signed(&[signer])?;

    let mut registry_data = registry.try_borrow_mut()?;
    let reg = Registry::from_bytes_mut(&mut registry_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    reg.account_version = ACCOUNT_VERSION;
    reg.bump = bump;
    reg.wallet = wallet.address().to_bytes();
    reg.root = *root;
    reg.updated_slot = Clock::get()?.slot.to_le_bytes();
    Ok(())
}

/// Accounts: `[s] wallet`, `[w] registry`.
fn process_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    new_root: &Hash,
    authorization: &Authorization,
    key_set_and_proof: &[u8],
) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    let registry_address = *registry.address();
    let mut registry_data = registry.try_borrow_mut()?;
    let reg = load(&registry_address, &mut registry_data, program_id, wallet)?;
    if *new_root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    let slot = Clock::get()?.slot;
    check_not_updated_this_slot(reg, slot)?;
    check_expiry(reg, authorization, slot)?;
    check_key(reg, authorization, key_set_and_proof)?;
    check_signature(
        authorization,
        &update_message(
            program_id.as_array(),
            reg,
            &authorization.lifetime,
            new_root,
        ),
    )?;
    // A later slot than any earlier state's, so the signature is good for
    // this `Update` only. The expiry of the next authorization counts from
    // this slot.
    reg.updated_slot = slot.to_le_bytes();
    reg.root = *new_root;
    Ok(())
}

/// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
fn process_close(
    program_id: &Address,
    accounts: &mut [AccountView],
    authorization: &Authorization,
    key_set_and_proof: &[u8],
) -> ProgramResult {
    let [wallet, registry, destination, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    // Before the signature, whose verification takes nearly all the compute
    // units, so that a wrong destination fails cheaply.
    if !destination.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if destination.address() == registry.address() {
        return Err(err(RegistryError::InvalidDestination));
    }
    {
        let registry_address = *registry.address();
        let mut registry_data = registry.try_borrow_mut()?;
        let reg = load(&registry_address, &mut registry_data, program_id, wallet)?;
        let slot = Clock::get()?.slot;
        check_not_updated_this_slot(reg, slot)?;
        check_expiry(reg, authorization, slot)?;
        check_key(reg, authorization, key_set_and_proof)?;
        check_signature(
            authorization,
            &close_message(
                program_id.as_array(),
                reg,
                &authorization.lifetime,
                destination.address().as_array(),
            ),
        )?;
    }
    let lamports = registry.lamports();
    let total = destination
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    destination.set_lamports(total);
    // Zeroes the registry's lamports, owner (back to the system program) and
    // data length; the runtime zeroes the data.
    registry.close()
}
