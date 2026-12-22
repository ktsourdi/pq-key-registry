//! Runs the compiled program under Mollusk, which finds
//! `solana_pq_key_registry_program.so` in `SBF_OUT_DIR` (`target/deploy`, set
//! in `.cargo/config.toml`). Build it first: `cargo build-sbf --manifest-path
//! program/Cargo.toml`, and for the CPI test `cargo build-sbf --manifest-path
//! program/tests/fixtures/cpi-caller/Cargo.toml`.

#![allow(dead_code)]

use {
    ml_dsa::{signature::Keypair, MlDsa44, Seed, SigningKey},
    mollusk_svm::{
        program::keyed_account_for_system_program,
        result::{types::TransactionResult, ProgramResult},
        Mollusk,
    },
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_pq_key_registry_interface::{
        authorization::{close_message, update_message, Authorization, Message, SCHEME},
        error::RegistryError,
        find_registry_address, instruction,
        key_set::EncodedKeySet,
        merkle::{
            leaf_hash, node_hash, public_key_hash, registered_root, tree_root_from_proof,
            MerkleProof, EMPTY_LEAF,
        },
        state::{Registry, ACCOUNT_LEN},
    },
    solana_program_error::ProgramError,
    wincode::ZeroCopy,
};

pub const SOL: u64 = 1_000_000_000;

/// The slot `setup` starts at.
pub const FIRST_SLOT: u64 = 10;

/// The slot that the authorizations of [`Owner::authorize`] expire after,
/// for a registry created in [`FIRST_SLOT`], and their `lifetime`, which
/// expires later for a registry created or updated later.
pub const EXPIRY_SLOT: u64 = 1_000;
pub const LIFETIME: [u8; 4] = ((EXPIRY_SLOT - FIRST_SLOT) as u32).to_le_bytes();

/// The default key set: one ML-DSA-44, one FN-DSA-R3-512 and one
/// SLH-DSA-SHA2-128s key.
pub const KEY_SET: [u8; 7] = [3, 1, 1, 1, 2, 1, 3];

pub fn key_set() -> EncodedKeySet<'static> {
    EncodedKeySet::parse(&KEY_SET).unwrap()
}

/// The hash whose 32 bytes are all `b`.
pub const fn h(b: u8) -> Hash {
    Hash::new_from_array([b; 32])
}

/// The ML-DSA-44 key of a root with the default key set, which authorizes
/// `Update` and `Close`.
pub struct Owner {
    signing_key: SigningKey<MlDsa44>,
    pub public_key: Vec<u8>,
    /// The proof of the key's leaf, leaf 0. Leaves 1 and 2 hold the other
    /// keys of the key set, which these tests never use.
    pub proof: MerkleProof,
}

impl Owner {
    /// The owner whose ML-DSA-44 key is generated from `seed`.
    pub fn new(seed: u8) -> Self {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&Seed::from([seed; 32]));
        let public_key = signing_key.verifying_key().encode().to_vec();
        let mut proof = [h(0xa1), node_hash(&h(0xa2), &EMPTY_LEAF), h(0), h(0), h(0)];
        let mut empty = node_hash(&EMPTY_LEAF, &EMPTY_LEAF);
        for sibling in &mut proof[2..] {
            empty = node_hash(&empty, &empty);
            *sibling = empty;
        }
        Self {
            signing_key,
            public_key,
            proof,
        }
    }

    /// The root that commits to the owner's keys for `wallet`.
    pub fn root(&self, wallet: &Address) -> Hash {
        let leaf = leaf_hash(SCHEME, &public_key_hash(&self.public_key));
        let tree_root = tree_root_from_proof(&leaf, 0, &self.proof).unwrap();
        registered_root(&wallet.to_bytes(), &key_set(), &tree_root)
    }

    /// The owner's authorization of `message`, which names [`LIFETIME`].
    pub fn authorize(&self, message: &Message) -> Authorization {
        let signature = self
            .signing_key
            .expanded_key()
            .sign_deterministic(&message.concat(), b"")
            .unwrap();
        Authorization {
            public_key: self.public_key.clone().try_into().unwrap(),
            signature: signature.encode().into(),
            lifetime: LIFETIME,
        }
    }
}

pub struct Env {
    pub mollusk: Mollusk,
    pub program_id: Address,
    pub wallet: Address,
    pub registry: Address,
    pub bump: u8,
    pub owner: Owner,
    /// The root of `owner` for `wallet`.
    pub root: Hash,
}

pub fn setup() -> Env {
    let program_id = Address::new_unique();
    let mut mollusk = Mollusk::new(&program_id, "solana_pq_key_registry_program");
    mollusk.warp_to_slot(FIRST_SLOT);
    let wallet = Address::new_unique();
    let (registry, bump) = find_registry_address(&program_id, &wallet);
    let owner = Owner::new(1);
    let root = owner.root(&wallet);
    Env {
        mollusk,
        program_id,
        wallet,
        registry,
        bump,
        owner,
        root,
    }
}

pub fn system_account(lamports: u64) -> Account {
    Account::empty(lamports, &solana_system_interface::program::id())
}

pub fn custom(e: RegistryError) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(e as u32))
}

/// The registry in `account`. An account that holds none gives an arbitrary
/// one: instructions for it fail before its contents matter.
pub fn registry_of(account: &Account) -> Registry {
    Registry::from_bytes(&account.data)
        .cloned()
        .unwrap_or(Registry {
            account_version: 0,
            bump: 0,
            wallet: [0; 32],
            root: h(0),
            updated_slot: [0; 8],
        })
}

impl Env {
    pub fn rent(&self) -> u64 {
        self.mollusk.sysvars().rent.minimum_balance(ACCOUNT_LEN)
    }

    pub fn slot(&self) -> u64 {
        self.mollusk.sysvars().clock.slot
    }

    pub fn create_ix(&self, wallet: Address, root: Hash) -> Instruction {
        instruction::create(&self.program_id, &wallet, root)
    }

    /// The owner's authorization of an `Update` of `registry` to `new_root`.
    pub fn authorize_update(&self, registry: &Account, new_root: Hash) -> Authorization {
        self.owner.authorize(&update_message(
            &self.program_id.to_bytes(),
            &registry_of(registry),
            &LIFETIME,
            &new_root,
        ))
    }

    /// The owner's authorization of a `Close` of `registry` to `destination`.
    pub fn authorize_close(&self, registry: &Account, destination: Address) -> Authorization {
        self.owner.authorize(&close_message(
            &self.program_id.to_bytes(),
            &registry_of(registry),
            &LIFETIME,
            &destination.to_bytes(),
        ))
    }

    /// `Update` of the registry in state `registry`, authorized by the owner.
    pub fn update_ix(&self, wallet: Address, new_root: Hash, registry: &Account) -> Instruction {
        instruction::update(
            &self.program_id,
            &wallet,
            new_root,
            self.authorize_update(registry, new_root),
            &key_set(),
            &self.owner.proof,
        )
    }

    /// `Close` of the registry in state `registry`, authorized by the owner.
    pub fn close_ix(
        &self,
        wallet: Address,
        destination: Address,
        registry: &Account,
    ) -> Instruction {
        instruction::close(
            &self.program_id,
            &wallet,
            &destination,
            self.authorize_close(registry, destination),
            &key_set(),
            &self.owner.proof,
        )
    }

    /// Runs `Create` against a registry account in state `registry_account`
    /// and returns the result and the resulting registry account.
    pub fn create(&self, registry_account: Account, root: Hash) -> (ProgramResult, Account) {
        let r = self.mollusk.process_instruction(
            &self.create_ix(self.wallet, root),
            &[
                (self.wallet, system_account(SOL)),
                (self.registry, registry_account),
                keyed_account_for_system_program(),
            ],
        );
        let acct = r.get_account(&self.registry).unwrap().clone();
        (r.program_result, acct)
    }

    /// The registry PDA funded with the rent-exempt minimum, as the client's
    /// transfer before `Create` leaves it.
    pub fn funded(&self) -> Account {
        system_account(self.rent())
    }

    /// A registry account as `Create` leaves it, one slot later: `Update` and
    /// `Close` refuse a registry created in the current slot.
    pub fn registered(&mut self, root: Hash) -> Account {
        let (r, acct) = self.create(self.funded(), root);
        assert_eq!(r, ProgramResult::Success);
        self.mollusk.warp_to_slot(self.slot().saturating_add(1));
        acct
    }

    /// Runs `update` against the registry in state `registry`.
    pub fn update(&self, update: &Instruction, registry: &Account) -> (ProgramResult, Account) {
        let r = self.mollusk.process_instruction(
            update,
            &[
                (self.wallet, system_account(SOL)),
                (self.registry, registry.clone()),
            ],
        );
        let acct = r.get_account(&self.registry).unwrap().clone();
        (r.program_result, acct)
    }

    /// Runs `close`, to `destination`, against the registry in state
    /// `registry`.
    pub fn close(
        &self,
        close: &Instruction,
        registry: &Account,
        destination: Address,
    ) -> ProgramResult {
        self.mollusk
            .process_instruction(
                close,
                &[
                    (self.wallet, system_account(SOL)),
                    (self.registry, registry.clone()),
                    (destination, system_account(5)),
                ],
            )
            .program_result
    }

    /// Runs `Update` and `Close` (to a fresh destination), authorized by the
    /// owner, against a registry account in state `registry_account`, with
    /// the registry's account meta changed by `meta`, and returns both
    /// results.
    pub fn update_and_close(
        &self,
        registry: Address,
        registry_account: &Account,
        meta: impl Fn(&mut AccountMeta),
    ) -> [ProgramResult; 2] {
        let dest = Address::new_unique();
        let mut update = self.update_ix(self.wallet, h(8), registry_account);
        let mut close = self.close_ix(self.wallet, dest, registry_account);
        for ix in [&mut update, &mut close] {
            ix.accounts[1].pubkey = registry;
            meta(&mut ix.accounts[1]);
        }
        [
            self.mollusk
                .process_instruction(
                    &update,
                    &[
                        (self.wallet, system_account(SOL)),
                        (registry, registry_account.clone()),
                    ],
                )
                .program_result,
            self.mollusk
                .process_instruction(
                    &close,
                    &[
                        (self.wallet, system_account(SOL)),
                        (registry, registry_account.clone()),
                        (dest, system_account(5)),
                    ],
                )
                .program_result,
        ]
    }

    /// Runs `instructions` as one transaction.
    pub fn transaction(
        &self,
        instructions: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> TransactionResult {
        self.mollusk
            .process_transaction_instructions(instructions, accounts, None)
    }
}
