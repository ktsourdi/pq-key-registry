//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#instructions) for the account lists.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {crate::authorization::Authorization, solana_hash::Hash};
#[cfg(feature = "alloc")]
use {
    crate::{
        authorization::LEAF_INDEX,
        find_registry_address,
        key_set::EncodedKeySet,
        merkle::{compact_proof, MerkleProof},
    },
    alloc::vec::Vec,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    wincode::config::DefaultConfig,
};

#[cfg(feature = "alloc")]
const SYSTEM_PROGRAM_ID: solana_address::Address = solana_address::Address::new_from_array([0; 32]);

#[repr(u8)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(tag_encoding = "u8"))]
pub enum RegistryInstruction {
    /// `[0, root:[32]]`. Creates the registry and stores a non-zero root.
    /// Moves no lamports: the registry must already hold the rent-exempt
    /// minimum, from a System Program transfer earlier in the transaction.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[] system_program`.
    ///
    /// Instruction data: [`CreateData`]
    Create,

    /// `[1, new_root:[32], authorization:[3736], key_set, proof]`. Checks the
    /// [authorization](crate::authorization) against the registered root,
    /// then replaces the root, which must be non-zero, immediately.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    ///
    /// Instruction data: [`UpdateData`], then the encoded key set of the
    /// registered root and the [compact proof](crate::merkle::compact_proof)
    /// of the authorizing key's leaf.
    Update,

    /// `[2, authorization:[3736], key_set, proof]`. Checks the
    /// [authorization](crate::authorization) against the registered root,
    /// then deletes the registry and sends its lamports to `destination`.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
    ///
    /// Instruction data: [`CloseData`], then the encoded key set of the
    /// registered root and the [compact proof](crate::merkle::compact_proof)
    /// of the authorizing key's leaf.
    Close,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CreateData {
    pub root: Hash,
}

/// The fixed-length part of the `Update` data. The key set and the compact
/// proof follow.
#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct UpdateData {
    pub new_root: Hash,
    pub authorization: Authorization,
}

/// The fixed-length part of the `Close` data. The key set and the compact
/// proof follow.
#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CloseData {
    pub authorization: Authorization,
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
fn encode_instruction<
    E: SchemaWrite<DefaultConfig, Src = E>,
    D: SchemaWrite<DefaultConfig, Src = D>,
>(
    discriminant: E,
    data: &D,
    trailing: &[u8],
) -> Vec<u8> {
    let mut instruction_data = Vec::with_capacity(
        1usize
            .saturating_add(core::mem::size_of::<D>())
            .saturating_add(trailing.len()),
    );
    wincode::serialize_into(&mut instruction_data, &discriminant).unwrap();
    wincode::serialize_into(&mut instruction_data, data).unwrap();
    instruction_data.extend_from_slice(trailing);
    instruction_data
}

/// What follows the fixed-length data of `Update` and `Close`: the key set
/// of the registered root, then the compact form of `proof`, the proof of the
/// leaf of the key that authorizes.
#[cfg(all(feature = "alloc", feature = "wincode"))]
fn key_set_and_proof(key_set: &EncodedKeySet, proof: &MerkleProof) -> Vec<u8> {
    let mut bytes = key_set.as_bytes().to_vec();
    for sibling in compact_proof(LEAF_INDEX, key_set.len(), proof) {
        bytes.extend_from_slice(sibling.as_bytes());
    }
    bytes
}

/// `Create`: registers `root` for `wallet`. The registry must already hold
/// the rent-exempt minimum when this instruction runs.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn create(program_id: &Address, wallet: &Address, root: Hash) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(RegistryInstruction::Create, &CreateData { root }, &[]),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    }
}

/// The instructions that register `root` for `wallet`, in order: a System
/// Program transfer of `deposit` lamports from `payer` to the registry, then
/// [`create`]. `deposit` is what the registry still lacks of the rent-exempt
/// minimum for [`ACCOUNT_LEN`](crate::state::ACCOUNT_LEN) bytes: lamports
/// already at the PDA count toward it.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn create_with_deposit(
    program_id: &Address,
    payer: &Address,
    wallet: &Address,
    deposit: u64,
    root: Hash,
) -> [Instruction; 2] {
    let registry = find_registry_address(program_id, wallet).0;
    [
        solana_system_interface::instruction::transfer(payer, &registry, deposit),
        create(program_id, wallet, root),
    ]
}

/// `Update`: replaces `wallet`'s root with `new_root`. `authorization` is by
/// the ML-DSA-44 key of the registered root, whose key set is `key_set` and
/// whose leaf has the proof `proof`, for
/// [`update_message`](crate::authorization::update_message).
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn update(
    program_id: &Address,
    wallet: &Address,
    new_root: Hash,
    authorization: Authorization,
    key_set: &EncodedKeySet,
    proof: &MerkleProof,
) -> Instruction {
    let trailing = key_set_and_proof(key_set, proof);
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Update,
            &UpdateData {
                new_root,
                authorization,
            },
            &trailing,
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    }
}

/// `Close`: deletes `wallet`'s registry and sends its lamports to
/// `destination`. `authorization` is by the ML-DSA-44 key of the registered
/// root, whose key set is `key_set` and whose leaf has the proof `proof`, for
/// [`close_message`](crate::authorization::close_message).
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn close(
    program_id: &Address,
    wallet: &Address,
    destination: &Address,
    authorization: Authorization,
    key_set: &EncodedKeySet,
    proof: &MerkleProof,
) -> Instruction {
    let trailing = key_set_and_proof(key_set, proof);
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Close,
            &CloseData { authorization },
            &trailing,
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(*destination, false),
        ],
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::authorization::{PUBLIC_KEY_LEN, SIGNATURE_LEN},
        wincode::ZeroCopy,
    };

    fn h(b: u8) -> Hash {
        Hash::new_from_array([b; 32])
    }

    fn authorization() -> Authorization {
        Authorization {
            public_key: [4; PUBLIC_KEY_LEN],
            signature: [6; SIGNATURE_LEN],
            lifetime: [5; 4],
        }
    }

    #[test]
    fn roundtrip() {
        for (i, ix) in [
            RegistryInstruction::Create,
            RegistryInstruction::Update,
            RegistryInstruction::Close,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(i as u8, ix as u8);
        }
    }

    #[test]
    fn layout() {
        let create = CreateData { root: h(9) };
        let data = wincode::serialize(&create).unwrap();
        assert_eq!(data, &[9; 32]);
        assert_eq!(&create, CreateData::from_bytes(&data).unwrap());

        let update = UpdateData {
            new_root: h(8),
            authorization: authorization(),
        };
        assert_eq!(
            wincode::serialized_size(&update).unwrap(),
            core::mem::size_of::<UpdateData>() as u64
        );
        let data = wincode::serialize(&update).unwrap();
        // new_root, public_key, signature, lifetime.
        assert_eq!((data[0], data[32], data[1344], data[3764]), (8, 4, 6, 5));
        assert_eq!(data.len(), 3768);
        assert_eq!(&update, UpdateData::from_bytes(&data).unwrap());

        let close = CloseData {
            authorization: authorization(),
        };
        let data = wincode::serialize(&close).unwrap();
        assert_eq!(
            (data[0], data[1312], data[3732], data.len()),
            (4, 6, 5, 3736)
        );
        assert_eq!(&close, CloseData::from_bytes(&data).unwrap());
    }

    /// The key set and the siblings that are not roots of empty subtrees
    /// follow the fixed-length data: with three keys, two siblings of leaf 0.
    #[test]
    fn update_and_close_end_with_the_key_set_and_the_compact_proof() {
        let (program_id, wallet) = (Address::new_unique(), Address::new_unique());
        let set = [3, 1, 1, 1, 2, 1, 3];
        let key_set = EncodedKeySet::parse(&set).unwrap();
        let proof = [h(1), h(2), h(3), h(4), h(5)];
        let trailing = [&set[..], &[1; 32], &[2; 32]].concat();
        let ix = update(
            &program_id,
            &wallet,
            h(8),
            authorization(),
            &key_set,
            &proof,
        );
        assert_eq!((ix.data[0], ix.data[1]), (1, 8));
        assert_eq!(ix.data[1 + 3768..], trailing);
        let ix = close(
            &program_id,
            &wallet,
            &wallet,
            authorization(),
            &key_set,
            &proof,
        );
        assert_eq!((ix.data[0], ix.data[1]), (2, 4));
        assert_eq!(ix.data[1 + 3736..], trailing);
    }

    #[test]
    fn create_with_deposit_funds_the_registry_first() {
        let (program_id, payer, wallet) = (
            Address::new_unique(),
            Address::new_unique(),
            Address::new_unique(),
        );
        let [transfer, create_ix] = create_with_deposit(&program_id, &payer, &wallet, 42, h(1));
        let registry = find_registry_address(&program_id, &wallet).0;
        assert_eq!(
            transfer,
            solana_system_interface::instruction::transfer(&payer, &registry, 42)
        );
        assert_eq!(create_ix, create(&program_id, &wallet, h(1)));
    }
}
