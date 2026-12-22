//! Talking to the cluster: the wallet signer, the registry PDA, and sending
//! the registry instructions.

use {
    crate::{authorize::Authorized, verbose::veprintln},
    base64::{engine::general_purpose::STANDARD as BASE64, Engine},
    clap::Args,
    solana_address::Address,
    solana_commitment_config::CommitmentConfig,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_instruction_error::InstructionError,
    solana_keypair::Keypair,
    solana_message::{v1, VersionedMessage},
    solana_nonce::{state::State, versions::Versions},
    solana_pq_key_registry_cli_common::wallet::read_keypair,
    solana_pq_key_registry_interface::{
        authorization::{Authorization, PUBLIC_KEY_LEN, SIGNATURE_LEN},
        error::RegistryError,
        find_registry_address, instruction,
        merkle::MerkleProof,
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
        PROGRAM_ID,
    },
    solana_pq_key_registry_keys::keyset::KeySet,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::client_error::Error as ClientError,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_system_interface::{instruction::advance_nonce_account, program as system_program},
    solana_transaction::versioned::VersionedTransaction,
    solana_transaction_error::TransactionError,
    std::{
        path::PathBuf,
        thread::sleep,
        time::{Duration, Instant},
    },
    wincode::ZeroCopy,
};

/// Which cluster and program to talk to.
#[derive(Args)]
#[command(next_help_heading = "Network")]
pub struct NetArgs {
    /// RPC URL, or a moniker: mainnet-beta (m), devnet (d), testnet (t),
    /// localhost (l).
    #[arg(long, short = 'u', default_value = "localhost")]
    url: String,
    /// Registry program ID. Required until a real program ID is set in the
    /// interface crate (`PROGRAM_ID` is all zeros).
    #[arg(long)]
    program_id: Option<Address>,
}

/// Who pays. The wallet itself signs every registry instruction.
#[derive(Args)]
#[command(next_help_heading = "Signing")]
pub struct SignerArgs {
    /// Keypair file that pays the fees and, for `register`, the rent deposit.
    /// Default: the wallet.
    #[arg(long)]
    fee_payer: Option<PathBuf>,
    #[command(flatten)]
    pub offline: OfflineArgs,
}

/// Signing a transaction in two steps, as with the Solana CLI: the first run
/// has `--sign-only` and prints what the missing signers sign; the second run
/// repeats the command with `--blockhash` and one `--signer` per missing
/// signer, and sends the transaction. A recent blockhash expires after about
/// 150 slots; with `--nonce` the transaction uses a durable nonce instead and
/// stays valid until the nonce account is advanced.
#[derive(Args, Clone, Default)]
pub struct OfflineArgs {
    /// Build and sign the transaction with the keypairs held here, print the
    /// blockhash, the message and the signatures, and do not send it. Nothing
    /// else is written.
    #[arg(long, conflicts_with = "signers")]
    sign_only: bool,
    /// Blockhash of the transaction. Default: the latest one, or with
    /// `--nonce` the nonce account's durable nonce. Pass the one
    /// `--sign-only` printed, so that the same transaction is rebuilt.
    #[arg(long)]
    blockhash: Option<Hash>,
    /// Durable nonce account to use instead of a recent blockhash, as with
    /// the Solana CLI: the transaction advances it in its first instruction
    /// and stays valid until the account is advanced, not for about 150
    /// slots. Create one with `solana create-nonce-account`.
    #[arg(long, value_name = "ADDRESS")]
    nonce: Option<Address>,
    /// Authority of the `--nonce` account: a keypair file, or its address if
    /// it signs elsewhere (then pass its `--signer`). Default: the fee payer.
    #[arg(long, value_name = "KEYPAIR|ADDRESS", requires = "nonce")]
    nonce_authority: Option<String>,
    /// `ADDRESS=SIGNATURE` of a signer that signed elsewhere, the signature
    /// in base58; repeatable.
    #[arg(long = "signer", value_name = "ADDRESS=SIGNATURE", value_parser = parse_signer_signature)]
    signers: Vec<(Address, Signature)>,
}

/// `ADDRESS=SIGNATURE`, the signature in base58.
fn parse_signer_signature(s: &str) -> Result<(Address, Signature), String> {
    let (key, sig) = s.split_once('=').ok_or("expected ADDRESS=SIGNATURE")?;
    Ok((
        key.parse().map_err(|e| format!("{key}: {e}"))?,
        sig.parse().map_err(|e| format!("{sig}: {e}"))?,
    ))
}

impl SignerArgs {
    /// Whether `--sign-only` was given: nothing is sent or written.
    pub fn sign_only(&self) -> bool {
        self.offline.sign_only
    }

    /// The fee payer: `--fee-payer`, else `None` (the wallet pays).
    pub fn fee_payer(&self) -> Result<Option<Keypair>, String> {
        self.fee_payer.as_deref().map(read_keypair).transpose()
    }

    /// `--nonce-authority`: the address and, for a keypair file, the keypair;
    /// `None` if not given (the fee payer is the authority).
    pub fn nonce_authority(&self) -> Result<Option<(Address, Option<Keypair>)>, String> {
        let Some(arg) = &self.offline.nonce_authority else {
            return Ok(None);
        };
        let path = std::path::Path::new(arg);
        if path.exists() {
            let keypair = read_keypair(path)?;
            return Ok(Some((keypair.pubkey(), Some(keypair))));
        }
        let address = arg.parse().map_err(|_| {
            format!("--nonce-authority {arg}: neither a keypair file nor an address")
        })?;
        Ok(Some((address, None)))
    }
}

/// The authority and the durable nonce of the nonce account `data`.
fn parse_nonce_account(address: &Address, data: &[u8]) -> Result<(Address, Hash), String> {
    let not_a_nonce_account = || format!("{address} is not a nonce account");
    if data.len() != State::size() {
        return Err(not_a_nonce_account());
    }
    let versions: Versions = wincode::deserialize(data).map_err(|_| not_a_nonce_account())?;
    // The state first: an uninitialized account is also in the legacy
    // layout (all zeros), and upgrading it would not help.
    let State::Initialized(nonce) = versions.state() else {
        return Err(format!("nonce account {address} is not initialized"));
    };
    if matches!(versions, Versions::Legacy(_)) {
        return Err(format!(
            "nonce account {address} has the legacy layout, which the runtime no longer \
             accepts: run `solana upgrade-nonce-account {address}`"
        ));
    }
    Ok((nonce.authority, nonce.blockhash()))
}

/// The unsigned v1 transaction of `ixs`, paid for by `payer`, with
/// `compute_unit_limit` and [`LOADED_ACCOUNTS_DATA_SIZE_LIMIT`]. Fails if it
/// would not fit [`v1::MAX_TRANSACTION_SIZE`] once signed.
fn transaction(
    payer: &Address,
    ixs: &[Instruction],
    blockhash: Hash,
    compute_unit_limit: u32,
) -> Result<VersionedTransaction, String> {
    let config = v1::TransactionConfig::empty()
        .with_compute_unit_limit(compute_unit_limit)
        .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA_SIZE_LIMIT);
    let message = v1::Message::try_compile_with_config(payer, ixs, blockhash, config)
        .map_err(|e| format!("building the transaction: {e}"))?;
    message
        .validate()
        .map_err(|e| format!("building the transaction: {e}"))?;
    let required = usize::from(message.header.num_required_signatures);
    let size = message
        .size()
        .saturating_add(1)
        .saturating_add(required.saturating_mul(v1::SIGNATURE_SIZE));
    if size > v1::MAX_TRANSACTION_SIZE {
        return Err(format!(
            "the transaction takes {size} bytes, over the {} a transaction may take. A fee \
             payer other than the wallet, a durable nonce and a registered key set of more keys \
             or schemes each make it larger",
            v1::MAX_TRANSACTION_SIZE
        ));
    }
    Ok(VersionedTransaction {
        signatures: vec![Signature::default(); required],
        message: VersionedMessage::V1(message),
    })
}

/// Who signs a registry transaction. The wallet always must; the fee payer
/// too, if it is another account. A signer given as `None` is signed for
/// elsewhere (for example by a hardware wallet), see [`OfflineArgs`].
pub struct Auth<'a> {
    pub wallet: Address,
    pub keypair: Option<&'a Keypair>,
    /// The fee payer, if not the wallet.
    pub payer: Option<&'a Keypair>,
    /// `--nonce-authority`, if given: its address and, if held, its keypair.
    pub nonce_authority: Option<(Address, Option<&'a Keypair>)>,
    pub offline: &'a OfflineArgs,
}

/// The outcome of a registry transaction.
pub enum Sent {
    Confirmed(String),
    /// `--sign-only`: nothing was sent. `message` is what each missing signer
    /// signs, in base64; `signed` are the signatures made here.
    SignOnly {
        blockhash: Hash,
        /// The durable nonce account, if the blockhash is its nonce.
        nonce: Option<Address>,
        /// The slot the authorization of an `Update` or a `Close` expires
        /// after.
        authorization_expiry: Option<u64>,
        message: String,
        signed: Vec<(Address, Signature)>,
        missing: Vec<Address>,
    },
}

/// The compute unit limit of `register`: `Create` takes a few thousand, more
/// for a low PDA bump (`program/benches/compute_units.md`), the transfer and
/// the nonce advance a few hundred. A v1 transaction that names no limit gets
/// none at all.
const CREATE_COMPUTE_UNIT_LIMIT: u32 = 200_000;

/// The compute unit limit that `update` and `close` ask for: verifying the
/// ML-DSA-44 signature takes about 1,340,000 (`program/benches/compute_units.md`).
/// This is the most a transaction may ask for.
const AUTHORIZED_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

/// The loaded accounts data size limit every transaction asks for: 64 MiB,
/// the most a transaction may load and the default of a legacy transaction.
/// A v1 transaction that names no limit may load nothing.
const LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 64 * 1024 * 1024;

/// How long `update` and `close` wait for the cluster to leave the slot the
/// registry was created or last updated in, and how often they ask for the
/// slot meanwhile.
const SLOT_WAIT: Duration = Duration::from_secs(30);
const SLOT_POLL: Duration = Duration::from_millis(200);

/// An RPC connection to the registry program.
pub struct Client {
    rpc: RpcClient,
    program_id: Address,
}

fn rpc_url(moniker: &str) -> &str {
    match moniker {
        "m" | "mainnet-beta" => "https://api.mainnet-beta.solana.com",
        "d" | "devnet" => "https://api.devnet.solana.com",
        "t" | "testnet" => "https://api.testnet.solana.com",
        "l" | "localhost" => "http://127.0.0.1:8899",
        url => url,
    }
}

/// A readable message for a failed transaction `tx`, naming registry errors.
/// Custom error codes are decoded only when the failing instruction belongs
/// to the registry program: other programs' codes overlap with it.
fn describe_send(e: ClientError, program_id: &Address, tx: &VersionedTransaction) -> String {
    let program_of = |index: u8| {
        let ix = tx.message.instructions().get(usize::from(index))?;
        tx.message
            .static_account_keys()
            .get(usize::from(ix.program_id_index))
    };
    match e.get_transaction_error() {
        Some(TransactionError::InstructionError(index, InstructionError::Custom(code)))
            if program_of(index) == Some(program_id) =>
        {
            match RegistryError::from_u32(code) {
                Some(re) => format!("the registry program refused: {re:?} (code {code})"),
                None => e.to_string(),
            }
        }
        _ => e.to_string(),
    }
}

/// A readable message for a failed RPC call outside a transaction.
fn describe(e: ClientError) -> String {
    e.to_string()
}

impl Client {
    pub fn new(net: &NetArgs) -> Result<Self, String> {
        let program_id = match net.program_id {
            Some(id) => id,
            None if PROGRAM_ID != [0; 32] => Address::new_from_array(PROGRAM_ID),
            None => return Err("no program ID is configured yet: pass --program-id".into()),
        };
        if program_id == Address::new_from_array([0; 32]) {
            return Err("the program ID is the System Program's (all zeros)".into());
        }
        Ok(Self {
            rpc: RpcClient::new_with_commitment(rpc_url(&net.url), CommitmentConfig::confirmed()),
            program_id,
        })
    }

    /// `[REGISTRY_SEED, wallet]` under the registry program.
    pub fn registry_address(&self, wallet: &Address) -> Address {
        find_registry_address(&self.program_id, wallet).0
    }

    /// The wallet's registry, or `None` if it has no registered root.
    pub fn fetch(&self, wallet: &Address) -> Result<Option<Registry>, String> {
        let address = self.registry_address(wallet);
        let Some(account) = self
            .rpc
            .get_account_with_commitment(&address, self.rpc.commitment())
            .map_err(describe)?
            .value
        else {
            return Ok(None);
        };
        if account.owner != self.program_id {
            // Only lamports sent to the not-yet-created PDA.
            return Ok(None);
        }
        let reg = Registry::from_bytes(&account.data)
            .ok()
            .filter(|r| r.account_version == ACCOUNT_VERSION && r.wallet == wallet.to_bytes())
            .ok_or_else(|| format!("registry account {address} is malformed"))?;
        Ok(Some(reg.clone()))
    }

    /// The authority and the durable nonce of the nonce account `address`.
    fn durable_nonce(&self, address: &Address) -> Result<(Address, Hash), String> {
        let account = self
            .rpc
            .get_account_with_commitment(address, self.rpc.commitment())
            .map_err(describe)?
            .value
            .ok_or_else(|| format!("nonce account {address} does not exist"))?;
        if account.owner != system_program::ID {
            return Err(format!("{address} is not a nonce account"));
        }
        parse_nonce_account(address, &account.data)
    }

    /// Builds, signs and sends the v1 transaction of `ixs`, or with
    /// `--sign-only` returns its message and signatures. `Update` and `Close`
    /// need v1 (SIMD-0385): they do not fit a legacy transaction.
    fn send(
        &self,
        ixs: &[Instruction],
        auth: &Auth,
        compute_unit_limit: u32,
        authorization_expiry: Option<u64>,
    ) -> Result<Sent, String> {
        let payer = auth.payer.map_or(auth.wallet, |p| p.pubkey());
        let mut held: Vec<&Keypair> = auth.payer.into_iter().chain(auth.keypair).collect();
        let (ixs, blockhash) = match auth.offline.nonce {
            None => (
                ixs.to_vec(),
                match auth.offline.blockhash {
                    Some(h) => h,
                    None => self.rpc.get_latest_blockhash().map_err(describe)?,
                },
            ),
            Some(nonce) => {
                let authority = auth.nonce_authority.map_or(payer, |(a, _)| a);
                let (on_chain, durable) = self.durable_nonce(&nonce)?;
                if on_chain != authority {
                    return Err(format!(
                        "the authority of nonce account {nonce} is {on_chain}, not \
                         {authority}: pass it with --nonce-authority"
                    ));
                }
                if let Some(h) = auth.offline.blockhash.filter(|h| *h != durable) {
                    return Err(format!(
                        "nonce account {nonce} holds {durable}, not --blockhash {h}: it was \
                         advanced since the message was signed, so that signature can never \
                         land. Sign again with --sign-only"
                    ));
                }
                held.extend(auth.nonce_authority.and_then(|(_, k)| k));
                let advance = advance_nonce_account(&nonce, &authority);
                (
                    std::iter::once(advance)
                        .chain(ixs.iter().cloned())
                        .collect(),
                    durable,
                )
            }
        };
        let mut tx = transaction(&payer, &ixs, blockhash, compute_unit_limit)?;
        tx.try_partial_sign(&held, blockhash)
            .map_err(|e| format!("signing: {e}"))?;
        let data = tx.message.serialize();
        let required = tx.signatures.len();
        let signer_keys = &tx.message.static_account_keys()[..required];
        for (key, sig) in &auth.offline.signers {
            let at = signer_keys
                .iter()
                .position(|k| k == key)
                .ok_or_else(|| format!("{key} is not a required signer of this transaction"))?;
            if tx.signatures[at] != Signature::default() {
                return Err(format!(
                    "{key} is already signed here, or given twice: drop its --signer"
                ));
            }
            tx.signatures[at] = *sig;
        }
        let signers = signer_keys.iter().zip(&tx.signatures);
        if auth.offline.sign_only {
            let (signed, missing): (Vec<_>, Vec<_>) =
                signers.partition(|(_, sig)| **sig != Signature::default());
            return Ok(Sent::SignOnly {
                blockhash,
                nonce: auth.offline.nonce,
                authorization_expiry,
                message: BASE64.encode(&data),
                signed: signed.into_iter().map(|(k, s)| (*k, *s)).collect(),
                missing: missing.into_iter().map(|(k, _)| *k).collect(),
            });
        }
        for (key, sig) in signers {
            if !sig.verify(key.as_ref(), &data) {
                return Err(if auth.offline.signers.is_empty() {
                    format!(
                        "missing signature of {key}: sign the message elsewhere, after \
                         `--sign-only`, and pass `--signer {key}=SIGNATURE`"
                    )
                } else {
                    let advanced = match auth.offline.nonce {
                        Some(nonce) if auth.offline.blockhash.is_none() => format!(
                            " Or nonce account {nonce} was advanced since, and the signed \
                             message can never land: pass the printed `--blockhash` to \
                             check, or sign again with `--sign-only`."
                        ),
                        _ => String::new(),
                    };
                    // The authorization is in the message, so its expiry
                    // must be the one the `--sign-only` run printed.
                    let printed = match authorization_expiry {
                        Some(_) => "`--blockhash` and `--authorization-expiry`",
                        None => "`--blockhash`",
                    };
                    format!(
                        "invalid signature of {key}: it must sign the message of the \
                         `--sign-only` run, so repeat that command with the same flags and \
                         with its {printed}. (The registry must also be unchanged \
                         since.){advanced}"
                    )
                });
            }
        }
        self.send_and_confirm_transaction(&tx)
            .map_err(|e| match auth.offline.nonce {
                Some(nonce) => format!(
                    "{e}\nIf the transaction did not land, it still can for as long as nonce \
                 account {nonce} is not advanced. To cancel it: `solana new-nonce {nonce}`"
                ),
                None => e,
            })
            // The transaction is public once sent, and so is its
            // authorization, which outlives the blockhash.
            .map_err(|e| match authorization_expiry {
                Some(expiry) => format!(
                    "{e}\nIf the transaction did not land, whoever can sign as the wallet can \
                     send its authorization again until slot {expiry}, and no later"
                ),
                None => e,
            })
    }

    fn send_and_confirm_transaction(&self, tx: &VersionedTransaction) -> Result<Sent, String> {
        self.rpc
            .send_and_confirm_transaction(tx)
            .map(|sig| Sent::Confirmed(sig.to_string()))
            .map_err(|e| describe_send(e, &self.program_id, tx))
    }

    /// Funds the registry up to the rent-exempt minimum (lamports already at
    /// the PDA count) and runs `Create`, in one transaction. The fee payer
    /// pays the deposit.
    pub fn create(&self, auth: &Auth, root: Hash) -> Result<Sent, String> {
        let registry = self.registry_address(&auth.wallet);
        let rent = self
            .rpc
            .get_minimum_balance_for_rent_exemption(ACCOUNT_LEN)
            .map_err(describe)?;
        let held = self
            .rpc
            .get_balance_with_commitment(&registry, self.rpc.commitment())
            .map_err(describe)?
            .value;
        let ixs = instruction::create_with_deposit(
            &self.program_id,
            &auth.payer.map_or(auth.wallet, |p| p.pubkey()),
            &auth.wallet,
            rent.saturating_sub(held),
            root,
        );
        self.send(&ixs, auth, CREATE_COMPUTE_UNIT_LIMIT, None)
    }

    pub fn update(
        &self,
        auth: &Auth,
        new_root: Hash,
        authorized: Authorized,
    ) -> Result<Sent, String> {
        let ix = instruction::update(
            &self.program_id,
            &auth.wallet,
            new_root,
            authorized.authorization,
            &authorized.key_set.encoded(),
            &authorized.proof,
        );
        self.send_authorized(ix, auth, authorized.expiry_slot)
    }

    pub fn close(
        &self,
        auth: &Auth,
        destination: &Address,
        authorized: Authorized,
    ) -> Result<Sent, String> {
        let ix = instruction::close(
            &self.program_id,
            &auth.wallet,
            destination,
            authorized.authorization,
            &authorized.key_set.encoded(),
            &authorized.proof,
        );
        self.send_authorized(ix, auth, authorized.expiry_slot)
    }

    /// Fails if the smallest `Update` authorized by a root of `key_set` would
    /// not fit in a transaction: such a root could never be replaced or
    /// closed.
    pub fn check_authorization_fits(
        &self,
        wallet: &Address,
        key_set: &KeySet,
    ) -> Result<(), String> {
        let authorization = Authorization {
            public_key: [0; PUBLIC_KEY_LEN],
            signature: [0; SIGNATURE_LEN],
            lifetime: [0; 4],
        };
        let ix = instruction::update(
            &self.program_id,
            wallet,
            Hash::default(),
            authorization,
            &key_set.encoded(),
            &MerkleProof::default(),
        );
        transaction(
            wallet,
            &[ix],
            Hash::default(),
            AUTHORIZED_COMPUTE_UNIT_LIMIT,
        )
        .map(drop)
        .map_err(|e| {
            format!(
                "a root of the keys {key_set} could never be replaced or closed: the \
                     transaction that authorizes it would not fit, even signed and paid for by \
                     the wallet alone ({e}). Use fewer schemes: up to 7 fit"
            )
        })
    }

    /// Sends `ix`, an `Update` or a `Close` whose authorization expires after
    /// the slot `expiry`, with the compute unit limit that verifying it needs.
    fn send_authorized(&self, ix: Instruction, auth: &Auth, expiry: u64) -> Result<Sent, String> {
        self.send(&[ix], auth, AUTHORIZED_COMPUTE_UNIT_LIMIT, Some(expiry))
    }

    /// The current slot.
    pub fn slot(&self) -> Result<u64, String> {
        self.rpc.get_slot().map_err(describe)
    }

    /// Waits until the cluster is past `slot`, the slot the registry was
    /// created or last updated in: `Update` and `Close` refuse a registry in
    /// that slot.
    /// The slot is the confirmed one, so a transaction sent after lands in a
    /// later slot.
    pub fn wait_past_slot(&self, slot: u64) -> Result<(), String> {
        wait_past_slot(slot, || self.slot(), SLOT_WAIT, SLOT_POLL)
    }

    /// The program ID, as the authorization messages name it.
    pub fn program_id(&self) -> [u8; 32] {
        self.program_id.to_bytes()
    }
}

/// Asks `current` for the slot every `poll` until it is past `slot`, for at
/// most `timeout`.
fn wait_past_slot(
    slot: u64,
    mut current: impl FnMut() -> Result<u64, String>,
    timeout: Duration,
    poll: Duration,
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let now = current()?;
        if now > slot {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "the registry was created or updated in slot {slot}, and the cluster is still \
                 at slot {now}: `Update` and `Close` must run in a later slot, so try again"
            ));
        }
        veprintln!("waiting for the slot after {slot} (current slot {now})");
        sleep(poll);
    }
}

#[cfg(test)]
mod tests {
    use {super::*, solana_nonce::state::DurableNonce};

    #[test]
    fn update_and_close_wait_for_a_later_slot() {
        let mut slots = [5, 5, 6].into_iter();
        let mut asked = 0;
        let current = || {
            asked += 1;
            Ok(slots.next().unwrap())
        };
        assert_eq!(
            wait_past_slot(5, current, SLOT_WAIT, Duration::ZERO),
            Ok(())
        );
        assert_eq!(asked, 3);

        let err = wait_past_slot(5, || Ok(5), Duration::ZERO, Duration::ZERO).unwrap_err();
        assert!(err.contains("still at slot 5"), "{err}");
        assert_eq!(
            wait_past_slot(5, || Err("down".into()), SLOT_WAIT, Duration::ZERO),
            Err("down".into())
        );
    }

    /// A nonce account is read only in the current, initialized layout.
    #[test]
    fn nonce_account_layout() {
        let address = Address::new_unique();
        let authority = Address::new_from_array([3; 32]);
        let durable = DurableNonce::from_blockhash(&Hash::new_from_array([9; 32]));
        // An account is as long as the initialized state, whatever it holds.
        let account = |versions: &Versions| {
            let mut data = wincode::serialize(versions).unwrap();
            data.resize(State::size(), 0);
            data
        };
        let initialized = State::new_initialized(&authority, durable, 5000);
        let data = account(&Versions::Current(Box::new(initialized.clone())));
        assert_eq!(
            parse_nonce_account(&address, &data),
            Ok((authority, *durable.as_hash()))
        );
        assert!(
            parse_nonce_account(&address, &account(&Versions::Legacy(Box::new(initialized))))
                .unwrap_err()
                .contains("legacy")
        );
        let uninitialized = account(&Versions::Current(Box::new(State::Uninitialized)));
        assert!(parse_nonce_account(&address, &uninitialized)
            .unwrap_err()
            .contains("not initialized"));
        // All zeros is the legacy layout too, but not initialized is what
        // matters.
        let zeros = vec![0u8; State::size()];
        assert!(parse_nonce_account(&address, &zeros)
            .unwrap_err()
            .contains("not initialized"));
        for not_a_nonce_account in [&data[..79], &[0xff; 80]] {
            assert!(parse_nonce_account(&address, not_a_nonce_account)
                .unwrap_err()
                .contains("not a nonce account"));
        }
    }

    /// Transactions are v1, with their compute budget in the message: the
    /// signatures cover the serialized message, version byte included, and
    /// the size check counts every byte on the wire. One that would not fit is refused.
    #[test]
    fn transactions_are_v1() {
        let payer = Keypair::new();
        let ix = instruction::create(&Address::new_unique(), &payer.pubkey(), Hash::default());
        let mut tx = transaction(&payer.pubkey(), &[ix], Hash::new_unique(), 7).unwrap();
        let VersionedMessage::V1(message) = &tx.message else {
            panic!("not a v1 message");
        };
        assert_eq!(message.config.compute_unit_limit, Some(7));
        assert_eq!(
            message.config.loaded_accounts_data_size_limit,
            Some(LOADED_ACCOUNTS_DATA_SIZE_LIMIT)
        );
        let data = tx.message.serialize();
        assert_eq!(data[0], v1::V1_PREFIX);
        assert_eq!(tx.signatures, [Signature::default()]);
        let signature = payer.sign_message(&data);
        tx.signatures[0] = signature;
        // On the wire, the signatures follow the message they sign.
        let wire = wincode::serialize(&tx).unwrap();
        assert_eq!(wire, [&data[..], signature.as_ref()].concat());
        assert_eq!(wire.len(), message.size() + 1 + v1::SIGNATURE_SIZE);

        let big = Instruction::new_with_bytes(
            Address::new_unique(),
            &[0; v1::MAX_TRANSACTION_SIZE],
            vec![],
        );
        let err = transaction(&payer.pubkey(), &[big], Hash::new_unique(), 7).unwrap_err();
        assert!(err.contains("over the 4096"), "{err}");
    }

    /// A key set is refused if the `Update` that its root authorizes would
    /// not fit: each scheme adds 2 bytes and each doubling of the keys 32.
    #[test]
    fn key_sets_that_could_not_authorize_are_refused() {
        use solana_pq_key_registry_interface::scheme::SchemeId;
        let client = Client::new(&NetArgs {
            url: "localhost".into(),
            program_id: Some(Address::new_unique()),
        })
        .unwrap();
        let fits = |schemes: usize| {
            let key_set = KeySet::new(SchemeId::ALL[..schemes].iter().copied()).unwrap();
            client
                .check_authorization_fits(&Address::new_unique(), &key_set)
                .map_err(|e| assert!(e.contains("over the 4096"), "{e}"))
                .is_ok()
        };
        assert!(client
            .check_authorization_fits(&Address::new_unique(), &KeySet::default())
            .is_ok());
        // 7 keys: three siblings of leaf 0, and not a byte to spare.
        assert!(fits(1));
        assert!(fits(7));
        assert!(!fits(8));
        assert!(!fits(SchemeId::ALL.len()));
    }

    /// Registry error codes are named only for the registry's instructions.
    #[test]
    fn registry_errors_are_decoded_from_the_transaction() {
        let payer = Keypair::new();
        let program = Address::new_unique();
        let registry_ix = instruction::create(&program, &payer.pubkey(), Hash::default());
        let other_ix =
            instruction::create(&Address::new_unique(), &payer.pubkey(), Hash::default());
        let tx = transaction(
            &payer.pubkey(),
            &[other_ix, registry_ix],
            Hash::default(),
            CREATE_COMPUTE_UNIT_LIMIT,
        )
        .unwrap();
        let fail = |index: u8| {
            let e = TransactionError::InstructionError(index, InstructionError::Custom(8));
            describe_send(ClientError::from(e), &program, &tx)
        };
        assert!(fail(1).contains("InvalidSignature"), "{}", fail(1));
        assert!(!fail(0).contains("InvalidSignature"));
        assert!(!fail(9).contains("InvalidSignature"));
    }
}
