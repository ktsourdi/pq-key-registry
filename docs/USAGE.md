# Usage guide

How to register, update and close a wallet's PQ keys with
`solana-pq-key-registry` and `solana-pq-keys`. See the
[README](../README.md) for an overview and [CLI.md](CLI.md) for every option.

Registering takes two steps. In **Step 1** you pick the setup that matches
what you have: 1a, 1b or 1c below. In **Step 2** you register (2a, or 2b if the wallet signs elsewhere), the same way
for all three. Each setup has a script in [`examples/`](../examples) that runs
it on a local validator ([`a-imported-keys.sh`](../examples/a-imported-keys.sh),
[`b-new-keys.sh`](../examples/b-new-keys.sh),
[`c-keypair.sh`](../examples/c-keypair.sh),
[`c-mnemonic.sh`](../examples/c-mnemonic.sh)); see the
[Quickstart](../README.md#quickstart).

All of it assumes the program is deployed at `<PROGRAM_ID>` (until a
real ID is set, `--program-id` is required) and uses devnet; replace
`-u devnet` for another cluster.

The variables are arrays, so that `~` expands and each option stays a
separate word in both Bash and zsh.

```sh
NET=(-u devnet --program-id <PROGRAM_ID>)
```

The scripts of `examples/` run close variants of these steps: they read
secrets from files instead of prompting, use a fee payer, and also close the
registry. Every registration writes a key file. Back it up with the wallet backup: it lists
the key set and every public key, and `status --key-file` checks it against
the chain at any time.

## Step 1. Pick your setup

Each setup sets two shell arrays for Step 2: `WALLET_ARGS` says which wallet
signs, `KEY_ARGS` says where the PQ keys come from.

### 1a. You already have PQ keys, for example from an HSM

The keys are imported, not derived. Needs, per key, the base64 public key in a
file and the key holder's base64 signature of the
[self-check message](PROTOCOL.md#self-check) in another file. Importing says
nothing about the wallet: it can be a keypair file or a mnemonic that the tool
reads (as in 1b and 1c, where imported keys mix with derived ones), or only an
address.

```sh
KEY_ARGS=(--keys 0x0101 --import-key 0x0101:mldsa44.pk:mldsa44.sig)
```

Check a key's files before you register it: `solana-pq-keys verify --scheme
0x0101 --public-key mldsa44.pk --signature mldsa44.sig --self-check` prints
`ok` if the signature is a valid signature of the self-check message by that
public key.

Add keys of more schemes with more `--keys` and `--import-key` entries, one
key per scheme. Then set
`WALLET_ARGS` like this:

- **A wallet the tool can read:** as in 1b or 1c. The wallet signs here.
- **A wallet that is only an address** (hardware wallet, remote signer, MPC):
  the tool cannot read its seed, so every key must be imported, and the
  wallet signs elsewhere, see [Offline signing](#offline-signing).

  ```sh
  WALLET=<your wallet address>
  WALLET_ARGS=(--wallet-address "$WALLET")
  ```

  Keep the ML-DSA-44 key usable: its holder signs every later `update` and
  `close` (see
  [Wallets without a readable seed](#wallets-without-a-readable-seed)).

### 1b. You have no PQ keys: make them now

`solana-pq-keys new-key` makes a key pair from fresh randomness, outside any
wallet, and writes its public key and its secret key. With
`--self-check-signature` it also writes the key's signature of the
[self-check message](PROTOCOL.md#self-check), which importing needs; for a key
made without it, `solana-pq-keys sign --scheme 0x0101 --secret-key mldsa44.sk
--self-check > mldsa44.sig` writes it later. The keys are then imported, as in
1a, and the wallet is the one you already use.

```sh
solana-pq-keys new-key --scheme 0x0101 --out mldsa44 --self-check-signature   # mldsa44.pk, .sig, .sk
KEY_ARGS=(--keys 0x0101 --import-key 0x0101:mldsa44.pk:mldsa44.sig)
```

`solana-pq-keys schemes` lists the scheme IDs. Make one key per scheme of
`--keys`. The wallet's backup does not cover these keys: keep each `.sk` file,
like the key file, where only you can read it, and back them up. Then set
`WALLET_ARGS` like this:

- **A wallet the tool can read** (a keypair file or a mnemonic, as in 1c):
  the wallet signs here.

  ```sh
  WALLET_ARGS=(--keypair ~/.config/solana/id.json)   # or --mnemonic ASK
  ```

- **A wallet that is only an address** (hardware wallet, remote signer, MPC):
  as in 1a: the wallet signs elsewhere, see
  [Offline signing](#offline-signing).

### 1c. Your wallet's seed is at hand (a keypair file or a mnemonic you hold)

Everything derives from the wallet, so the wallet backup (the keypair file or
the mnemonic) is the only backup: there are no `.sk` files as in 1b.

With a keypair file, such as the one of `solana-keygen new`:

```sh
WALLET_ARGS=(--keypair ~/.config/solana/id.json)
KEY_ARGS=()
```

The PQ keys derive from the keypair file's secret seed (its first 32 bytes, the
value RFC 8032 hashes into the signing scalar), not from the scalar. This is
safe against a quantum attacker only while that seed has not leaked: from the
wallet address alone an attacker can recover the scalar and forge ed25519
signatures, but cannot recover the seed, because the scalar is a one-way hash
of it. Whoever holds the file or any copy of it holds every PQ key, so keep it
as private as an `.sk` file. See [Key derivation](PROTOCOL.md#key-derivation).

With a mnemonic: it never goes on the command line, where it would leak into the
shell history and the process list. `--mnemonic ASK` asks for it on the
terminal; `--mnemonic FILE` reads the words from a file that only you can read
(`chmod 600`; the words may span lines). Put the file on an encrypted disk or
in a secret store, and delete it when done.

```sh
WALLET_ARGS=(--mnemonic ASK)      # or --mnemonic ./wallet.mnemonic, without prompts
KEY_ARGS=()
```

If the wallet has a BIP39 passphrase (the "25th word"), add
`--bip39-passphrase ASK|FILE` (the first line of the file) to `WALLET_ARGS`. Add
`--account-index N` for another account of the same mnemonic.

Do not type a hardware wallet's recovery phrase here: that exposes the seed
the device exists to protect. Use 1a with `--wallet-address` instead.

## Step 2. Register

With the variables of your setup from Step 1.

### 2a. The wallet signs on this machine

```sh
solana-pq-key-registry register "${WALLET_ARGS[@]}" "${NET[@]}" "${KEY_ARGS[@]}" --key-file keys.json
solana-pq-key-registry status "${NET[@]}" --key-file keys.json
```

`--fee-payer <file>` pays the fees and the deposit if the wallet holds no SOL.

### 2b. The wallet signs elsewhere

If the wallet's signer is not on this machine, which is always the case with
`--wallet-address`, run `register` twice around the wallet's signature. This
works for any setup, and `update` and `close` work the same way, see
[Offline signing](#offline-signing):

```sh
# First run: build and sign what can be signed here, send nothing. Prints
# BLOCKHASH and the message to sign.
solana-pq-key-registry register "${WALLET_ARGS[@]}" "${NET[@]}" "${KEY_ARGS[@]}" --key-file keys.json --sign-only
# Sign the printed message with the wallet (base58 signature), then, within
# 30 seconds, run the command again with the printed values.
solana-pq-key-registry register "${WALLET_ARGS[@]}" "${NET[@]}" "${KEY_ARGS[@]}" --key-file keys.json \
    --blockhash <BLOCKHASH> --signer "$WALLET"=<SIGNATURE>
```

If the wallet cannot sign within 30 seconds, add `--nonce <NONCE_ACCOUNT>` to
both runs: the transaction then uses a durable nonce and has no deadline, see
[Durable nonce](#durable-nonce). The printed blockhash is then the durable
nonce; keep passing it with `--blockhash`.

### After registering

`update` and `close` take the same `WALLET_ARGS`. The ML-DSA-44 key of the
registered root authorizes them, so they also need to know the registered
keys: its key file (`--registered-key-file`), or, when every key derives
from the wallet seed, its key set (`--registered-keys`, by default the
default key set). For example, in 1c:

```sh
solana-pq-key-registry update "${WALLET_ARGS[@]}" "${NET[@]}" --keys 0x0101,0x0201 --key-file keys-2.json
solana-pq-key-registry close  "${WALLET_ARGS[@]}" "${NET[@]}" --registered-keys 0x0101,0x0201
```

The tool signs with the ML-DSA-44 key of the registered root if the wallet
seed derives it. If not, because the key is imported or the tool cannot
read the seed, the command stops and prints the authorization message. The
key's holder signs it, and the same command with
`--authorization-signature SIGNATURE_FILE` goes on:

```sh
echo <MESSAGE> > auth.msg
solana-pq-keys sign --scheme 0x0101 --secret-key mldsa44.sk --message auth.msg > auth.sig
solana-pq-key-registry close "${WALLET_ARGS[@]}" "${NET[@]}" \
    --registered-key-file keys.json --authorization-signature auth.sig \
    --authorization-expiry <SLOT>
```

The authorization is good for about 30 seconds: it expires 150 slots after
the current one. If signing takes longer, give it more slots with
`--authorization-lifetime SLOTS`. The authorization message names the slot
it expires after, so every later run of one command must be given that
slot with `--authorization-expiry SLOT`; the command prints it. Do not make
it last longer than the signing needs: an authorization in a transaction
that did not land can be used until then by whoever can sign as the wallet.

**Check the new root before you register or update it: a mistake cannot be
undone.** The program never sees the key set that a new root commits to,
only the root. A root without an ML-DSA-44 key, or whose ML-DSA-44 key
nobody can sign with, is registered all the same, and then can never be
updated or closed. This tool builds only key sets with ML-DSA-44 and
self-checks every key before `register` and `update`; check a root made by
other tools the same way.

`update` and `close` send v1 transactions, which hold 4,096 bytes, and with
the default key set they take about 4,050. So the wallet pays their fees
(no `--fee-payer`), they cannot use `--nonce`, and the registered root can
authorize them only if it has at most 7 schemes. `register` and `update` refuse a larger key set, whose root
could never be replaced or closed. The ML-DSA-44 verification
also takes nearly all of the 1,400,000 compute units a transaction may use;
see [Update authorization](PROTOCOL.md#update-authorization).

## Storing the secret keys

By default the tool stores no secret: every PQ key is derived from the wallet
seed when needed. To keep the secrets of the derived keys on their own, for
example to hand one to a signer that must not see the wallet seed, add
`--secret-dir DIR` to `solana-pq-keys root` or `self-check`, or to
`solana-pq-key-registry register` or `update`. It writes
one base64 file per derived key, `SCHEME.seed`, to `DIR` (created
owner-only; it must not exist yet). `--secret-format` picks what is in it:

- `seed` (the default): the 32 to 96 bytes (by scheme) that the scheme's deterministic key
  generation takes, the output of the HKDF step in
  [docs/PROTOCOL.md](PROTOCOL.md). It is small, and it regenerates both
  the secret key and the public key with any backend that passes the
  known-answer tests.
- `secret-key`: the expanded secret key, ready to sign with (`SCHEME.sk`).
  Larger (1281 bytes, about 1.7 KB in base64, for FN-DSA-R3-512), but it needs
  no key generation. For ML-DSA the secret key is the 32-byte seed itself, so
  `secret-key` and `seed` files hold the same bytes.

```sh
solana-pq-keys root --mnemonic ASK --secret-dir ./pq-secrets --secret-format seed
```

Each file is a secret: whoever reads it can sign with that key, so keep the
directory as private as the wallet backup. A file holds one key only, not the
wallet seed. Imported keys are skipped, as this tool never held them. With
`register` and `update`, the files are written once the transaction is
confirmed, like the key file.

## Which wallet signs

The PQ keys are derived from the ed25519 seed of the wallet that signs, so
every address has its own tree.

- With `--mnemonic ASK|FILE`, the wallet is derived at `m/44'/501'/<account-index>'/0'`
  (default index 0), the path most Solana wallets, such as Phantom, use.
- With `--keypair <file>`, the wallet is that keypair. Use this for wallets
  without a derivation path, such as those from `solana-keygen new`.
- `--fee-payer <file>` pays the fees and the deposit, so the wallet itself
  needs no SOL.

`update` and `close` also carry an ML-DSA-44 signature of exactly what they
do, by a key of the registered root. A transaction that does not land can
simply be sent again by running the command again. Its authorization fits
nothing else and expires (see [After registering](#after-registering)), so
there is nothing to rotate.

## Wallets without a readable seed

A hardware wallet, a remote signer or a threshold (MPC) key does not give out
its ed25519 seed, so the tool cannot derive PQ keys from it. Such a wallet is
given by `--wallet-address` instead, and then:

- **Every key is imported**: generated elsewhere, for example in an HSM or with `solana-pq-keys new-key`.
  `--import-key SCHEME_ID:PUBLIC_KEY_FILE:SIGNATURE_FILE` (repeat
  it per key) takes the base64 public key and the key holder's signature of
  the self-check message, which the tool verifies. Imported keys can also be
  mixed with derived ones when the seed is readable. The wallet backup does
  not cover an imported key, so keep the key file
  ([Imported keys](PROTOCOL.md#imported-keys)).
- **The key's holder authorizes `update` and `close`.** They need a
  signature by the ML-DSA-44 key of the registered root, which the tool
  cannot make: it prints the message, the holder signs it, and
  `--authorization-signature SIGNATURE_FILE` passes the signature
  in, see [After registering](#after-registering). The tool has the public
  keys from `--registered-key-file`.
- **The wallet signs elsewhere**, with the two-step flow of
  [Offline signing](#offline-signing).

[`examples/a-imported-keys.sh`](../examples/a-imported-keys.sh) runs setup 1a with an address-only wallet on
a local validator, with `solana-pq-keys new-key` standing in for the key holder and the
`wallet_sign` example for the wallet. `wallet_sign` is not part of the released tool.

## Offline signing

Use it when the wallet's signer is not on this machine, for example a hardware
wallet or a remote signer, whatever the setup. It is only about who signs the
transaction. Importing PQ keys does not need it: the registry receives the
root, which holds nothing temporary such as a blockhash, and a wallet the tool
can read (`--keypair`, `--mnemonic`) signs directly.

Run `register`, `update` or `close` with `--sign-only`: it signs what it can,
sends nothing, and prints the blockhash and the message to sign (one
`label: value` line each, for scripts). Sign the message with
the wallet, then within 30 seconds (the blockhash expires after 150 slots, about 30
seconds at 200 ms per slot)
run the same command again, without `--sign-only` and with `--blockhash` and
`--signer ADDRESS=SIGNATURE` (the signature in base58),
which rebuilds the same transaction and sends it. No key file is written
until the transaction is confirmed.
The 30 seconds include the wallet's confirmation, so be ready.

### Durable nonce

When the wallet cannot sign within 30 seconds (an air-gapped signer, several
people, a remote signer queue), use a durable nonce account instead of a
recent blockhash, as with the Solana CLI. The transaction then advances the
nonce account in its first instruction, its blockhash is the nonce the
account holds, and it stays valid until the account is advanced.

```sh
# Once: a nonce account, with the fee payer (here payer.json) as its authority.
solana-keygen new -o nonce.json
solana create-nonce-account nonce.json 0.01 --keypair payer.json
NONCE_ACCOUNT="$(solana-keygen pubkey nonce.json)"

# First run: as above, with --nonce. The printed blockhash is the durable nonce.
solana-pq-key-registry register "${WALLET_ARGS[@]}" "${NET[@]}" --fee-payer payer.json \
    --nonce "$NONCE_ACCOUNT" --sign-only
# The wallet signs the printed message whenever it can; then:
solana-pq-key-registry register "${WALLET_ARGS[@]}" "${NET[@]}" --fee-payer payer.json \
    --nonce "$NONCE_ACCOUNT" --blockhash <BLOCKHASH> --signer "$WALLET"=<SIGNATURE>
```

- The nonce authority signs too. It is the fee payer by default (the wallet
  if there is no `--fee-payer`); otherwise pass `--nonce-authority` with its
  keypair file, or with its address and later its `--signer`.
- Pass the printed `--blockhash` in the second run, as above. The CLI then
  refuses the run if the nonce account was advanced since, so the signed
  transaction runs at most once. Without `--blockhash` the CLI takes the
  nonce the account holds now, and an advanced account shows only as an
  invalid signature.
- To cancel a signed transaction, advance the nonce account:
  `solana new-nonce <NONCE_ACCOUNT>`. Every transaction that uses the
  account advances it, so use one account per pending transaction.
- With the default key set, `update` and `close` cannot use a durable
  nonce: it takes their transaction over the size limit (see
  [After registering](#after-registering)). With or without one, pass the
  same `--authorization-expiry`, and the same `--authorization-signature`
  file if there is one, to both runs, so that both build the same
  transaction. With a durable nonce the transaction still has a deadline,
  the expiry of its authorization: set it as late as the signing needs.

## Key sets and key files

- `--keys` picks which schemes to commit a key of, as scheme IDs in hex,
  each at most once and ML-DSA-44 (`0x0101`) among them, e.g.
  `--keys 0x0101,0x0201`. `solana-pq-keys schemes` lists the
  IDs. The default is `0x0101,0x0201,0x0301`. A non-default key set is
  needed to rebuild the root, so back it up.
- `--key-file <path>` writes the wallet address, the key set, the root and
  every committed public key (no secrets). It is what a wallet needs after
  Q-day besides its seed. It lists every public key, so keep it private: the
  keys are safest hidden until a spend needs one. `solana-pq-keys check-key-file` and
  `solana-pq-key-registry status --key-file` rebuild the root from it. The CLI never overwrites an
  existing file.

There is no way to register a root computed elsewhere: `register` and
`update` always derive or verify and self-check the keys themselves.
