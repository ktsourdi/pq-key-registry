# Solana's Post-quantum Key registry program

Lets a Solana wallet commit, today, to a set of post-quantum (PQ) public keys,
so that if ed25519 is ever broken the wallet can still be controlled with those
keys.

A wallet derives PQ key pairs from its own ed25519 seed, so its existing
backup (mnemonic or keypair file) also covers them, commits to their public
keys in a Merkle root, and registers that root on chain with its ed25519
signature. If ed25519 falls, validators can be patched to accept a PQ
signature from any committed key in place of the wallet's ed25519 signature.
This repository covers the registration side: deriving the keys, building the
root, and the on-chain registry.

> **Status: demo.** The protocol, key derivation, on-chain program and CLI
> are implemented and tested end to end on a local validator. Nothing has
> been audited, and the program has no fixed program ID yet.

> [!WARNING]
> **Experimental cryptography.** The PQ signature implementations come from
> RustCrypto (`ml-dsa`, `slh-dsa`) and `tide-fn-dsa`. They are pre-1.0 or
> pre-release and unaudited. FN-DSA-R3 keygen uses `tide-fn-dsa`'s Rust port
> of the round-3 Falcon reference keygen, checked against every key pair of
> the round-3 KAT files; we plan to replace it with our own Falcon wrapper.

## How it works

```text
 wallet seed ─▶ PQ key pairs ─▶ root (binds wallet + key set) ─▶ registry PDA [b"registry", wallet]
          (off-chain, never leaves the wallet)                 (on chain, signed with ed25519)
```

1. **Off-chain.** The wallet derives PQ key pairs (by default one each of
   ML-DSA-44, FN-DSA-R3-512 and SLH-DSA-SHA2-128s) from its ed25519 seed,
   self-checks that every key works, and commits to their public keys in a
   Merkle root that also binds the wallet address and the key set.
2. **Before Q-day.** The wallet registers the root in its registry account,
   authorized by its ed25519 signature, together with an update lock. It can
   replace the root or close the account at any time, by revealing the
   lock's secret, which only the wallet seed (or the lock passphrase) can derive. The account costs a
   refundable deposit of about 0.0017 SOL.
3. **Q-day (not this repository).** The cluster halts and restores registry
   state from a snapshot. A forged ed25519 signature cannot open the update
   lock, so a wallet that registered before the attack keeps its root in
   every later snapshot. Patched validators then stop trusting ed25519 and
   instead accept a PQ signature from any key in the wallet's registered
   root, with its Merkle proof.

The registry program cannot move funds on its own. Every program (System,
Token, Stake, ...) decides authority by whether the wallet *signed*, and only
the runtime decides that. The program just records the commitment the patched
runtime will read.

The full specification (scheme IDs, derivation, tree format, account and
instruction layouts, the Q-day model) is in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quickstart

Needs Rust and the Solana CLI 4.4 or later (`solana`,
`solana-keygen`, `solana-test-validator`, `cargo build-sbf`): `Create` uses the System
Program's `CreateAccountAllowPrefund`, which older validators reject.

Four scripts in [`examples/`](examples), for the three use cases (C has two), each build the
program and the CLI, start a local validator with the program deployed at the
ID of `target/deploy/solana_pq_key_registry_program-keypair.json`, and run a
close variant of the matching [setup](docs/USAGE.md) end to end (they use
files instead of `ASK` prompts, a fee payer, and also close the registry):

```sh
examples/a-imported-keys.sh   # PQ keys made elsewhere, wallet seed unreadable
examples/b-new-keys.sh        # no PQ keys: make them now, keep your wallet
examples/c-keypair.sh         # a keypair file you hold: register, update, close
examples/c-mnemonic.sh        # a mnemonic you hold: the same
```

Each command is printed before it runs. The work directory with the key files
and the validator log is deleted on exit. The first run builds for a few
minutes. Set `RPC_PORT` to use another port, `SKIP_BUILD=1` to reuse an earlier
build, or `KEEP=1` to keep the work directory (it holds secret keys in the
clear: delete it when done) and leave the validator running, so you can try the
commands of [docs/USAGE.md](docs/USAGE.md) by hand.

## CLI

Two binaries, like `solana-keygen` and `solana`:

```sh
cargo install --path clients/keys-cli   # `solana-pq-keys`: offline, no network code
cargo install --path clients/registry-cli          # `solana-pq-key-registry`: talks to the cluster
```

`solana-pq-keys` derives, checks and stores keys. It is a small binary whose
dependency tree has no RPC or network crate, so it can run next to secrets and
never reach the internet. `solana-pq-key-registry` registers and looks up roots
on chain; it derives and self-checks the keys itself, so it takes the same
wallet and key options.

| Binary | Command | Secret | What it does |
|---|---|---|---|
| `solana-pq-keys` | `root` | yes | Self-checks every key and prints the root, offline. `--key-file` and `--secret-dir` write the public keys and the secrets. |
| | `self-check --root <BASE64>` | yes | Self-checks every key and compares against a root, offline. |
| | `check-key-file <PATH>` | no | Rebuilds the root from the keys in a key file, offline. |
| | `kat` | no | Checks the signature backend against every known-answer vector. |
| | `schemes` | no | Lists scheme IDs and key and signature sizes. |
| `solana-pq-key-registry` | `register` | yes | Self-checks every key, then registers the resulting root with a fresh update lock. |
| | `update` | yes | Self-checks every key, then replaces the registered root and the update lock. With the same keys, it only rotates the lock. |
| | `close` | yes | Deletes the registry and refunds the deposit (`--destination`, default the wallet). |
| | `status` | no | Shows a wallet's registered root (`--wallet`, or the wallet named in `--key-file`). With `--key-file` or `--root`, fails unless it matches. |

Roots are printed and read as base64, as in key files.

Every option of every command is in [`docs/CLI.md`](docs/CLI.md), generated
from `--help` by `scripts/gen-cli-docs.sh`.

By default the commands print only their result. `--verbose` (`-v`) also prints
the wallet and registry addresses, the roots and the self-check progress.

### Using it

[docs/USAGE.md](docs/USAGE.md) has the setups 1a, 1b and 1c, then one way to register, each setup with a
runnable script in [`examples/`](examples). Pick one:

Your wallet address stays the same in all three.

```text
Do you already have PQ keys, made elsewhere (e.g. an HSM)?
        |
        +-- yes --> A. Imported keys   (examples/a-imported-keys.sh)
        |
        no
        |
Can the tool read your wallet's seed (a keypair file or a mnemonic you hold),
and do you want that to be the only backup?
        |
        +-- yes --> C. Derived keys    (examples/c-keypair.sh, examples/c-mnemonic.sh)
        |
        no
        |
        +---------> B. New keys        (examples/b-new-keys.sh)
```

- **A.** You already have PQ keys: import them. With a wallet the tool cannot
  read (hardware wallet, remote signer, MPC), lock with a passphrase and sign
  elsewhere.
- **B.** You have no PQ keys: `solana-pq-keys new-key` makes them now,
  outside the wallet, and you import them. Back up their `.sk` files
  separately: the wallet's backup does not cover them. Works with any wallet.
- **C.** A keypair file or a mnemonic you hold: everything derives from the
  wallet, so its backup is the only backup and no `.sk` files exist.

It also covers [which wallet signs](docs/USAGE.md#which-wallet-signs),
[storing the secret keys](docs/USAGE.md#storing-the-secret-keys),
[wallets without a readable seed](docs/USAGE.md#wallets-without-a-readable-seed)
and [key sets and key files](docs/USAGE.md#key-sets-and-key-files).

## Development

| Crate | Path | Purpose |
|---|---|---|
| `solana-pq-key-registry-interface` | [`interface/`](interface) | `no_std`, SBF-safe: scheme IDs, key set encoding, Merkle and root hashing, the update lock, account layout, instruction encoding. With `std`: instruction builders and the registry PDA. Shared by the program and clients, and later the runtime. |
| `solana-pq-key-registry-program` | [`program/`](program) | On-chain program (pinocchio): `Create`, `Update`, `Close`. |
| `solana-pq-key-registry-keys` | [`clients/keys/`](clients/keys) | Off-chain: wallet seed → keys → self-checked Merkle tree and root; update lock secrets; key files; known-answer tests. Schemes sit behind a `SignatureBackend` trait. |
| `solana-pq-key-registry-cli-common` | [`clients/cli-common/`](clients/cli-common) | Wallet, key set, key file and secret handling shared by both binaries. No network code. |
| `solana-pq-keys` | [`clients/keys-cli/`](clients/keys-cli) | The offline binary: derive, check and store keys, make new keys (`new-key`) and sign with them (`sign`). |
| `solana-pq-key-registry` | [`clients/registry-cli/`](clients/registry-cli) | The on-chain binary: `register`, `update`, `close`, `status`. |

```sh
cargo build-sbf --manifest-path program/Cargo.toml   # the program and CLI tests load this .so
cargo build-sbf --manifest-path program/tests/fixtures/cpi-caller/Cargo.toml
cargo test --workspace --release                     # includes the known-answer tests
cargo test -p solana-pq-key-registry --release       # CLI end to end, on solana-test-validator
examples/a-imported-keys.sh                          # end to end on a local validator
# (also b-new-keys.sh, c-keypair.sh and c-mnemonic.sh; CI runs all four)
```

- `rust-toolchain.toml` pins rustc 1.98.1, which the program tests' harness
  (mollusk-svm 0.18) needs. `cargo build-sbf` uses its own toolchain.
- CI runs `fmt`, `clippy -D warnings`, the tests, the known-answer tests
  through the CLI, and `cargo audit` (ignored advisories are listed with
  reasons in [`.cargo/audit.toml`](.cargo/audit.toml)). `fmt`, `clippy` and
  `doc` use the nightly pinned in `Cargo.toml`
  (`workspace.metadata.toolchains.nightly`), as in the other
  `solana-program` repositories: run them through `make`, for example
  `make clippy-clients-keys`.
- The signature crates are pinned exactly (`=x.y.z`), because registered
  roots commit to their keygen output. Upgrading one, or replacing it, is
  only allowed if [`clients/keys/kat/`](clients/keys/kat) still passes unchanged.
- The pins only bind this repository's own builds, through `Cargo.lock`: a
  crate that uses `solana-pq-key-registry-keys` as a library resolves its own
  dependencies. So the known answers ship inside the library, and
  `keygen::kat::check(backend, schemes)` checks them at run time. The CLI
  runs it before every self-check.
- `keygen::tree::checked_commitment` and `checked_commitment_with` are the
  only APIs that return a root, and the CLI's `register` and `update` take no
  root as input, so only a self-checked root can be registered.

## TODO

- A real program ID (`PROGRAM_ID` in [`interface/src/lib.rs`](interface/src/lib.rs)
  is all zeros, so `--program-id` is required).
- Our own Falcon (FN-DSA-R3) wrapper in place of `tide-fn-dsa`, then
  replacing every RustCrypto PQ dependency. Each replacement must pass
  `kat::check_all` unchanged.
- Read secrets from stdin too (for example `pass show wallet | ...`), so a
  pipeline or a secret manager can feed the mnemonic without a file on disk.
  This is a convenience: `ASK` and `FILE` already keep secrets out of argv.
- Encrypt the secret files that `--secret-dir` writes, with a passphrase like
  an ssh key's. Today they are plaintext base64 and rely on owner-only
  permissions, so a stray copy or backup of one leaks that key. Until then,
  encrypt them yourself, for example with [age](https://age-encryption.org)
  (`age -p -o <SCHEME>-<INDEX>.sk.age <SCHEME>-<INDEX>.sk`, then delete the plaintext) or
  `gpg --symmetric <SCHEME>-<INDEX>.sk`.
- Signing through a hardware wallet directly (for example `usb://ledger`) and
  durable nonces, so the offline signature does not race the blockhash.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
