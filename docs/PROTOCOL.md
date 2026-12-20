# PQ key registry protocol (v1)

This is the normative description of everything a wallet, the on-chain
program and, later, the patched validator must agree on. The
[README](../README.md) covers what the project is and how to run it.

- [Conventions](#conventions)
- [Signature schemes](#signature-schemes)
- [Key derivation](#key-derivation)
- [Imported keys](#imported-keys)
- [Key tree](#key-tree)
- [Self-check](#self-check)
- [Key file](#key-file)
- [Update lock](#update-lock)
- [Registry account](#registry-account)
- [Instructions](#instructions)
- [Lifecycle and Q-day](#lifecycle-and-q-day)
- [After the restart (out of scope)](#after-the-restart-out-of-scope)
- [Requirements for other clients](#requirements-for-other-clients)

The values below are frozen for v1: registered roots commit to them. A change
to any of them needs new tags (`.../v2/...`), a new scheme ID, or a new
account version, never an edit in place.

## Conventions

- All integers this spec serializes are little-endian. (BIP32 and HKDF use
  big-endian internally; that is unaffected.)
- `x:u8`, `x:u16`, `x:u32` is the integer `x` serialized in 1, 2 or 4 bytes.
- `[n]` is a byte array of `n` bytes, and `[0; 32]` is 32 zero bytes.
  `x[..n]` is the first `n` bytes of `x`.
- `‖` is concatenation.
- `H` is SHA-256. The tree relies on its second-preimage resistance, about
  128 bits against a quantum attacker (Grover).
- `tag(s) = len(s):u8 ‖ s`. Every domain tag is an ASCII string encoded this
  way wherever it is input to `H` or HKDF, so the encoding stays unambiguous
  even if a later tag is a prefix of an existing one.
- In instruction tables, `[s]` marks a signer account and `[w]` a writable
  one.
- Byte strings in JSON are standard base64 with padding (RFC 4648, section 4).

All domain tags of v1:

| Tag | Input to | Used for |
|---|---|---|
| `solana-pq-key-registry/v1/master` | HKDF-Extract salt | PRK from the wallet seed |
| `solana-pq-key-registry/v1/keygen` | HKDF-Expand info | Keygen seed of each key |
| `solana-pq-key-registry/v1/unlock` | HKDF-Expand info | Unlock secret of the update lock |
| `solana-pq-key-registry/v1/lock` | `H` | Lock from its unlock secret |
| `solana-pq-key-registry/v1/leaf` | `H` | Tree leaf |
| `solana-pq-key-registry/v1/node` | `H` | Inner tree node |
| `solana-pq-key-registry/v1/root` | `H` | Registered root from wallet, key set and tree root |
| `solana-pq-key-registry/v1/passphrase` | Argon2id salt | Lock secret from a passphrase |

Two more strings are fixed but are not tags and are never hashed with
`tag()`: `solana-pq-key-registry/v1/self-check`, the message signed in
the [self-check](#self-check), and `solana-pq-key-registry/v1/keys`, the
`format` of the [key file](#key-file).

## Signature schemes

Every parameter set has its own `u16` ID: the high byte is the family, the low
byte the parameter set. `0` means "none". An ID fixes how a derived key pair
is generated from its seed and how the public key is encoded. IDs are never
reused: if either changes, the new behavior gets a new ID.

Signing and verification are not part of this spec. The registry program
stores only a root and never sees a key or a signature, and the self-check
signs and verifies each key with that key's own implementation. Signature
formats matter only to the patched runtime and will be fixed per ID when it
is specified. The signature sizes below are for estimates only.

| ID | Scheme | pk (B) | sig (B) | keygen seed (B) |
|---|---|---|---|---|
| `0x0101` | ML-DSA-44 | 1312 | 2420 | 32 |
| `0x0102` | ML-DSA-65 | 1952 | 3309 | 32 |
| `0x0103` | ML-DSA-87 | 2592 | 4627 | 32 |
| `0x0201` | FN-DSA-R3-512 | 897 | 752 | 48 |
| `0x0202` | FN-DSA-R3-1024 | 1793 | 1462 | 48 |
| `0x0301` | SLH-DSA-SHA2-128s | 32 | 7856 | 48 |
| `0x0302` | SLH-DSA-SHAKE-128s | 32 | 7856 | 48 |
| `0x0303` | SLH-DSA-SHA2-192s | 48 | 16224 | 72 |
| `0x0304` | SLH-DSA-SHAKE-192s | 48 | 16224 | 72 |
| `0x0305` | SLH-DSA-SHA2-256s | 64 | 29792 | 96 |
| `0x0306` | SLH-DSA-SHAKE-256s | 64 | 29792 | 96 |

FN-DSA-R3 signature sizes are the maximum of round-3 Falcon's
variable-length compressed format, which this implementation's self-check
produces; its padded format is a fixed 666 and 1280 bytes.

The keygen seed is the only input to the scheme's deterministic key
generation:

- **ML-DSA** (FIPS 204): the 32-byte seed is passed as the input `ξ` (xi)
  to `ML-DSA.KeyGen_internal(ξ)`.
- **SLH-DSA** (FIPS 205): the `3n`-byte seed is split into three `n`-byte
  inputs and passed to `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.
- **FN-DSA-R3**: Falcon as submitted to the third round of the NIST PQC
  process (Falcon v1.2), defined by the reference implementation in that
  submission. The round-3 specification does not say how a seed drives key
  generation, so this spec fixes only that step and defers to the reference
  code for the rest:
  - Keygen: the 48-byte seed initializes the reference's SHAKE256 PRNG
    (`shake256_init`, then `shake256_inject(seed)`, then `shake256_flip`),
    which is then the only randomness passed to the reference keygen, with
    `logn = 9` for FN-DSA-R3-512 and `logn = 10` for FN-DSA-R3-1024. This is
    exactly what the reference's NIST API `crypto_sign_keypair` does with
    the 48 bytes it draws from `randombytes`.
  - Public key encoding: a header byte `0x00 + logn` followed by `h` packed
    at 14 bits per coefficient.

  Final FIPS 206 gets its own IDs (`0x0211..`), whether or not it matches;
  `0x0201`/`0x0202` keep meaning round-3 Falcon.

### Known answers

Keygen output must never change for an existing ID. An implementation's
keygen must reproduce these vectors ([`clients/keys/kat/`](../clients/keys/kat))
unchanged:

- ML-DSA and SLH-DSA: NIST ACVP keyGen vectors, two per parameter set.
- FN-DSA-R3: the key pairs of the round-3 submission's KAT files, all of
  them, for both parameter sets. Each KAT entry's `seed` initializes the NIST
  AES-256-CTR DRBG (`randombytes_init`), and the first 48 bytes that DRBG
  outputs are the keygen seed above. The registry commits only to public
  keys, but matching the full key pair shows the implementation follows the
  reference.

## Key derivation

```text
PRK  = HKDF-Extract(salt = tag("solana-pq-key-registry/v1/master"), IKM = wallet_seed)
seed = HKDF-Expand(PRK,
                   info = tag("solana-pq-key-registry/v1/keygen") ‖ scheme_id:u16 ‖ key_index:u16,
                   L    = keygen_seed_len(scheme))
(pk, sk) = Scheme.KeyGen(seed)
```

HKDF uses SHA-256.

- `wallet_seed` is the wallet's 32-byte ed25519 secret seed: the value
  RFC 8032 hashes to get the signing scalar, and the first 32 bytes of a
  Solana keypair file. Every wallet has one, whether it came from a mnemonic
  along any derivation path or was generated at random, so this covers
  keypair files with no mnemonic too. Whatever backs up the wallet (its
  mnemonic or keypair file) also backs up its PQ keys.
- Each wallet address has its own seed, so it has its own tree. Revealing
  keys for one address reveals nothing that links it to another, including
  other addresses from the same mnemonic.
- Derivation must start from the seed, never from the expanded secret key or
  the scalar. A quantum attacker recovers the scalar from the wallet address
  (which *is* the public key), and the scalar is enough to forge ed25519
  signatures. But the scalar is `SHA-512(wallet_seed)[..32]`, clamped, so
  the seed, and everything derived from it here, stays secret.
- All derivation is hardened. There is no PQ equivalent of a BIP32 xpub, so
  every key needs the wallet seed.
- A wallet that cannot run this derivation commits
  [imported keys](#imported-keys) instead. That covers a hardware wallet or
  remote signer that exposes just an ed25519 signing interface and does not
  export the seed, and a threshold (MPC) key, which has no seed at all. v1
  defines no derivation from any other wallet secret: the seed is the only
  one a quantum attacker cannot recover from the address.

## Imported keys

Deriving every key and the update lock from the wallet seed is the default,
and what a wallet should do whenever its client can read the seed: one backup
covers everything, and the client can check everything it registers.

Importing is for advanced users who cannot do that. A wallet may commit
public keys that were generated elsewhere instead of deriving them from its
seed. Such a key is *imported*. Typical cases are PQ keys generated inside
an HSM, and any wallet whose seed the client cannot read. Importing gives up
the single backup and moves checks from the client to whoever holds the
keys, so a client must not import unless the user asks for it explicitly.

- An imported key is any valid key pair of its scheme, with the public key
  in the encoding of its scheme ID. How it was generated is up to its
  holder: the keygen seed, the deterministic keygen and the
  [known answers](#known-answers) apply to derived keys only. An FN-DSA-R3
  key must still be a round-3 Falcon key.
- The secret key must come from fresh randomness. It must not be computed
  from the wallet's ed25519 scalar, from shares of it, or from anything else
  a quantum attacker can recover from public data.
- The [key tree](#key-tree) treats both kinds of key the same. An imported
  key takes a `(scheme_id, key_index)` slot of the key set like any other,
  and its leaf is built from its public key in the same way. A tree may hold
  derived and imported keys side by side. Neither the root nor the chain
  records which keys are imported.
- The client cannot sign with an imported key, so in the
  [self-check](#self-check) the key's holder signs and the client verifies.
- The wallet backup does not cover an imported key. Its holder backs up the
  secret key, and the root cannot be rebuilt without the public key, so the
  [key file](#key-file) must be kept.
- Any committed key can spend alone, so a tree is 1-of-n over its keys.
  Committing one key per party of a threshold wallet lets each party spend
  alone. A wallet that needs a threshold after Q-day keeps it in a multisig
  program whose members each register, or holds its imported key under a
  custody scheme that enforces the threshold itself.
- Imported keys do not change the [update lock](#update-lock). A wallet whose
  client can read the seed derives it from the seed, even if every key it
  commits is imported. One whose client cannot uses a
  [passphrase lock](#passphrase-lock). With imported keys and a passphrase
  lock the client holds no secret of the wallet: it builds the root from the
  wallet address, the key set, the public keys and their self-check
  signatures, and the wallet's signer only signs the transaction with
  ed25519.

## Key tree

A binary Merkle tree of fixed height 5, so it holds up to 32 keys.

```text
leaf      = H(tag("solana-pq-key-registry/v1/leaf") ‖ scheme_id:u16 ‖ key_index:u16 ‖ H(pk))
node      = H(tag("solana-pq-key-registry/v1/node") ‖ left ‖ right)
empty     = [0; 32]                                         (unused leaves)
tree_root = the node at level 5
root      = H(tag("solana-pq-key-registry/v1/root") ‖ wallet:[32] ‖ key_set ‖ tree_root)
```

`root` is the value registered on chain; `wallet` is the 32-byte address
it is registered for, and `key_set` is the encoded [key set](#key-sets).

- The leaf and node tags differ, so a leaf can never be passed off as an
  inner node.
- The root binds the wallet, so a root is valid for one wallet only. Copying
  a root to another wallet's registry, or reusing one tree for several
  wallets, gives a root that no spend from the other wallet can match.
- The leaf takes `H(pk)`, not `pk`. Its input then has a fixed size whatever
  the scheme (public keys run from 32 to 2592 bytes), and the tree can be
  rebuilt and checked against a root from the 32-byte hashes alone, without
  the public keys.
- Every pair is hashed, including pairs of empty leaves: the node above two
  empty leaves is `H(tag(node) ‖ [0; 32] ‖ [0; 32])`, not zero.
- A Merkle proof is exactly 5 sibling hashes, from the leaf up to
  `tree_root`. The leaf's index comes from the key set. Bit `i` of the index
  is 0 if the node at level `i` is a left child (sibling on the right).
- `Create` and `Update` reject an all-zero root. It means nothing to the
  runtime: a real root is a hash output, so the check only catches a client
  that sends an unset buffer.

### Key sets

Which keys a tree holds is given by a *key set*: a list of
`(scheme_id, count)` entries, committing keys `0..count` of each scheme.
A key set always starts with ML-DSA-44: its first entry is `0x0101`, so the
first key, at leaf 0, is always `(0x0101, 0)`. Schemes are unique, counts are
non-zero, and the counts add up to at most 32, so it commits between 1 and 32
keys. Clients and the verification library reject a key set without ML-DSA-44.
The program never sees a key set, only the root, so it cannot enforce this:
a root committing to a key set without ML-DSA-44 can be registered, but no
key can spend with it.
Leaves are packed from index 0 in canonical order (by `scheme_id`, then
`key_index`); the remaining leaves are empty. The text form is
`0x0101=1,0x0201=4,...`.

The root commits to the key set in this encoding:

```text
key_set = n:u8 ‖ n × (scheme_id:u16 ‖ count:u8)     (n entries, sorted by scheme_id)
```

The default key set encodes to 10 bytes: `03 | 01 01 01 | 01 02 01 | 01 03 01`.

Because the root commits to the key set, it fixes which scheme and key index
sits at each leaf, and that every other leaf is empty. Whoever builds the
tree cannot hide an extra key in an unused leaf: a spend carries the key set,
and the runtime accepts a key only at the leaf the key set assigns to its
scheme and key index.

With derived keys only, the root is a function of `(wallet_seed, key_set)`;
the wallet address it binds follows from the seed. With
[imported keys](#imported-keys) it also depends on their public keys. The
chain stores only the root; the key set is needed off-chain, to rebuild the
tree and produce proofs.

The default key set is one key per family:

| Scheme | Why |
|---|---|
| ML-DSA-44 | Main FIPS lattice scheme. |
| FN-DSA-R3-512 | Smallest signatures, so the cheapest post-Q-day transactions. |
| SLH-DSA-SHA2-128s | Hash-based, so it survives a break of lattices. |

Each key can sign many times, so one per scheme is enough. A wallet that
wants spare keys uses a larger key set.

Adding or deprecating schemes needs no protocol change:

- **New scheme:** assign a new ID. Old roots are unaffected; wallets that
  want it commit a new key set and rotate their root.
- **Broken scheme:** patched validators refuse its ID. Wallets rotate to a
  key set without it. ML-DSA-44 is the exception: every key set must
  contain it, so retiring it needs a new protocol version.

### Example: the default key set

How the root of the default key set (`0x0101=1,0x0201=1,0x0301=1`) is built.

**1. Derive each committed key and hash it into a leaf.**

```text
                           wallet_seed  (the wallet's 32-byte ed25519 seed)
                                │
             HKDF-SHA256(salt = tag(".../master"))
                                │
        ┌───────────────────────┼───────────────────────┐
        │ info = tag(".../keygen")                      │
        │  ‖ scheme_id          │                       │
        │  ‖ key_index          │                       │
        ▼                       ▼                       ▼
  seed(0x0101, 0)         seed(0x0201, 0)         seed(0x0301, 0)
        │ ML-DSA-44             │ FN-DSA-R3-512         │ SLH-DSA-SHA2-128s
        │ KeyGen                │ KeyGen                │ KeyGen
        ▼                       ▼                       ▼
      pk₀ (1312 B)            pk₁ (897 B)             pk₂ (32 B)
        │                       │                       │
        ▼                       ▼                       ▼
  leaf₀ = H(tag(".../leaf") ‖ 0x0101 ‖ 0 ‖ H(pk₀))
  leaf₁ = H(tag(".../leaf") ‖ 0x0201 ‖ 0 ‖ H(pk₁))
  leaf₂ = H(tag(".../leaf") ‖ 0x0301 ‖ 0 ‖ H(pk₂))
```

**2. Place the leaves, hash up 5 levels, and bind the wallet and key set.**
The leaves are packed from index 0 in canonical order; the other 29 leaves
are empty.

```text
           ROOT = H(tag(".../root") ‖ wallet ‖ key_set ‖ tree_root)  ◀── stored on chain
                                          │
level 5                               tree_root
                                     ┌──────┴──────┐
level 4                             n₄,₀          n₄,₁
                                   ┌─┴─┐         ┌─┴─┐
  ...                             ...  ...      ...  ...
                       ┌───────────┴───────────┐
level 2              n₂,₀                     n₂,₁  ...
                 ┌─────┴─────┐           ┌─────┴─────┐
level 1        n₁,₀        n₁,₁        n₁,₂        n₁,₃  ...
              ┌──┴──┐     ┌──┴──┐     ┌──┴──┐     ┌──┴──┐
level 0     leaf₀ leaf₁ leaf₂  0    0     0     0     0   ...  0
  (leaf     ML-DSA FN-DSA SLH-DSA ◀─────── empty: [0; 32] ───────▶
   index)    [0]    [1]    [2]   [3]  [4]   [5]   [6]   [7]  ... [31]

  every node = H(tag(".../node") ‖ left ‖ right)
  key_set    = 03 | 01 01 01 | 01 02 01 | 01 03 01
```

**3. The Merkle proof of one key.** The key set puts the FN-DSA key at leaf
index 1 (binary `00001`):

```text
bit 0 = 1 → leaf₁ is a right child; sibling leaf₀ is on its left:  n₁,₀ = H(tag ‖ leaf₀ ‖ leaf₁)
bit 1 = 0 → n₁,₀ is a left child; sibling n₁,₁ is on its right:    n₂,₀ = H(tag ‖ n₁,₀ ‖ n₁,₁)
bit 2 = 0 → n₂,₀ is a left child; sibling n₂,₁ is on its right:    n₃,₀ = H(tag ‖ n₂,₀ ‖ n₂,₁)
bit 3 = 0 → n₃,₀ is a left child; sibling n₃,₁ is on its right:    n₄,₀ = H(tag ‖ n₃,₀ ‖ n₃,₁)
bit 4 = 0 →                                                        tree_root = H(tag ‖ n₄,₀ ‖ n₄,₁)
                                                                   ROOT = H(root_tag ‖ wallet ‖ key_set ‖ tree_root)

proof = 5 sibling hashes: [leaf₀, n₁,₁, n₂,₁, n₃,₁, n₄,₁]
```

## Self-check

The program never sees a public key: `Create` and `Update` store whatever 32
bytes the wallet signs. A root whose keys cannot be reproduced or do not work
would go unnoticed until Q-day, when it can no longer be fixed. So a client
must self-check every key before registering a root:

1. Run the known-answer tests for every scheme it derives a key of.
2. Derive every derived key in the key set, and take the public key of every
   [imported](#imported-keys) one.
3. Check each public key's length against the table above.
4. Sign `"solana-pq-key-registry/v1/self-check"` with each key and verify it.
   For an imported key, its holder signs and the client verifies the
   signature against the imported public key.
5. Build the tree from those keys, and the root from the wallet, the key set
   and the tree root.

Only a root obtained this way may be registered.

For an imported key the check shows that the holder could sign with it at
registration. It cannot show that the secret key is backed up.

Measured on an Apple Silicon laptop (release build; derive, keygen, sign and
verify per key):

| Key | Time |
|---|---|
| ML-DSA-44 | ~1 ms |
| FN-DSA-R3-512 | ~4 ms |
| SLH-DSA-SHA2-128s | ~90 ms |
| SLH-DSA-SHAKE-128s | ~630 ms |
| Default key set (3 keys) | ~90 ms |
| 10 keys each of the three default schemes | ~0.9 s |

## Key file

A JSON record of the key set and every committed public key. It lets a
wallet build a post-Q-day spend without re-running keygen, and it records the
key set, so a custom key set needs no separate backup.

It holds no secrets, but it lists every public key, so it should be kept
private like the wallet backup: the keys are safest kept hidden until a
spend needs one.

```json
{
  "format": "solana-pq-key-registry/v1/keys",
  "wallet": "<base58 address>",
  "keySet": "0x0101=1,0x0201=1,0x0301=1",
  "root": "<base64>",
  "keys": [
    { "schemeId": "0x0101", "scheme": "MlDsa44", "keyIndex": 0, "publicKey": "<base64>", "imported": false },
    { "schemeId": "0x0201", "scheme": "FnDsaR3_512", "keyIndex": 0, "publicKey": "<base64>", "imported": true }
  ]
}
```

A key file is valid when its keys are exactly the key set in canonical
order, every public key has the right length, and `root` equals the root
built from `wallet`, `keySet` and those public keys, with every other leaf
empty. Proofs are not stored: they follow from the listed keys. `scheme` is
the name of the scheme `schemeId` names (`MlDsa44`, `FnDsaR3_512`, ...),
for people reading the file, and must match it. Field names are camelCase.
Unknown fields are rejected.

`imported` is `true` for an [imported key](#imported-keys) and `false` for
a derived one. It is always present and does not enter the root. It tells the wallet which keys
its seed cannot reproduce: for those, the key file is the record of the
public key, and the secret key is with the key's holder.

`wallet` is required: the address the root is registered for. The root
covers it, so a key file cannot be relabeled for another wallet, and it
says which registry to compare against.

## Update lock

`Update` and `Close` need, on top of the wallet's ed25519 signature, a secret
that only the holder of the wallet seed or of a passphrase can produce. A
forged ed25519 signature alone cannot change or delete a registered root. A
wallet whose client cannot read the seed uses a
[passphrase lock](#passphrase-lock): the same `lock` and `unlock` on chain.

```text
unlock = HKDF-Expand(PRK, info = tag("solana-pq-key-registry/v1/unlock") ‖ lock_nonce:[16], L = 32)
lock   = H(tag("solana-pq-key-registry/v1/lock") ‖ unlock)
```

`PRK` is the one from [Key derivation](#key-derivation). The registry stores
`lock_nonce` and `lock`. `Create` sets them. `Update` reveals the current
`unlock`, which the program checks against `lock`, and stores the next nonce
and lock. `Close` reveals the current `unlock`.

- `lock_nonce` is 16 fresh random bytes on every `Create` and `Update`. An
  unlock is public once its transaction is broadcast, so a wallet must never
  set a lock it has set before, including when it registers again after
  `Close`. Random nonces ensure that without the wallet keeping any state.
  Because the nonce is on chain, a wallet restored from its seed reads the
  nonce and derives the current unlock.
- The program cannot check that the next lock was derived correctly. A
  wallet that stores a lock it cannot open loses `Update` and `Close`, and
  the root it registered stays. The program refuses only two locks:
  - the all-zero lock (`ZeroLock`), which, like the all-zero root, catches a
    client that sends an unset buffer;
  - in `Update`, the lock being opened (`LockReused`), whose unlock the same
    transaction reveals.

  A client sets only a lock derived exactly as above, from the wallet seed or
  from a [passphrase](#passphrase-lock), never one it was handed.
- The lock protects a root only while its unlock is secret, and an unlock is
  public from the moment its transaction is broadcast, whether or not it
  lands. From then until a transaction that sets a new lock is finalized,
  the registry is protected by the wallet's ed25519 signature alone. If the
  transaction does not land (expired or dropped), its unlock stays valid, so
  the wallet must send an `Update` with a fresh lock (it may keep the same
  root) and retry until one is finalized. A wallet must not treat itself as
  protected while the replacing transaction is unconfirmed.
  A transaction that is built but left unsent, for example to be signed on
  another device, already contains its unlock: a client must say so, and
  the unlock is as exposed as if it had been broadcast once the transaction
  is shown or stored anywhere others can read it.
- Known limitation: the unlock is a bearer secret. The program stores only
  `lock`, a hash of the unlock, so it cannot check that an unlock was made
  for a particular `new_root` or `next_lock`. Anyone who reads an unlock from
  a broadcast `Update` or `Close` and can sign as the wallet could reuse it
  in a transaction of their own. That takes a forged ed25519 signature, so
  the registry must not be used once ed25519 is suspected to be forgeable:
  register and update while it is not, and stop sending `Update` and `Close`
  as soon as forgery is plausible.
- Cost: 48 bytes in the account and one SHA-256 per `Update` or `Close`. The
  chain verifies no PQ signature.

### Passphrase lock

A wallet whose client cannot read the seed derives the lock secret from a
passphrase instead, as an ssh key is protected by one. A wallet whose client
can read the seed should derive the lock from the seed and use a passphrase
only when there is none. (The CLI lets a seed wallet choose a passphrase
anyway; the lock then stays with the passphrase.) A seed has 256 bits of
entropy and needs no further backup, while a passphrase has far less and is
one more secret to keep. The
secret replaces `wallet_seed` in the derivation above, so the wallet needs
only the passphrase and the nonce on chain to open its current lock:

```text
salt   = tag("solana-pq-key-registry/v1/passphrase") ‖ wallet:[32]
secret = Argon2id(password = NFKC(passphrase) as UTF-8, salt,
                  m = 65536 KiB, t = 3, p = 1, version = 0x13, L = 32)
PRK    = HKDF-Extract(salt = tag("solana-pq-key-registry/v1/master"), IKM = secret)
```

`unlock` and `lock` follow from `PRK` and `lock_nonce` as above. The
parameters are frozen like the tags: a passphrase must open its lock years
later. Memory and passes are the second recommended Argon2id option of
RFC 9106, section 4 (64 MiB, 3 passes), meant for memory-constrained
clients. One lane is used instead of the RFC's four, so that the cost does
not depend on the client's thread count.

- The stored lock and its nonce are public, so anyone who can forge the
  wallet's ed25519 signature can test passphrases against them offline.
  Argon2id only slows that down. The passphrase needs real entropy, at
  least about 80 bits: seven words picked at random from a list of 7776, not
  a phrase a person chose.
- Whoever knows the passphrase opens every lock of this wallet. A forgotten
  passphrase loses `Update` and `Close`, and the root stays.
- It protects the lock only. Keys are never derived from a passphrase.

## Registry account

One account per wallet, at the PDA `[b"registry", wallet]` of the registry
program. It exists only while the wallet has a registered root. Because the
address is derived from the wallet, the runtime finds a wallet's registry
without an index.

114 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `account_version` (= 1; 0 = uninitialized) |
| 1 | 1 | `bump` |
| 2 | 32 | `wallet` |
| 34 | 32 | `root` |
| 66 | 16 | `lock_nonce` |
| 82 | 32 | `lock` |

Fields are bytes and byte arrays, so there is no alignment padding. The
account holds the rent-exempt minimum for 114 bytes,
`(128 + 114) × lamports_per_byte` with the rate from the Rent sysvar. On
2026-12-11 the rate was 2,575 on mainnet and devnet, so the deposit was
623,150 lamports (about 0.00062 SOL); clients should read it from the Rent
sysvar or `getMinimumBalanceForRentExemption` rather than hard-code it. This
is a one-time deposit, not a recurring fee, and `Close` refunds all of it.

## Instructions

The first byte is the discriminator; the remaining fields are fixed-layout.

| # | Instruction | Data | Accounts |
|---|---|---|---|
| 0 | `Create` | `root:[32]`, `lock_nonce:[16]`, `lock:[32]` | `[s] wallet`, `[w] registry`, `system_program` |
| 1 | `Update` | `new_root:[32]`, `unlock:[32]`, `next_lock_nonce:[16]`, `next_lock:[32]` | `[s] wallet`, `[w] registry` |
| 2 | `Close` | `unlock:[32]` | `[s] wallet`, `[w] registry`, `[w] destination` |

- **`Create`** stores a non-zero root and a non-zero first lock in a new
  registry.
  It moves no lamports: the PDA must already hold at least the rent-exempt
  minimum, which the client funds with a System Program `Transfer` earlier in
  the same transaction (any account can pay). `Create` then allocates the PDA
  and assigns it to the program with one System Program
  `CreateAccountAllowPrefund` CPI, without funding, signing with the PDA
  seeds. The System Program must be in its accounts, because the runtime
  lets a program invoke only programs passed to it; any other account there
  fails with `ProgramError::IncorrectProgramId`. Lamports already at the PDA
  count toward the deposit, so pre-funding cannot block registration. Fails
  with `AccountNotRentExempt` if the PDA holds less than the minimum, and
  with `AlreadyInitialized` if the wallet already has a registry.

  ```text
  1. System Program Transfer   payer → registry PDA, the rent-exempt minimum minus what it holds
  2. Registry Create           [s] wallet, [w] registry, system_program; root, lock_nonce, lock
  ```
- **`Update`** checks that `H(tag(lock) ‖ unlock)` equals the stored lock,
  then replaces the root, nonce and lock immediately. The new root and the
  next lock must be non-zero, and the next lock must differ from the stored
  one: the transaction reveals its unlock, so it would protect nothing.
- **`Close`** checks the unlock the same way, then deletes the registry and
  sends its lamports to `destination`, which must not be the registry itself.

Every instruction is authorized by the wallet's ed25519 signature and must be
an instruction of the transaction itself: invoked through CPI, it fails with
`NotTopLevel`. The wallet's signature carries into CPI, so otherwise any
program the wallet signs a transaction for could register its own root and
lock for the wallet, which `Update` and `Close` cannot undo without that
lock's unlock, or use an unlock leaked by an expired or dropped transaction.
A PDA signs only through CPI, so PDAs may not register. `Update`
and `Close` also check that the registry is owned by the program, is
initialized, belongs to the signing wallet and sits at its PDA.

Failures that are not specific to the registry return built-in
`ProgramError` variants:

| Error | Meaning |
|---|---|
| `InvalidInstructionData` | Unknown discriminator, or data of the wrong length. |
| `NotEnoughAccountKeys` | Fewer accounts than the instruction takes. |
| `MissingRequiredSignature` | The wallet did not sign. |
| `InvalidArgument` | The registry, or the `Close` destination, is not writable. |
| `IncorrectProgramId` | The third `Create` account is not the System Program. |
| `InvalidSeeds` | `Create` found no valid bump seed for the registry address; practically unreachable. |
| `AccountNotRentExempt` | `Create` with less than the deposit at the PDA. |
| `IllegalOwner` | `Update` or `Close` on an account owned by neither this program nor the System Program. |
| `InvalidAccountData` | `Update` or `Close` on a program account that is not an initialized registry (wrong length, or `account_version` other than 1). |
| `ArithmeticOverflow` | `Close` would overflow the destination's lamports; unreachable with the real SOL supply. |

Errors from the System Program CPI in `Create` pass through unchanged.

The program's own errors are `ProgramError::Custom(code)`:

| Code | Error | Meaning |
|---|---|---|
| 0 | `InvalidRegistryAddress` | The registry is not at `[b"registry", wallet]`. |
| 1 | `AlreadyInitialized` | `Create` when the PDA is not an empty System Program account: in practice, the wallet already has a registry. |
| 2 | `Uninitialized` | `Update` or `Close` on a registry account owned by the System Program, so no registry exists. A program-owned account that is not an initialized registry fails with `InvalidAccountData`, and one owned by another program with `IllegalOwner`. |
| 3 | `ZeroRoot` | The root is all zeros. |
| 4 | `WalletMismatch` | The registry belongs to a different wallet. |
| 5 | `InvalidDestination` | `Close` into the registry itself. |
| 6 | `WrongUnlock` | The unlock does not hash to the stored lock. |
| 7 | `ZeroLock` | The lock to store is all zeros. |
| 8 | `LockReused` | `Update` would store the lock it opens. |
| 9 | `NotTopLevel` | The instruction was invoked through CPI. |

Compute units, measured under Mollusk (`program/benches/compute_units.md`,
regenerated by `make bench-program`): `Create` costs
1,924 + 332 × (255 − bump), because the PDA bump search pays for one
address derivation per candidate. About half of all wallets get bump 255 and
each lower bump is half as common, so `Create` costs 1,924 for 1 in 2
wallets, at most 2,588 for 7 in 8 and at most 3,916 for 99 in 100. `Update`
costs 592 and `Close` 596 (each including the PDA re-derivation and the
lock's SHA-256).

## Lifecycle and Q-day

```text
Create ──▶ Registered ──Update (unlock)──▶ Registered (new root, new lock)
               └──Close (unlock)──▶ (no account, rent refunded)

────────────── Q-day: halt, patch validators, restart ──────────────
  Registry state reverted to a snapshot at a slot chosen at the halt.
  ed25519 no longer trusted.
  Patched validators accept a PQ signature from any key in the registered root.
```

There is no feature gate, no on-chain cutoff and no timelock. Once attackers
can forge ed25519 signatures:

- **Registered wallets keep their roots.** `Update` and `Close` need the
  current unlock, which comes from the wallet seed or from a passphrase, and
  an attacker who recovers the signing scalar from the
  address gets neither. A wallet whose last change came before the attack
  has the same root in every later snapshot, so for it the choice of
  snapshot slot does not matter. Registering early protects a wallet whether
  or not that slot is guessed right.
- **Unregistered wallets are open.** `Create` needs only the wallet's
  signature, so an attacker can register its own root, with its own lock,
  for a wallet that has none. Only the rollback undoes that, so for these
  wallets the snapshot must predate the first forgery. Choosing that slot is
  a decision made at the halt, outside this program.
- **Changes during the attack are exposed.** An `Update` or `Close` reveals
  its unlock as soon as it is broadcast. An attacker who sees it before it
  lands (the leader, or any node it passes through) can use it with a forged
  signature to set its own root and lock first. The owner's transaction then
  fails with `WrongUnlock`, so the owner learns of it at once. Wallets should
  stop sending `Update` and `Close` once forgeries are suspected. Splitting
  `Update` into a commitment to `H(unlock ‖ new_root ‖ next_lock)` and a
  reveal a few slots later would close this, but commitments authorized by
  ed25519 alone can themselves be forged to replace or crowd out the
  owner's, so that needs its own design and is not in v1.
- Legitimate `Create`, `Update` and `Close` after the snapshot slot are
  discarded too. A wallet keeps the root and lock it had at the snapshot.
- After the restart, the patched validators no longer accept ed25519, so
  these instructions stop working on their own.

## After the restart (out of scope)

This repository covers registration only. For context, the validator patch
is expected to work as follows:

- **Spend.** A transaction carries
  `(wallet, key_set, scheme, key_index, pk, proof, pq_signature)` for any
  committed key. The runtime loads `registry(wallet)`, checks that it still
  accepts `scheme`, finds the key's leaf index from `key_set` (rejecting a
  key the key set does not list), rebuilds `tree_root` from the leaf and the
  proof, checks `H(tag(root) ‖ wallet ‖ key_set ‖ tree_root)` against the
  registered root, verifies the signature with `pk`, and treats `wallet` as
  a signer.
  That covers SOL, token accounts, stake and every other authority at once.
  No proof of possession is needed beforehand: inclusion in the root the
  owner committed already shows the key is theirs.
- **Spend size.** The PQ part alone is `key_set + 4 + 160 + pk + sig` bytes.
  With the default key set (10 bytes) that is at most 1,823 bytes for
  FN-DSA-R3-512, 3,906 for ML-DSA-44 and 8,062 for SLH-DSA-SHA2-128s. A
  legacy or v0 transaction holds 1,232 bytes, so none of them fits there. A
  v1 transaction, active on mainnet since epoch 1035, holds 4,096:
  FN-DSA-R3-512 fits with room to spare, ML-DSA-44 leaves 190 bytes for the
  rest of the transaction (its signatures, account keys and instructions),
  and SLH-DSA-SHA2-128s does not fit. Raising the limit further is a separate
  effort.
- **Wallets.** Only ed25519 wallets have registries: PDAs may not register,
  so a PDA stays under the program that derives it.
- **Root rotation** authorized by a PQ signature.
- **Fast PQ verification**, ideally as syscalls in
  [`solana-program/cryptography`](https://github.com/solana-program/cryptography).

## Requirements for other clients

A wallet or SDK that registers roots must:

1. Derive seeds and keys from the wallet's ed25519 seed exactly as in
   [Key derivation](#key-derivation). This is the default. Commit any other
   key only as an [imported key](#imported-keys), and only when the user
   asks for it explicitly.
2. Run the [known-answer tests](#known-answers) for every scheme it derives
   a key of.
3. [Self-check](#self-check) every key and register only the root built from
   that check, never a root received from elsewhere.
4. Derive every [update lock](#update-lock) from the wallet seed and a fresh
   random nonce, or, for a wallet without a readable seed, from a
   [passphrase](#passphrase-lock) the same way, never setting a lock it was
   handed, and rotate the lock if a transaction that revealed an unlock
   fails to land, treating the registry as unprotected until the rotation is
   finalized.
5. Keep the key file, or at least the key set if it is not the default. With
   imported keys, always keep the key file.
