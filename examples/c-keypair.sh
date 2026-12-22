#!/usr/bin/env bash
# Use case C: the wallet's seed is at hand, here a keypair file (for example
# the one of `solana-keygen new`). For a mnemonic see c-mnemonic.sh; for a
# hardware wallet use case A instead.
#
#   examples/c-keypair.sh
#
# Everything derives from the wallet, so the wallet backup is the only
# backup. It walks the registry account through its lifecycle:
#
#   (no account) ──register──▶ Registered(root v1) ──update──▶ Registered(root v2)
#        ▲                                                            │
#        └──────────────────────────close─────────────────────────────┘
#
# `register` self-checks the keys, creates the registry PDA
# [b"registry", wallet] and stores the root, taking a refundable deposit.
# `status` reads the PDA, so anyone can check it with the key file, which
# holds public keys only.
#
# `update` replaces the root and `close` deletes the registry, each
# authorized by the ML-DSA-44 key of the registered root, which the wallet
# derives. Their transactions take nearly all of the 4,096 bytes of a v1
# transaction, so the wallet pays their fees: a separate fee payer would not
# fit. See docs/USAGE.md, "After registering".
#
# DEMO ONLY: wallet.json stands in for your existing wallet.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

step "Your existing wallet: a keypair file only you can read"
new_keypair wallet.json

step "Fund a fee payer, so that the wallet needs no SOL"
new_keypair payer.json
fund payer.json
SIGN=(--keypair wallet.json --fee-payer payer.json)

step "Register the default key set"
run "$CLI" register "${SIGN[@]}" "${NET[@]}" --key-file keys-v1.json
run "$CLI" status "${NET[@]}" --key-file keys-v1.json

step "Store the seeds of the derived keys (add --secret-format secret-key for secret keys)"
run "$KEYGEN" root --keypair wallet.json --secret-dir pq-secrets --secret-format seed
run ls pq-secrets

step "Update to an ML-DSA-44 and an FN-DSA-R3-512 key; the wallet pays"
fund wallet.json
run "$CLI" update --keypair wallet.json "${NET[@]}" --keys 0x0101,0x0201 --key-file keys-v2.json
run "$CLI" status "${NET[@]}" --key-file keys-v2.json

step "Close the registry: the deposit goes back to the wallet"
run "$CLI" close --keypair wallet.json "${NET[@]}" --registered-key-file keys-v2.json
run "$CLI" status "${NET[@]}" --wallet "$(solana-keygen pubkey wallet.json)"
