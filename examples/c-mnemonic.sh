#!/usr/bin/env bash
# Use case C: the wallet's seed is at hand, for example a mnemonic you hold.
# For a keypair file see c-keypair.sh. For a hardware wallet use case A
# instead: do not type its recovery phrase into the tool.
#
#   examples/c-mnemonic.sh
#
# Everything derives from the wallet, so the wallet backup is the only
# backup. `register` self-checks the keys, creates the registry PDA
# [b"registry", wallet] and stores the root, taking a refundable deposit.
# `status` reads the PDA, so anyone can check it with the key file, which
# holds public keys only.
#
# Then it closes the registry, authorized by the ML-DSA-44 key that the
# wallet derives. The wallet pays: a separate fee payer would not fit.
# `update` is shown in c-keypair.sh; see docs/USAGE.md, "After registering".
#
# DEMO ONLY: the mnemonic below is a public BIP39 test vector: never use it
# for a real wallet. The CLI reads it from a file that only you can read (or
# asks for it with `--mnemonic ASK`), never from an argument.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

step "Write the mnemonic to a file only you can read"
printf '$ echo "<mnemonic>" > wallet.mnemonic\n'
echo "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" > wallet.mnemonic
chmod 600 wallet.mnemonic

step "Fund a fee payer, so that the wallet needs no SOL"
new_keypair payer.json
fund payer.json
SIGN=(--mnemonic wallet.mnemonic --fee-payer payer.json)

step "Register the default key set"
run "$CLI" register "${SIGN[@]}" "${NET[@]}" --key-file keys-v1.json
run "$CLI" status "${NET[@]}" --key-file keys-v1.json

step "Store the seeds of the derived keys (add --secret-format secret-key for secret keys)"
run "$KEYGEN" root --mnemonic wallet.mnemonic --secret-dir pq-secrets --secret-format seed
run ls pq-secrets

step "Close: the wallet pays, so it needs some SOL"
run "$KEYGEN" check-key-file keys-v1.json | tee key-file.out
WALLET="$(field wallet: key-file.out)"
fund "$WALLET"

step "Close the registry: the deposit goes back to the wallet"
run "$CLI" close --mnemonic wallet.mnemonic "${NET[@]}" --registered-key-file keys-v1.json
run "$CLI" status "${NET[@]}" --wallet "$WALLET"
