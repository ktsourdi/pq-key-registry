#!/usr/bin/env bash
# Use case B: you have no PQ keys, and want to keep your wallet address.
#
#   examples/b-new-keys.sh
#
# The tool makes the PQ keys now, from fresh randomness and outside the
# wallet (`solana-pq-keys new-key`), and commits them as imported keys. The
# wallet is the one you already use: here a keypair file that the tool can
# read, so the update lock comes from its seed. The wallet's backup does not
# cover the new keys: keep their .sk files and the key file, where only you
# can read them.
#
# DEMO ONLY: wallet.json stands in for your existing wallet.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

step "Your existing wallet, with some SOL"
new_keypair wallet.json
fund wallet.json

step "Make an ML-DSA-44 key: mldsa44.pk, mldsa44.sig (and the secret, mldsa44.sk)"
run "$KEYGEN" new-key --scheme 0x0101 --out mldsa44 --self-check-signature

step "Register it for the wallet's address"
run "$CLI" register --keypair wallet.json "${NET[@]}" \
    --keys 0x0101=1 --import-key 0x0101:0:mldsa44.pk:mldsa44.sig --key-file keys.json

step "The registered root matches the key file (no secret needed)"
run "$CLI" status "${NET[@]}" --key-file keys.json

step "Close the registry with the wallet and get the deposit back"
run "$CLI" close --keypair wallet.json "${NET[@]}"
run "$CLI" status "${NET[@]}" --wallet "$(solana-keygen pubkey wallet.json)"
