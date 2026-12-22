#!/usr/bin/env bash
# Use case B: you have no PQ keys, and want to keep your wallet address.
#
#   examples/b-new-keys.sh
#
# The tool makes the PQ keys now, from fresh randomness and outside the
# wallet (`solana-pq-keys new-key`), and commits them as imported keys. The
# wallet is the one you already use: here a keypair file that the tool can
# read. The wallet's backup does not cover the new keys: keep their .sk files
# and the key file, where only you can read them. The ML-DSA-44 key also
# authorizes every later `update` and `close`: as the wallet seed does not
# derive it, the tool prints the message for its holder to sign, as the close
# below shows. `update` goes the same way, see c-keypair.sh and
# docs/USAGE.md, "After registering".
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
    --keys 0x0101 --import-key 0x0101:mldsa44.pk:mldsa44.sig --key-file keys.json

step "The registered root matches the key file (no secret needed)"
run "$CLI" status "${NET[@]}" --key-file keys.json

# Every run of one command names the same expiry, so that all build the same
# authorization.
CLOSE=(close --keypair wallet.json "${NET[@]}" --registered-key-file keys.json
    --authorization-expiry "$(slot_after 300)")

step "Close: the tool prints the authorization message for the ML-DSA-44 key"
run "$CLI" "${CLOSE[@]}" >close-auth.out 2>&1 || true
cat close-auth.out
below "authorization message (base64):" close-auth.out >auth.msg

step "Sign it with the ML-DSA-44 secret key"
run "$KEYGEN" sign --scheme 0x0101 --secret-key mldsa44.sk --message auth.msg >auth.sig
cat auth.sig

step "Close with the signature: the deposit goes back to the wallet, which pays"
run "$CLI" "${CLOSE[@]}" --authorization-signature auth.sig
run "$CLI" status "${NET[@]}" --wallet "$(solana-keygen pubkey wallet.json)"
