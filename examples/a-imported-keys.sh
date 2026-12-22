#!/usr/bin/env bash
# Use case A: you already have PQ keys, and the tool cannot read your wallet
# seed (hardware wallet, remote signer, MPC).
#
#   examples/a-imported-keys.sh
#
# The keys are imported, and the wallet signs in a separate step
# (`--sign-only`, then `--signer`), so the tool holds no secret of the wallet.
#
# Then it closes the registry: the key holder signs the authorization with
# the ML-DSA-44 key, and the wallet signs the transaction and pays for it (a
# separate fee payer would not fit). `update` goes the same way, see
# c-keypair.sh and docs/USAGE.md, "After registering".
#
# DEMO ONLY: `solana-pq-keys new-key` stands in for the HSM that made the
# PQ key, and the `wallet_sign` example for the hardware wallet (it is not
# part of the released tool).

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

step "The wallet is known by its address only; a fee payer pays"
new_keypair wallet.json
new_keypair payer.json
WALLET="$(solana-keygen pubkey wallet.json)"
fund payer.json

step "The key holder makes an ML-DSA-44 key: mldsa44.pk, mldsa44.sig (and the secret, mldsa44.sk)"
run "$KEYGEN" new-key --scheme 0x0101 --out mldsa44 --self-check-signature

REGISTER=(register --wallet-address "$WALLET" "${NET[@]}" --fee-payer payer.json
    --keys 0x0101 --import-key 0x0101:mldsa44.pk:mldsa44.sig --key-file keys.json)

step "Step 1: sign what can be signed here, send nothing"
run "$CLI" "${REGISTER[@]}" --sign-only | tee sign-only.out
BLOCKHASH="$(field blockhash: sign-only.out)"
MESSAGE="$(field "message to sign (base64):" sign-only.out)"

step "Step 2: the wallet signs the message"
SIGNATURE="$("$EXAMPLES/wallet_sign" wallet.json "$MESSAGE")"
echo "$SIGNATURE"

step "Step 3: the same command with the blockhash and the signature sends it"
run "$CLI" "${REGISTER[@]}" --blockhash "$BLOCKHASH" --signer "$WALLET=$SIGNATURE"

step "The registered root matches the key file"
run "$CLI" status "${NET[@]}" --key-file keys.json

step "Close: the wallet pays, so it needs some SOL"
fund "$WALLET"
# Every run of one command names the same expiry, so that all build the same
# authorization.
CLOSE=(close --wallet-address "$WALLET" "${NET[@]}" --registered-key-file keys.json
    --authorization-expiry "$(slot_after 300)")

step "Close step 1: the tool prints the authorization message for the key holder"
run "$CLI" "${CLOSE[@]}" >close-auth.out 2>&1 || true
cat close-auth.out
below "authorization message (base64):" close-auth.out >auth.msg

step "Close step 2: the key holder signs it with the ML-DSA-44 key"
run "$KEYGEN" sign --scheme 0x0101 --secret-key mldsa44.sk --message auth.msg >auth.sig
cat auth.sig

step "Close step 3: sign what can be signed here, send nothing"
run "$CLI" "${CLOSE[@]}" --authorization-signature auth.sig --sign-only | tee close-sign-only.out

step "Close step 4: the wallet signs the transaction"
SIGNATURE="$("$EXAMPLES/wallet_sign" wallet.json "$(field "message to sign (base64):" close-sign-only.out)")"
echo "$SIGNATURE"

step "Close step 5: the same command with the blockhash and both signatures sends it"
run "$CLI" "${CLOSE[@]}" --authorization-signature auth.sig \
    --blockhash "$(field blockhash: close-sign-only.out)" --signer "$WALLET=$SIGNATURE"
run "$CLI" status "${NET[@]}" --wallet "$WALLET"
