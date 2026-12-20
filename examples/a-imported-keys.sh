#!/usr/bin/env bash
# Use case A: you already have PQ keys, and the tool cannot read your wallet
# seed (hardware wallet, remote signer, MPC).
#
#   examples/a-imported-keys.sh
#
# The keys are imported, the update lock comes from a passphrase, and the
# wallet signs in a separate step (`--sign-only`, then `--signer`), so the
# tool holds no secret of the wallet. Then it closes the registry the same way,
# opening the lock with the passphrase alone, with a durable nonce instead of
# a recent blockhash.
#
# DEMO ONLY: `solana-pq-keys new-key` stands in for the HSM that made the
# PQ key, and the `wallet_sign` example for the hardware wallet (it is not
# part of the released tool). The passphrase is a plain file; use seven
# random words instead.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

step "The wallet is known by its address only; a fee payer pays"
new_keypair wallet.json
new_keypair payer.json
WALLET="$(solana-keygen pubkey wallet.json)"
fund payer.json

step "The key holder makes an ML-DSA-44 key: mldsa44.pk, mldsa44.sig (and the secret, mldsa44.sk)"
run "$KEYGEN" new-key --scheme 0x0101 --out mldsa44 --self-check-signature
demo_passphrase passphrase.txt

REGISTER=(register --wallet-address "$WALLET" "${NET[@]}" --fee-payer payer.json
    --keys 0x0101=1 --import-key 0x0101:0:mldsa44.pk:mldsa44.sig
    --lock-passphrase passphrase.txt --key-file keys.json)

step "Step 1: sign what can be signed here, send nothing"
run "$CLI" "${REGISTER[@]}" --sign-only | tee sign-only.out
BLOCKHASH="$(field blockhash: sign-only.out)"
MESSAGE="$(field "message to sign (base64):" sign-only.out)"
NONCE="$(field lock-nonce: sign-only.out)"

step "Step 2: the wallet signs the message"
SIGNATURE="$("$EXAMPLES/wallet_sign" wallet.json "$MESSAGE")"
echo "$SIGNATURE"

step "Step 3: the same command with the blockhash, the nonce and the signature sends it"
run "$CLI" "${REGISTER[@]}" --blockhash "$BLOCKHASH" --lock-nonce "$NONCE" --signer "$WALLET=$SIGNATURE"

step "The registered root matches the key file"
run "$CLI" status "${NET[@]}" --key-file keys.json

step "A durable nonce account, so that the wallet may sign the close at any later time"
new_keypair nonce.json
run solana -u "$URL" create-nonce-account nonce.json 0.01 --keypair payer.json
NONCE_ACCOUNT="$(solana-keygen pubkey nonce.json)"

step "Close it: the passphrase and the lock nonce on chain open the lock, the wallet signs"
CLOSE=(close --wallet-address "$WALLET" "${NET[@]}" --fee-payer payer.json
    --lock-passphrase passphrase.txt --nonce "$NONCE_ACCOUNT")
run "$CLI" "${CLOSE[@]}" --sign-only | tee close-sign-only.out
SIGNATURE="$("$EXAMPLES/wallet_sign" wallet.json "$(field "message to sign (base64):" close-sign-only.out)")"
run "$CLI" "${CLOSE[@]}" --blockhash "$(field "blockhash:" close-sign-only.out)" --signer "$WALLET=$SIGNATURE"
run "$CLI" status "${NET[@]}" --wallet "$WALLET"
