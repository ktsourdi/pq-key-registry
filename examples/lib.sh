# Shared setup of the examples in this directory; sourced, not run.
#
# Builds the program and the CLIs, starts a local validator with the program
# deployed, and leaves the shell in a fresh work dir with:
#   CLI, KEYGEN, EXAMPLES   the built binaries (on-chain, offline) and Rust examples
#   NET             `-u URL --program-id ID` for the CLI
#   step, run       print a heading, print and run a command
#   new_keypair F   make the keypair file F, readable by you only
#   fund F          airdrop 2 SOL to F, a keypair file or an address
#   field, below    read a value the CLI printed
#   slot_after N    the slot N slots after the current one
#
# Needs the Solana CLI 4.4 or later (`solana`, `solana-keygen`,
# `solana-test-validator`, `cargo build-sbf`) on PATH. Env:
#   RPC_PORT   validator RPC port (default 8899)
#   KEEP=1     leave the validator running afterwards
#   SKIP_BUILD=1   use the program and binaries already built
#
# Plain bash 3.2 (macOS) is enough: keep it free of newer features.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RPC_PORT="${RPC_PORT:-8899}"
URL="http://127.0.0.1:${RPC_PORT}"
PROGRAM_SO="$REPO/target/deploy/solana_pq_key_registry_program.so"
PROGRAM_KEYPAIR="$REPO/target/deploy/solana_pq_key_registry_program-keypair.json"
CLI="$REPO/target/release/solana-pq-key-registry"
KEYGEN="$REPO/target/release/solana-pq-keys"
EXAMPLES="$REPO/target/release/examples"
TMP_ROOT="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMP_ROOT%/}/pq-key-registry-example.XXXXXX")"
VALIDATOR_PID=""

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
# field LABEL FILE: the value after LABEL on the line of FILE that starts with it.
# LABEL is literal text without sed special characters (`|`, `*`, `\`, `[`).
field() {
    local value
    value="$(sed -n "s|^$1 *||p" "$2" | head -n 1)"
    [[ -n "$value" ]] || { echo "error: no '$1' line in $2" >&2; return 1; }
    printf '%s\n' "$value"
}
# below LABEL FILE: the line of FILE after the first one that ends with LABEL.
below() {
    local value
    value="$(awk -v l="$1" 'f { print; exit } substr($0, length($0) - length(l) + 1) == l { f = 1 }' "$2")"
    [[ -n "$value" ]] || { echo "error: nothing below '$1' in $2" >&2; return 1; }
    printf '%s\n' "$value"
}
# Prints the command to stderr, quoted so that it can be pasted into a shell,
# then runs it: `run CMD >FILE` writes only the output of CMD to FILE.
run() {
    local arg
    {
        printf '$'
        for arg in "$@"; do arg="${arg//"$CLI"/solana-pq-key-registry}"; printf ' %q' "${arg//"$KEYGEN"/solana-pq-keys}"; done
        printf '\n'
    } >&2
    "$@"
}

new_keypair() {
    run solana-keygen new --no-bip39-passphrase --silent --force -o "$1"
    chmod 600 "$1"
}

fund() {
    local address="$1"
    [[ -f "$1" ]] && address="$(solana-keygen pubkey "$1")"
    for _ in 1 2 3; do
        run solana -u "$URL" airdrop 2 "$address" && return 0
        sleep 2
    done
    echo "error: airdrop failed, see $WORK/validator.log" >&2
    return 1
}

slot_after() {
    echo $(( $(solana -u "$URL" slot) + $1 ))
}

cleanup() {
    if [[ -n "$VALIDATOR_PID" && -z "${KEEP:-}" ]]; then
        kill "$VALIDATOR_PID" 2>/dev/null || true
        wait "$VALIDATOR_PID" 2>/dev/null || true
    fi
    echo
    if [[ -z "${KEEP:-}" ]]; then
        rm -rf "$WORK"
    else
        echo "work dir (key files, validator log): $WORK"
        echo "it holds secret keys in the clear (demo only): delete it when done"
    fi
    if [[ -n "$VALIDATOR_PID" && -n "${KEEP:-}" ]]; then
        echo "validator still running (pid $VALIDATOR_PID): kill $VALIDATOR_PID to stop it"
        echo "use it with: -u $URL --program-id $PROGRAM_ID"
    fi
}
trap cleanup EXIT

for tool in cargo solana solana-keygen solana-test-validator cargo-build-sbf; do
    command -v "$tool" >/dev/null || { echo "error: $tool not found on PATH" >&2; exit 1; }
done
SOLANA_VERSION="$(solana --version | awk '{print $2}')"
if [[ "$(printf '%s\n4.4.0\n' "$SOLANA_VERSION" | sort -V | head -n 1)" != "4.4.0" ]]; then
    echo "error: Solana CLI $SOLANA_VERSION found, 4.4 or later is needed" >&2
    exit 1
fi
if solana -u "$URL" cluster-version >/dev/null 2>&1; then
    echo "error: something is already serving RPC on port $RPC_PORT; stop it or set RPC_PORT" >&2
    exit 1
fi

if [[ -z "${SKIP_BUILD:-}" ]]; then
    step "Build the program and the CLI (a few minutes the first time)"
    run cargo build-sbf --manifest-path "$REPO/program/Cargo.toml"
    run cargo build --release --manifest-path "$REPO/Cargo.toml" -p solana-pq-key-registry -p solana-pq-keys --bins --examples
fi
PROGRAM_ID="$(solana-keygen pubkey "$PROGRAM_KEYPAIR")"

step "Start a local validator with the registry program"
solana-test-validator --reset --quiet \
    --ledger "$WORK/ledger" --rpc-port "$RPC_PORT" \
    --bpf-program "$PROGRAM_ID" "$PROGRAM_SO" \
    >"$WORK/validator.log" 2>&1 &
VALIDATOR_PID=$!
for _ in $(seq 1 120); do
    solana -u "$URL" cluster-version >/dev/null 2>&1 && break
    kill -0 "$VALIDATOR_PID" 2>/dev/null || { echo "error: validator exited, see $WORK/validator.log" >&2; exit 1; }
    sleep 1
done
solana -u "$URL" cluster-version >/dev/null || { echo "error: validator did not start" >&2; exit 1; }
echo "validator up at $URL, program ID $PROGRAM_ID"

NET=(-u "$URL" --program-id "$PROGRAM_ID")
# Everything below runs in the work dir, so file names stay short.
cd "$WORK"
