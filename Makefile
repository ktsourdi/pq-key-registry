# Targets invoked by the reusable workflow in solana-program/actions. Package
# names are the directory paths with "-" for "/": interface, program,
# clients-keys, clients-registry-cli, clients-cli-common, clients-keys-cli.

# This is a bit tricky -- findstring returns the found string, so we're looking
# for "directory-", returning that, and replacing "-" with "/" to change the
# first "-" to a "/". But if it isn't found, we replace "" with "", which works
# in the case where there is no subdirectory.
pattern-dir = $(firstword $(subst -, ,$1))
find-pattern-dir = $(findstring $(call pattern-dir,$1)-,$1)
make-path = $(subst $(call find-pattern-dir,$1),$(subst -,/,$(call find-pattern-dir,$1)),$1)

RUST_TOOLCHAIN_NIGHTLY = $(shell toml get ./Cargo.toml workspace.metadata.toolchains.nightly)
SOLANA_CLI_VERSION = $(shell toml get ./Cargo.toml workspace.metadata.cli.solana)

nightly = +${RUST_TOOLCHAIN_NIGHTLY}

rust-toolchain-nightly:
	@echo ${RUST_TOOLCHAIN_NIGHTLY}

solana-cli-version:
	@echo ${SOLANA_CLI_VERSION}

audit:
	cargo audit $(ARGS)

spellcheck:
	cargo spellcheck --code 1 $(ARGS)

format-check-%:
	cargo $(nightly) fmt --check --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

clippy-%:
	cargo $(nightly) clippy --manifest-path $(call make-path,$*)/Cargo.toml \
		--all-targets \
		--all-features \
		--release \
		-- \
		--deny=warnings \
		--deny=clippy::default_trait_access \
		--deny=clippy::arithmetic_side_effects \
		--deny=clippy::manual_let_else \
		--deny=clippy::used_underscore_binding $(ARGS)

build-doc-%:
	RUSTDOCFLAGS="-D warnings" cargo $(nightly) doc --no-deps --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

powerset-%:
	cargo $(nightly) hack check --feature-powerset --all-targets --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

build-sbf-%:
	cargo build-sbf --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

test-%:
	cargo test --release --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

# Writes <package>/benches/compute_units.md when compute units change. Needs
# the program built with `make build-sbf-program` first.
bench-%:
	cargo bench --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

# The program tests also load a test program that calls the registry through CPI.
build-sbf-program:
	cargo build-sbf --manifest-path program/Cargo.toml $(ARGS)
	cargo build-sbf --manifest-path program/tests/fixtures/cpi-caller/Cargo.toml $(ARGS)

# The CLI tests start `solana-test-validator` with the program that
# `build-sbf-program` builds (CI restores it from the build job), then the
# known-answer tests, run through the offline binary.
test-clients-registry-cli:
	cargo test --release --manifest-path clients/registry-cli/Cargo.toml $(ARGS)
	cargo run --release -p solana-pq-keys -- kat
	$(MAKE) examples ARGS=

# An example script of examples/, run on a local validator: `make example-a-imported-keys`.
# Needs the Solana CLI (solana-test-validator, cargo build-sbf) on PATH. `test-clients-registry-cli`
# runs all of them, so CI does.
example-%:
	examples/$*.sh $(ARGS)

examples: example-a-imported-keys example-b-new-keys example-c-keypair example-c-mnemonic

# Fails if docs/CLI.md is not what scripts/gen-cli-docs.sh generates.
check-cli-docs:
	scripts/gen-cli-docs.sh
	git diff --exit-code docs/CLI.md
