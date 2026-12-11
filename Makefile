# susu CLI developer commands. Run `make help`.

SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@awk 'BEGIN{FS=":.*## "} /^[a-zA-Z0-9_-]+:.*## /{printf "  \033[1m%-16s\033[0m %s\n",$$1,$$2}' $(MAKEFILE_LIST)

# ---- quality ----------------------------------------------------------------

.PHONY: fmt
fmt: ## Format Rust code with rustfmt
	cargo fmt --all

.PHONY: fmt-check
fmt-check: ## Fail if Rust code is not rustfmt-clean
	cargo fmt --all -- --check

.PHONY: lint
lint: ## Run Clippy across all targets and features, denying all warnings
	cargo clippy --all-targets --all-features -- -D warnings

.PHONY: doc
doc: ## Build rustdoc and fail on any doc warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items

# ---- tests & coverage -------------------------------------------------------

.PHONY: test
test: ## Run all unit, integration, and doc tests
	cargo test --all-targets --all-features
	cargo test --doc

.PHONY: coverage
coverage: ## Run tests and enforce 100% line, function, and region coverage
	./scripts/coverage.sh

.PHONY: coverage-html
coverage-html: ## Generate HTML coverage report in target/coverage/html
	./scripts/coverage.sh --html

# ---- supply chain & advisories ----------------------------------------------

.PHONY: audit
audit: ## Audit Cargo.lock for vulnerabilities, unmaintained, unsound, and yanked crates
	cargo audit --deny warnings

.PHONY: deny
deny: ## Run cargo-deny (advisories, licenses, bans, sources) if installed
	cargo deny check

# ---- aggregate --------------------------------------------------------------

.PHONY: check
check: fmt-check lint doc test coverage ## Fast pre-commit gate (fmt, clippy, doc, tests, 100% coverage)

.PHONY: ci
ci: check audit ## Full local equivalent of CI

.PHONY: build
build: ## Build release binary
	cargo build --release --locked

.PHONY: install
install: ## Install release binary to ~/.cargo/bin
	cargo install --path . --locked

# Where `install-local` puts the binary: $CARGO_INSTALL_ROOT/bin, else $CARGO_HOME/bin,
# else ~/.cargo/bin (the same places `cargo install` uses).
LOCAL_BIN_DIR ?= $(if $(CARGO_INSTALL_ROOT),$(CARGO_INSTALL_ROOT)/bin,$(if $(CARGO_HOME),$(CARGO_HOME)/bin,$(HOME)/.cargo/bin))

.PHONY: install-local
install-local: ## Build with approval origin http://localhost:3000 and install it as susu_local
	SUSU_APPROVE_ORIGIN=http://localhost:3000 cargo build --release --locked --target-dir target/local
	install -d "$(LOCAL_BIN_DIR)"
	install -m 0755 target/local/release/susu "$(LOCAL_BIN_DIR)/susu_local"
	@echo "installed $(LOCAL_BIN_DIR)/susu_local (approval origin http://localhost:3000)"

.PHONY: clean
clean: ## Remove build and coverage artifacts
	cargo clean
