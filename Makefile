# SPDX-License-Identifier: Apache-2.0
CARGO ?= cargo
CARGOFLAGS ?= --locked
PREFIX ?= /usr/local
TARGETDIR = $(or $(CARGO_TARGET_DIR),target)
# The relay runs in the sandbox, in any image: it is static.
MUSL = $(shell rustc -vV | sed -n 's/^host: \([^-]*\)-.*/\1-unknown-linux-musl/p')
# Where velarx, velarx-dir and velarx-monitor are, for the end to end tests.
VELARX_BINDIR ?= /usr/bin
HOST = $(shell rustc --print host-tuple)
# The targets of `make fuzz`, and the seconds of each.
FUZZ ?= push answer secret policy
FUZZ_TIME ?= 60

.PHONY: all build test test-e2e clippy fmt fmt-check audit check-docs check-dco check-spdx rustdoc-check fuzz velarx-main install help
all: build

build: ## velarx-agent and its relay (rustup target add MACHINE-unknown-linux-musl)
	$(CARGO) build --release $(CARGOFLAGS)
	$(CARGO) build --release $(CARGOFLAGS) -p velarx-agent-relay --target $(MUSL)
	cp $(TARGETDIR)/$(MUSL)/release/velarx-agent-relay $(TARGETDIR)/release/

test: ## the unit tests
	$(CARGO) test --workspace $(CARGOFLAGS)

test-e2e: build ## the end to end tests (bats, curl, python3, git; VELARX_BINDIR=DIR)
	VELARX_BINDIR=$(VELARX_BINDIR) AGENT_BINDIR=$(TARGETDIR)/release bats tests/e2e/agent.bats

clippy:
	$(CARGO) clippy --workspace --all-targets $(CARGOFLAGS) -- -D warnings

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all --check

audit: ## the licenses, the sources and the advisories (cargo-deny)
	$(CARGO) deny check

rustdoc-check: ## the documentation of the code; a broken link is an error
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --document-private-items $(CARGOFLAGS)

# (`-s none`: this is safe Rust, a panic is what there is to find.  A cargo-fuzz that
# was built for musl would build for that too)
fuzz: ## new inputs for what reads those of others (cargo-fuzz; FUZZ=push FUZZ_TIME=60)
	for t in $(FUZZ); do RUSTC_BOOTSTRAP=1 $(CARGO) fuzz run -s none --target $(HOST) $$t -- -max_total_time=$(FUZZ_TIME) || exit 1; done

check-docs: ## the documents name only files, headings and targets that are there
	tests/check-docs.py

check-dco: ## each commit after BASE is signed off
	tests/check-dco.sh $(BASE)

check-spdx: ## each file has its license line
	@files=$$(git grep -L 'SPDX-License-Identifier: Apache-2.0' -- . ':!LICENSE' ':!NOTICE' ':!Cargo.lock' ':!*.gitignore' ':!fuzz/Cargo.lock' ':!fuzz/corpus'); \
	[ $$? -le 1 ] && [ -z "$$files" ] || { echo "no license line: $$files" >&2; exit 1; }

velarx-main: ## use velarx's main instead of the commit in Cargo.toml
	sed -i 's/rev = "[0-9a-f]*"/branch = "main"/' Cargo.toml

install:
	install -D -m 0755 -t $(DESTDIR)$(PREFIX)/bin $(TARGETDIR)/release/velarx-agent $(TARGETDIR)/release/velarx-agent-relay
	install -D -m 0644 -t $(DESTDIR)$(PREFIX)/share/man/man1 man/velarx-agent.1

help:
	@sed -n 's/^\([a-z0-9-]*\):.*## /\1: /p' Makefile
