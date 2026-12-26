SHELL := bash
.DEFAULT_GOAL := check-changed
TEST_ARGS ?=

export RUSTC_WRAPPER ?= $(shell command -v sccache 2>/dev/null)

.PHONY: setup fmt fmt-check lint typecheck test test-postgres deny build check check-changed staged python-check

setup:
	cargo fetch --locked
	git config --get core.hooksPath >/dev/null || git config core.hooksPath .githooks

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

lint:
	cargo clippy --workspace --all-targets --locked -- -D warnings

typecheck:
	cargo check --workspace --all-targets --locked

test:
	cargo test --workspace --locked $(TEST_ARGS)

test-postgres:
	bash scripts/test-postgres.sh $(TEST_ARGS)

deny:
	cargo deny check

build:
	cargo build --workspace --release --locked

check: fmt-check lint typecheck test deny

check-changed:
	bash scripts/check-changed.sh

staged:
	bash scripts/check-changed.sh --staged

python-check:
	bash scripts/lint-python.sh
