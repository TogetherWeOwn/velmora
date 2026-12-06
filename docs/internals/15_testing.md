# Testing

## What to test

TODO(owner): the keep bar for new tests, and what is not worth testing.

## Where tests run

- No test touches real Usenet. `crates/velmora-test-nntp` provides the synthetic server and the fixture corpus.
- Test vectors under `crates/velmora/testdata` and golden records under `crates/velmora-bridge/tests/golden` are byte-exact fixtures (`-text` in `.gitattributes`).
- The native suites run under cargo-nextest in CI; doc tests run with `cargo test --doc`. Locally, `cargo test -p <crate>` is enough.
- The Node Workers use the Node test runner: `node --test` in `apps/console` and `workers/alerts`.
