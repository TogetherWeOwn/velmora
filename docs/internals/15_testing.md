# Testing

## What to test

- **Proof is not a permanent test.** Every fix needs proof in the PR: a repro, a temporary test, or a slice run. Zero new tests is a valid outcome for a narrow fix.
- **Keep bar.** Commit a new test only when it catches a realistic regression that types, clippy and existing tests miss, and either callers would hit it or it guards data loss, fail-closed routing, S3 compatibility, catalogue migrations, recovery kits or crypto.
- **Leave out:** what types guarantee, trivial logic, mock-call mirrors, exotic edges with harmless outcomes, and dev tooling.
- **Extend before you add.** Add a row to an existing test before writing a new one; test at the lowest layer that fails on `main`.
- **No sleeps as synchronization.** Wait for the event itself, not for a fixed time. A sleep that stands in for latency is fine.

## Where tests run

- No test touches real Usenet. `crates/velmora-test-nntp` provides the synthetic server and the fixture corpus.
- Test vectors under `crates/velmora/testdata` and golden records under `crates/velmora-bridge/tests/golden` are byte-exact fixtures (`-text` in `.gitattributes`).
- The default native suite runs under cargo-nextest in CI, where `.config/nextest.toml` fails a hung test; doc tests run with `cargo test --doc`. Locally, `cargo test -p <crate>` is enough.
- The Node Workers use the Node test runner: `node --test` in `apps/console` and `workers/alerts`.
