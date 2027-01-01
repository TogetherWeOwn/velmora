# Testing

## What to test

"Assert what the code's users can observe, so that the test fails when that behavior breaks and keeps passing when only the internals change." ([pstack](https://github.com/backnotprop/pstack/blob/main/skills/principle-test-behavior-not-implementation/SKILL.md))

## Where tests run

- No test touches real Usenet. `crates/velmora-test-nntp` provides the synthetic server and the fixture corpus.
- Test vectors under `crates/velmora/testdata` and golden records under `crates/velmora-bridge/tests/golden` are byte-exact fixtures (`-text` in `.gitattributes`).
- The default native suite runs under cargo-nextest in CI, where `.config/nextest.toml` fails a hung test; doc tests run with `cargo test --doc`. Locally, `cargo test -p <crate>` is enough.
- The Node Workers use the Node test runner: `node --test` in `apps/console` and `workers/alerts`.
