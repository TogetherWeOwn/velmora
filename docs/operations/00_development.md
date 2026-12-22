# Development

## First checkout

```sh
git clone https://github.com/TogetherWeOwn/velmora
cd velmora
make setup          # cargo fetch --locked, and the pre-commit hook
make check-changed  # comment length, fmt, then clippy and tests of each package you changed
make check          # the whole workspace: fmt, clippy, cargo check, tests, cargo-deny
```

Tools:

- Rust stable with rustfmt and clippy.
- The `wasm32-unknown-unknown` target for the Worker crates.
- Rust 1.89 and 1.91 for the MSRV checks.
- Node 24 for the Workers' own tests and Wrangler.
- Python 3 for the deploy and tool tests.
- Optionally cargo-deny 0.20.2 (CI pins that version).

The bridge PostgreSQL tests need PostgreSQL 18 with a `velmora_test` database, as CI runs them:

```sh
docker run --rm -d -p 127.0.0.1:55432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=velmora_test postgres:18
VELMORA_TEST_PG_URL='postgresql://postgres@127.0.0.1:55432/velmora_test?sslmode=disable' \
  cargo test --locked -p velmora-bridge --features testkit-pg,pg-test-record --tests
```

Pick another port if 55432 is taken, and stop the container when you are done.

## Run the S3 Worker locally

1. Copy `workers/s3-bridge/.dev.vars.example` to `workers/s3-bridge/.dev.vars` and fill it
   with throwaway values.
2. Run `npm ci --ignore-scripts` in `workers/s3-bridge`.
3. Run `npx wrangler dev --env dev --local`. `[build]` runs `bundle.sh`. Dev runs on D1.

The end-to-end slice CI runs does the same against the synthetic NNTP server:

```sh
cargo build --locked -p velmora-test-nntp --bin fakesrv
cd workers/s3-bridge && npm ci --ignore-scripts --no-audit --no-fund
FAKESRV_BIN="$PWD/../../target/debug/fakesrv" bash e2e/slice.sh http://127.0.0.1:8787
```

## What CI runs

`.github/workflows/ci.yml` (production deploys from `.github/workflows/deploy-production.yml` on every push to `main`):

1. The `gitleaks` job scans the full history and maps changed paths to areas.
2. Per area, it runs:
   - `cargo fmt` and clippy with `-D warnings`.
   - The native suite with and without default features, under nextest.
   - wasm32 checks for the scalar, Worker transport, pinned-TLS and simd128 builds.
   - The 1.89 and 1.91 MSRV checks.
   - `cargo-deny` against `deny.toml`.
   - The bridge PostgreSQL suites.
   - The Worker build and size check.
   - The console and alerts Node tests.
3. Both Worker end-to-end legs run on `main` and on manual dispatch.
4. On pull requests, `diff rules` fails a migration that is not rollback-safe (expand/contract) and a new comment block longer than 4 lines.
5. `Check` passes only when every job reported the result its area calls for.
