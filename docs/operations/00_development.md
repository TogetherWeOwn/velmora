# Development

## First checkout

```sh
git clone https://github.com/TogetherWeOwn/velmora
cd velmora
make setup          # cargo fetch --locked, and the Git hooks unless you already use a hook folder
make check-changed  # comment length, fmt, then clippy and tests of each package you changed
make check          # the whole workspace: fmt, clippy, cargo check, tests, cargo-deny
```

Tools:

- rustup. `rust-toolchain.toml` gives it the Rust release, rustfmt, clippy and the `wasm32-unknown-unknown` target. If `rustup show active-toolchain` names another reason than that file, run `unset RUSTUP_TOOLCHAIN` and `rustup override unset`, because both outrank it.
- Rust 1.89 and 1.91 for the MSRV checks.
- Node 24 for the Workers' own tests and Wrangler.
- Python 3.11 or newer for the commit hook, deploy and tool tests. The workflow tests in `.github/scripts` also need PyYAML.
- Docker when your branch changes PostgreSQL migrations in `workers/s3-bridge/pg`. The commit hook checks the branch, including staged changes, in a disposable PostgreSQL 18.6 container.
- Optionally cargo-deny 0.20.2 (CI pins that version).

### Push hook problems

`.githooks/pre-push` checks comment length and then runs Git LFS if it is installed.

- **The push is refused for a comment in a file you did not change.** Your `origin/main` is out of date. Run `git fetch origin` and push again.
- **`git pull` says `.githooks/pre-push` would be overwritten.** Git LFS put its own hook there. Run `mv .githooks/pre-push "$(git rev-parse --git-common-dir)/pre-push.old"` and pull again. The tracked hook replaces the Git LFS one. If you had added your own lines, keep them in a hook folder of your own, set `core.hooksPath` to it, and call `.githooks/pre-push` and then `git lfs pre-push` from its `pre-push`. Give both the same arguments and standard input.
- **The push is refused because the hook cannot rule out Git LFS files.** `git-lfs` is not installed. The hook skips only history that the remote's old versions of the pushed branches contain. A new branch pushed alone is searched in full, so it can be refused for LFS files that the remote already has. Install `git-lfs` and push again.
- **You want to push to a new repository.** Add it under a new remote name. If you change the URL of an existing remote, Git LFS 3.4.1 can skip the file content, and the push still succeeds.
- **`git lfs install` says `Hook already exists: pre-push`.** This is expected. Do not use `--force`, which overwrites the tracked hook.

Run the bridge tests against PostgreSQL 18:

```sh
make test-postgres
make test-postgres TEST_ARGS='--test sql_objects'  # one test file
```

The target needs Docker on Linux. It starts a `postgres:18` container on a free loopback
port and removes the container when the run passes, fails, or is interrupted. `kill -9`
skips that step. `docker ps -a --filter name=velmora-test-postgres` lists a leftover.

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

`.github/workflows/ci.yml` (production deploys from `.github/workflows/deploy-production.yml` when a maintainer [starts it](../internals/01_architecture.md#deploy-path)):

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
4. On pull requests, `diff rules` fails a PostgreSQL migration that is not rollback-safe (expand/contract) and a new comment block longer than 4 lines. For a D1 migration it only warns, and [the deploy](../internals/01_architecture.md#migrations) stops.
5. `Check` passes only when every job reported the result its area calls for.
