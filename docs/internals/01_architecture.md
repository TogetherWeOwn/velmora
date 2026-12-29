# Architecture

Velmora has two parts in one Cargo workspace. The engine is a library that any
Usenet-backed product can share. The S3-compatible storage backend runs on it as
Cloudflare Workers.

Trust boundaries: callers reach only the S3 Worker, which checks their signature before anything else. The
catalogue and the R2 buckets are reached only through Worker bindings. Providers are untrusted: their replies
are parsed defensively and verified before an object counts as stored. The console sits behind Cloudflare
Access, and the telemetry collector is private.

## The engine

`crates/velmora` holds the engine only: protocol, codecs, parsers and transports.
That covers the NNTP client and transports (native rustls, Workers sockets), the
pinned/cancellable fetch policy, yEnc, the NZB parser, `velmora.media.v1` media
encryption, PAR2 and posting article assembly. Product-specific contracts stay in
the product: a consumer keeps its own modules in a shim crate that re-exports
this crate.

The code was extracted with its history from an earlier TogetherWeOwn codebase at `f7c9f6d`.
An `*-extract-f7c9f6d` tag points at the filtered history. It stays
reachable even though this repo merges by squash.

### Consumer pin policy

Consumers depend on velmora by git `rev`, never by branch or tag:

```toml
velmora = { git = "https://github.com/TogetherWeOwn/velmora", rev = "<full 40-char commit SHA on main>", default-features = false, features = ["native-tls"] }
```

- **Immutable.** Pin a full commit SHA that is on `main`. Branches move and tags can be
  re-pointed; a `rev` cannot.
- **Deliberate bumps.** Moving to a newer engine is a one-line PR in the consumer that
  changes the `rev` and refreshes its `Cargo.lock`. Each consumer's own CI gates the bump.
- **Reviewed source.** Consumers that run cargo-deny list exactly this repository in
  `[sources] allow-git`, nothing broader.

### Features and toolchains (`velmora`)

- `default = ["native-tls"]`: tokio + rustls transport (non-wasm).
- `worker-transport`: Workers `connect()` socket transport (wasm32).
- `worker-socks5-tls`: a Workers socket through a SOCKS5 proxy, with TLS to the provider
  made in the Worker (rustls, public roots). The S3 Worker builds with it and uses it
  only for a provider with `proxies`.
- `worker-pinned-tls`: opt-in, qualification-only peer-pinned Worker TLS. It implies no
  runtime activation or physical-close qualification. See
  [preservation and qualification boundaries](../transport-preservation.md).

The default native-TLS and no-default-feature core keep Rust 1.89 support. Worker
features need Rust 1.91, because the locked Worker SDK 0.8.7 needs that toolchain. The
`rust check (msrv)` CI job checks both. It selects them with `rustup override set`,
which outranks `rust-toolchain.toml`.

`rust-toolchain.toml` names the one release that CI, previews and the production deploy
build with. rustup uses it in every checkout, except where a `+release` argument, a
`RUSTUP_TOOLCHAIN` variable or a `rustup override` outranks it. Move to a new release in a
pull request that changes that line and fixes what the new Clippy finds.

`workflow-policy.test.cjs` decodes every workflow and local action and fails one that has:

- a `rustup` command other than the pinned install, or an install or `override set` of 1.89 or 1.91
- a `+release` argument to `cargo`, `rustc`, `rustdoc`, `rustfmt` or `clippy-driver` other than those two
- `RUSTUP_TOOLCHAIN`
- a `rust-toolchain` action

The loop over each package's `rust-version` may also use `$version`. The test does not read
scripts that a step runs from a file, other setup actions, container images or a
downloaded installer.

## Production

Each fact names the file it comes from. If you change that config, update the fact in
the same PR.

- **Hosting/runtime:** the S3 API is one Rust (workers-rs, wasm) Cloudflare Worker,
  `velmora-s3`. Its fetch handlers are placed in `aws:us-east-1`
  (`workers/s3-bridge/wrangler.toml`).
- **Catalogue database:** production uses PostgreSQL through two Hyperdrive pools,
  `CATALOG_PG_W` (write) and `CATALOG_PG_R` (read), with `CATALOG_BACKEND = "pg"`. It does
  not use D1. The host is PlanetScale PostgreSQL. Point-in-time restore is a PlanetScale
  branch restore (`workers/s3-bridge/ops/README.md`).
- **D1 is frozen/legacy:** the `CATALOG` D1 binding stays read-only. CI applies D1
  migrations only when the backend is a writable `d1`. The D1 migrations are hash-pinned
  to the Cutover C commit (`D1_FROZEN_*` in `.github/workflows/deploy-production.yml`). Rolling back to
  D1 (R0) is valid only before F7 starts. Once PostgreSQL has taken writes, a rollback
  follows R1b reconciliation in `workers/s3-bridge/ops/README.md`, never a plain D1
  restore.
- **D1 is the default/dev backend:** an unset `CATALOG_BACKEND` means D1, and `[env.dev]`
  sets none, so dev runs on D1 and D1 permits
  (`workers/s3-bridge/src/catalog_sql.rs`).
- **R2:** two ENAM buckets. `velmora-safety-enam` holds pinned copies and recovery
  records. `velmora-cache-enam` is the hot tier, capped at 100 GiB evictable
  (`HOT_CAP_BYTES`).
- **Queues:** 8 post queues, 4 verify queues and 1 aux queue, all dead-lettering to
  `velmora-dlq`, batch size 1.
- **Other bindings:** the PermitGate Durable Object (SQLite storage) issues permits in
  production (`PERMITS = "do"`). There is also a self service binding, Analytics Engine
  metrics (`velmora_requests`) and a 5-minute cron.
- **Where costs come from:**
  - Workers requests and CPU (limit 300 s per handler).
  - R2 storage and class A/B operations, Queues operations and Durable Object requests.
  - PlanetScale PostgreSQL (fixed plan) plus Hyperdrive.
  - Workers Logs and Traces ingested by the collector and Alerts.

  The benchmark models PostgreSQL transaction load as a share of plan capacity
  (`bench/prices.json`).
- **Observability:** native Logs and Traces are off on S3 and the console. S3 samples 5%
  of eligible responses (`TELEMETRY_SAMPLE_PERCENT`). The console records completed
  requests and S3 calls. Both go through the private `velmora-telemetry` collector
  (`workers/telemetry`), which has Logs and Traces on. Alerts uses its own Workers Logs
  and Traces.
- **Benchmark backend:** `bench/run-local.sh` selects the production catalogue backend.
  It cross-checks PostgreSQL runs against server statistics in a dedicated benchmark
  database (`bench/pg_stats.py`).
- **Alerts Worker catalogue:** `velmora-alerts` uses the S3 Worker's read-only
  PostgreSQL Hyperdrive pool (`CATALOG_PG_R`) for catalogue checks. Its own D1 binding
  stores alert state.
- **Not deployed:** `workers/pg-load` is a drill tool only.
- **Environments:** the top-level Wrangler config is production
  (`ENVIRONMENT = "prod"`). `[env.dev]` is local/dev, with `-dev` buckets and queues. A pull
  request with the `preview` label runs the isolated smoke
  (`workers/s3-bridge/tools/staging_smoke.py`): one Worker per attempt, removed again.
  Production deploys the CI-built bundle after a digest check, with no per-deploy staging
  smoke.

## Deploy path

A merge to `main` changes nothing in production. Start a deploy of the head of `main`
once its `Check` is green:

```sh
gh workflow run deploy-production.yml --ref main
```

Nothing else starts `.github/workflows/deploy-production.yml`. `.github/scripts/release-gate.sh`
stops the run before anything changes when `main` has moved on or its `Check` has not
passed. Start a new run then; a rerun keeps the old commit. There is no staging stage.
`deploy-build` packages the Worker with no secrets;
the `deploy` job (environment `production`, which admits only `main`) works in this
order:

1. Check the pending D1 migrations against production.
2. Check the downloaded modules against the build digest.
3. Deploy the private telemetry collector.
4. Deploy `velmora-s3` to production and smoke it; a failed smoke rolls back to the
   version before, but only while the new version is confirmed to serve alone.

`deploy-alerts` follows when the active alerts version differs from the checked-out
revision, then `deploy-console` promotes `apps/console`, and a `deploy / production`
commit status marks the commit. A merge during a deploy does
not stop it. One more run can wait, and a newer one replaces it.
A pull request labeled `preview` deploys isolated `*.workers.dev` Workers
(`.github/workflows/preview.yml`) and removes them in the same run.

To undo a deploy, merge a revert and deploy it. Migrations stay applied.

### Migrations

A migration only adds. One that drops or renames a table or column that the code still
uses, or adds a NOT NULL column without a default, breaks the version that serves. First
deploy code that no longer uses the name, then drop it. Replace a rename: add the new
name, move the code, then drop the old one.

**PostgreSQL** (`workers/s3-bridge/pg`): no deploy touches it. The `diff rules` job of CI
fails an unsafe pull request. Somebody applies the migrations by hand with
`workers/s3-bridge/ops/pg-migrate.sh`, which refuses a drop or a rename. It records each
applied file with its checksum, and `--pending` lists the others
([Adding migrations](../../workers/s3-bridge/pg/README.md#adding-migrations)).

**D1:** the deploy applies `velmora-catalog` (`workers/s3-bridge/migrations`) and
`velmora-alerts` (`workers/alerts/migrations`), and CI only warns about an unsafe one. Before a
deploy changes anything, `scripts/shared-check live-base` asks Cloudflare which commit each Worker
serves, also after a rollback by hand, and asks both databases which migrations they have. The
pending ones have to work with that code and with the new code. Don't apply one by hand: `main` can
be ahead of production, so it could break the Worker that serves.
The deploy applies `velmora-catalog` migrations only while D1 is writable, and refuses
any change to that folder while D1 is frozen. It applies those of `velmora-alerts` right before
the alerts Worker, and only while the version that it checked still serves.

A merged D1 migration that production does not have can still be changed or
taken out in a pull request. One that production has stays as it is.

When the check stops the deploy, nothing has changed. What to do depends on its message:

- **Not rollback-safe, or a `CREATE` that creates nothing:** change the migration or take
  it out, then deploy.
- **A version that no deploy marked:** a deploy uploads each version with its commit, as
  the variable `RELEASE_SHA` and as the version tag. An upload by hand has no such mark.
  Roll that Worker back to a version from a deploy, then start again. For `velmora-s3`,
  first run the check in
  [The permit pool guard](../../workers/s3-bridge/pg/README.md#before-a-deploy-and-a-rollback).
- **A file that had several versions on `main`:** the database records only names.
  Compare its schema and data with each version of the file (`git log -p -- FILE`), then
  add `--applied FILE=BLOB` to the step in a pull request, with the blob from
  `git rev-parse COMMIT:FILE`.
- **No answer from Cloudflare:** start a new run.
