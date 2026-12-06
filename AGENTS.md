# Velmora

Velmora is the shared Usenet data-plane engine and the Kofra storage backend built on it. It is one Cargo workspace (`crates/*`, `workers/s3-bridge`, `workers/pg-load`) beside Node Workers (`apps/console`, `workers/alerts`, `workers/telemetry`). Consumers pin the engine by git `rev`, and every push to `main` deploys the S3 and alerts Workers to production.

## What makes Velmora special?

- TODO(owner): the project's ranked priorities, for example reliability first.

## A note from TODO(owner): owner first name

I like ambitious ideas, simple systems, and software that feels obvious. Do not preserve complexity just because it already exists. Do not introduce machinery because it looks architecturally impressive. Understand the real constraint, then fight for the smallest model that makes the correct behavior unsurprising.

Channel both "measure twice, cut once" and "yagni". Fight scope creep. Try to honor the dev's intent in both a minimal and realistic fashion.

The rest of this document is meant to help you navigate the codebase and make changes effectively. Think of these instructions less as "hard rules", more as "good defaults". The developer's preferences should be able to override anything here.

TODO(owner): how the owner wants agents to work in this repo.

## Terminology

TODO(owner): how to refer to people (users, operators, maintainers).
- Domain terms (TODO(owner): domain terms): [00_glossary.md](docs/internals/00_glossary.md).

## The ways to hurt yourself

1. **Killing by pattern.** Never `pkill -f`, `pgrep | kill`, or `kill` a PID you found by matching a name, path, or worktree string. Your own agent process has this worktree's path in its argv, and this machine runs several other dev servers at once. Kill only a PID you captured at spawn, or the owner of your port from `ss -H -ltnp` after confirming `/proc/<pid>/cwd` is your worktree.
1. **Treating D1 as production.** Production's catalogue is PostgreSQL through Hyperdrive. D1 is frozen and is only the dev default. Do not optimize D1 paths. Never restore D1 as a rollback once PostgreSQL has taken writes: follow R1b in [workers/s3-bridge/ops/README.md](workers/s3-bridge/ops/README.md). [Architecture](docs/internals/01_architecture.md#production) lists the production facts.
1. **Editing the deploy jobs as plain YAML.** Every push to `main` deploys to production from `.github/workflows/ci.yml`. `workers/s3-bridge/tools/test_deploy_config.py` and `test_deploy_d1_guard.py` parse its deploy steps, and `.github/scripts/check-deploy-dependencies.py` requires `!cancelled() &&` on `deploy` and `deploy-alerts`. Run all three after you change `ci.yml`. Keep the `changes` job's name `gitleaks`: `console-deploy.yml` looks for that job name.

## Hit every surface

The most common defect in this repo is a change that works on the path you tested and is missing everywhere else. Before calling user-facing work done, walk this list and say which entries applied:

- TODO(owner): every place a change must also land (docs, schema, clients).
- **Docs.** Check whether the change makes existing guidance inaccurate. Follow [Documentation](#documentation).

## Dev servers and test data

See [00_development.md](docs/operations/00_development.md) for setup, ports, and seeding. Agent-specific rules:

- TODO(owner): agent-specific dev rules, for example ports to avoid.
- **Process lifecycle:** Start dev servers, and builds from your own shell so they exit with your session—never detach with `systemd-run`, `nohup`, `setsid`, or `tmux` unless asked. Stop background tasks with your harness's own stop.
- TODO(owner): more agent-specific dev rules.
- **Extra checkouts:** Put `git worktree add` next to this worktree, not in `/tmp`, and remove it when done.

## Verifying

- Before you push, run `cargo fmt --check`, `cargo clippy -p <crate> --all-targets -- -D warnings`, and `cargo test -p <crate>` for each crate you touched. **Do not run workspace-wide checks** (`cargo clippy --workspace`, `cargo test --workspace`) unless asked—CI owns the full suite.
- Iterate with `cargo test -p <crate> <name>` for one test and `cargo check -p <crate>` for the type check.
- Proof of a fix is not automatically a permanent test: commit a new test only when it clears the keep bar in [15_testing.md](docs/internals/15_testing.md) (zero new tests is valid, and almost never add a new standalone test file for a single bug fix). Follow [15_testing.md](docs/internals/15_testing.md).
- Give user-visible user-facing changes one integrated pass in a real client: `test-app` (primary agent only; subagents do not launch dev servers). Inspect the rendered result and walk the flow as a user using the feature—checking layout, visual hierarchy, and ergonomics—and fix anything rough until you are satisfied before handing back. TODO(owner): how to inspect the result and what to report.

## Pull requests

- Never make a PR unless the developer explicitly asks you to do so.
- Conventional commit titles, plain language: `fix(core): short plain description`.
- Body: the problem in a sentence or two, then how you fixed it. In Verification, list your proof (including ephemeral repro output or captures); `Tests kept: none` is normal when a fix does not clear the keep bar. End with the model and harness that did the work.
- UI changes need before/after images; motion or timing needs a short video. Upload PR evidence to GitHub—never commit PR-only screenshots or assets.
- One request is one PR. Split only when asked. Outside contributions follow [CONTRIBUTING.md](CONTRIBUTING.md#one-problem).
- When babysitting: watch the PR with your forge tooling and end your turn. Do not poll or sleep. Verify each bot finding against the source, fix real ones, dismiss false positives with a written reason. Stay quiet when nothing is new; stop when bots are green on the latest commit.

## Documentation

Most code changes do not need an internal documentation change. Agents can read the code.

- `docs/internals/` is for architectural decisions and their reasons, constraints that span components, and implementation traps that are hard to discover from the source. Before adding a paragraph, ask what a maintainer would get wrong without it. If reading the relevant code answers the question, leave it out.
- Do not document every feature, enumerate fields, methods, constants, timeouts, or migration numbers, narrate control flow, maintain file catalogs, or append PR summaries. Anything that can drift will drift; types, tests, and code already record the implementation. The glossary defines shared vocabulary; it is not a feature index.
- A local reason the code can't show goes in a short nearby code comment. Use an internal doc when the reasoning crosses boundaries or needs context the code cannot carry well. Link to the relevant source instead of copying it.
- When a documented decision or constraint changes, rewrite or remove the affected text. Do not append another account of the new behavior. A new internal page needs a distinct, durable reason to exist.
- `docs/user/` helps users accomplish tasks in the shipped product's voice, without implementation details or contributor tooling. Focus on what a feature does, how to start, and anything unintuitive—not descriptions of buttons, layouts, or UI tweaks.
- `docs/operations/` holds maintainer setup, release, and debugging runbooks. Keep end-user server instructions in `docs/user/`.

## Plans and work artifacts

- Do not commit implementation plans, research notes, or agent scratch files (keep temporary material outside the worktree).
- Track active maintainer work in its GitHub issue or project item; external proposals belong in Ideas discussions. A merged PR is the implementation record.

## Where code lives

- `crates/velmora`: the shared Usenet engine (NNTP client, yEnc, NZB, `velmora.media.v1` encryption, PAR2), native and wasm32. Read [Architecture](docs/internals/01_architecture.md#the-engine) first.
- `crates/velmora-bridge`, `crates/velmora-s3-proto`: the runtime-agnostic core of the S3 bridge (handlers, catalogue, posting outbox and verification) and the pure S3 protocol layer (SigV4, wire, upload validation).
- `crates/velmora-kit`, `crates/velmora-recover`: recovery-kit indexes and the opt-in standalone recovery CLI. The kit format is [docs/KIT-FORMAT.md](docs/KIT-FORMAT.md).
- `crates/velmora-test-nntp`: the synthetic NNTP server (`fakesrv`) and fixture corpus, so no test touches real Usenet.
- `crates/velmora-ssrf-guard`, `crates/velmora-mgmt-types`, `crates/velmora-parity-bench`, `crates/velmora-cpu-bench`: the SSRF address guard, the management-plane wire contract, and wasm32 CPU benchmarks.
- `workers/s3-bridge`: the `velmora-s3` Cloudflare Worker (Rust, wasm) with its `wrangler.toml`, D1 and PostgreSQL migrations, tools, e2e slice and the operations runbook [ops/README.md](workers/s3-bridge/ops/README.md).
- `workers/alerts`, `workers/telemetry`, `workers/pg-load`, `workers/nntp-probe`: the alerts Worker (Node, emails the operator), the private telemetry collector, the PostgreSQL load drill (not deployed), and a throwaway provider probe.
- `apps/console`: the console Worker, a small web file manager for one account (plain JavaScript, no dependencies).
- `bench`: work, cost and speed per operation; see [bench/README.md](bench/README.md).
- `vendor`: `tokio-postgres` 0.7.18 plus one reviewed patch, checked by `vendor/check-tokio-postgres.sh`.
- `docs`: specs at the top level, receipts under `docs/receipts`, and the tiers in [docs/README.md](docs/README.md).

### Internal docs by area

Read the matching doc before changing code in that area; code review enforces them.

| Area | Read first |
| ---- | ---------- |
| Architecture | [00_glossary.md](docs/internals/00_glossary.md), [01_architecture.md](docs/internals/01_architecture.md) |
| Testing | [15_testing.md](docs/internals/15_testing.md) |

## Taste

- TODO(owner): architectural taste: where complexity belongs.
- Inferred types over annotations. `unwrap()` and `unsafe` are the enemy.
- Default to no comment. Write one only for a constraint, external quirk, or invariant the code can't show (1–4 lines max; reviewers enforce this).
- Security matters, but do not over-index on dev-mode or maintainer-only features. Read [SECURITY.md](SECURITY.md) before auditing or triaging reports.
- If a rule here fights the task in front of you, say so loudly and get a human sign-off before breaking it.
