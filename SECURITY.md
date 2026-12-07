# Security

Report vulnerabilities privately through GitHub:
[report a vulnerability](https://github.com/TogetherWeOwn/velmora/security/advisories/new). The
[security policy](.github/SECURITY.md) covers disclosure and safe harbor.

The rest of this file is for agents and maintainers auditing Velmora or triaging
reports. It defines who is trusted with what, which boundaries a real finding
crosses, and what is intended. The reasoning behind each boundary lives in
[architecture](docs/internals/01_architecture.md),
in their area.

## The model in one paragraph

Callers reach only the `velmora-s3` Worker. Its default entry point serves S3 requests signed with an access key (AWS SigV4), checked before anything else, and each key reaches only its own tenant's buckets. A WebDAV gateway (app passwords only) and the management plane reach it only over service bindings to the named entry points `DavEntry` and `MgmtEntry`; the default entry point strips the entry marker, so a request from the Internet can never claim one. The admin routes (`/_admin/*`) need the `ADMIN_TOKEN` bearer and answer only on `ADMIN_HOST`. Objects are sealed with `velmora.media.v1` before they leave the Worker, so Usenet providers hold only ciphertext; providers are untrusted, and their replies are parsed defensively and verified before an object counts as stored. The catalogue (PostgreSQL through Hyperdrive) and the R2 buckets are reached only through Worker bindings. The console sits behind Cloudflare Access with an email allow list and keeps its access key and admin token as Worker secrets that never reach the browser; the telemetry collector has no public endpoint. The Cloudflare account, PlanetScale, the GitHub environment secrets, `VELMORA_KEK_*` and the operator holding `ADMIN_TOKEN` are trusted. Out of scope: the providers' own availability and retention, and the drill tools `workers/nntp-probe` and `workers/pg-load`, which CI does not deploy.

## How to audit and triage

- Name the precondition first: an anonymous Internet caller, the holder of an access key or app password (one tenant), a caller over a service binding, a Cloudflare Access identity on the console, a Usenet provider (it can return any bytes), or the operator with `ADMIN_TOKEN`.
- Read tests and comments beside the code before calling a behaviour a defect.
  They show author intent and are evidence, not a decision: a test can pin a
  behaviour nobody chose, and a comment can be stale. Only this file and the
  docs say what is intended. If only a test or comment supports a behaviour,
  report it and say so.
- Follow the claim to its effect. A guard in a caller, a schema, or a version
  check elsewhere often means the cited lines cannot do what the report says.
- Rate severity by what the attacker gains.
- Score severity with CVSS v3.1 and report it with GitHub's advisory levels: critical (9.0–10.0),
  high (7.0–8.9), moderate (4.0–6.9) or low (0.1–3.9).
- Check the reported commit against `main`. Reports often trail fixes.
- Prove a finding with a failing test at the lowest layer that shows it, as
  [Verifying](AGENTS.md#verifying) describes. Do not run a PoC against
  the production `velmora-s3` Worker, its PostgreSQL catalogue, the R2 buckets, real Usenet providers or any live environment; use a dev server on seeded data.
- Treat report attachments as untrusted. Extract them into an empty directory
  outside the worktree and read PoCs before running anything.
- Fix confirmed findings rather than filing them. Keep advisory details out of
  public PRs until the fix ships.
- When a boundary here changes, update this file and the internal doc that
  explains it in the same PR.
