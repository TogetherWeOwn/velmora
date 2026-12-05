# velmora console

A small web file manager for one velmora account, as a Cloudflare Worker
with a static page. It is a stopgap until a full frontend exists.

It lists and creates buckets; browses prefixes as folders, with
breadcrumbs, sizes, dates and a filter; and uploads files and folders by
drag and drop. Files of 16 MiB or more go up as multipart in 16 MiB parts,
with progress, cancel and resume. Downloads support Range. It also does
rename and move, new folders, and single or bulk delete. Each object has
an info view that shows velmora's state for it (archiving, verifying,
verified, stored). A status panel shows `/_admin/status` and refreshes
only on demand.

## How it is put together

- `src/worker.js`: the entry point, the same-origin checks, the `/api/*`
  routes and the security headers.
- `src/access.js`: Cloudflare Access JWT verification. It checks RS256
  against the team's certs, then `iss`, `aud`, `exp`/`nbf` and an email
  allow list.
- `src/sigv4.js`, `src/s3.js`, `src/xml.js`: SigV4 signing and the S3 and
  admin calls.
- `public/`: the page. It is plain HTML, CSS and JavaScript, with no build
  step.

The browser only ever talks to this Worker. The Worker calls velmora
through a service binding. It signs S3 requests with its own access key
and calls the admin API with the admin token. Both are Worker secrets and
never reach the browser.

## Security

- **Access JWT.** Every request, the page included, needs a valid
  `Cf-Access-Jwt-Assertion`; otherwise the answer is `403`. If the Access
  configuration is missing, everything is refused. Put the hostname behind
  a Cloudflare Access application, with a policy that matches
  `ALLOWED_EMAILS`.
- **Same origin only.** Mutations need an `Origin` equal to the page's own
  origin, and JSON routes need a JSON content type. There are no CORS
  headers at all.
- **CSP.** The page gets a strict CSP (`default-src 'none'`, scripts and
  styles from `'self'` only, `frame-ancestors 'none'`).
- **Downloads.** Downloads are always attachments, with a sandbox CSP, so
  object bytes never run as this origin.

## Buckets and the console key

velmora access keys are scoped to named buckets. When the console creates
a bucket, it calls `POST /_admin/keys/<id>/grants` to grant its own key
`rw` on the new bucket. To use the console with existing buckets, mint its
key with those buckets, or grant them the same way.

### Taking over an existing bucket (`adopt`, off by default)

When a create hits `BucketAlreadyExists` (a bucket made elsewhere, or a
create whose grant step failed), the page can ask to grant the console's
key `rw` on that bucket instead. The Worker refuses this with `403
AdoptDisabled` unless the deploy allows it:

- `ADOPT_BUCKETS = "name1,name2"`: those exact bucket names only; or
- `ALLOW_ADOPT = "1"`: any existing bucket.

Once a bucket is adopted, every user on the Access allow list can read
and write it through the console. velmora never narrows a grant
(`ro` to `rw` is one-way), so the console cannot undo an adoption: only
revoking the console's key, and minting and configuring a new one, takes
the access away.

## Deploy

Use the repository's `console-deploy` Actions workflow on `main`. Leave
`production_sha` empty to run the staging proof. The workflow tests the
console, deploys the checked-out revision to an isolated `*.workers.dev`
Worker and checks that unauthenticated requests are denied, including the
static files and API. Staging uses an isolated private collector and no
credentials or storage bindings. The job deletes both Workers and verifies
deletion. The hourly `test-site-sweep` workflow cleans up any site left after
an interrupted run.

Both jobs use the same lockfile-pinned Wrangler and the same Worker source
and assets. Configure a main-only `console-staging` GitHub environment with
`CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` secrets. The token must
allow Worker deployment, inventory and cleanup of tagged test sites.

Native Workers Logs, Traces and Logpush stay off on the console. The
private collector retains fixed route and S3 operation labels, status
classes, outcomes, and durations rounded to 10 ms. A random ID joins
the request and its S3 calls. The console sends one bounded record per
request after it completes. Set `TELEMETRY_DISABLED=1` on a release to
disable export.

### Promote to production

1. Record required CI and reviews for the exact release, successful
   protected staging evidence, the currently active version for rollback,
   and independent production release approval.
2. Set `CONSOLE_RELEASE_SHA` in the protected, main-only `production`
   GitHub environment to the approved current main SHA. The smoke runs as a
   dedicated Cloudflare Access service token, never a human session. Keep its
   client id and secret in the protected `production` environment secrets
   `CONSOLE_SMOKE_ACCESS_CLIENT_ID` and `CONSOLE_SMOKE_ACCESS_CLIENT_SECRET`,
   and set the plain-text Worker variable `SMOKE_ACCESS_CLIENT_ID` to the
   same client id. Dispatch `console-deploy` on main with that same SHA as
   `production_sha`. The workflow reruns staging and checks exact-main CI and
   Gitleaks before promoting, then exchanges the token for a
   `CF_Authorization` cookie for each smoke attempt. Clear the authorization
   after the attempt. The first release that carries the service-token check
   runs while the active version cannot yet accept the token: dispatch it
   with `bootstrap_smoke` on, which leaves the pre-upload and rollback smoke at
   the unauthenticated Access redirect. The promoted version is always smoked
   with the token. Never use `bootstrap_smoke` again after that release.
3. Check the workflow's version and Access smoke readback. Watch production
   errors and health for at least 30 minutes. Use the previous version for
   rollback on regression. The workflow automatically rolls it back if
   immediate verification of the new version fails.

The smoke token is a machine identity with one exact-app Service Auth rule
on the production console's Access application; the human policy is
untouched. The Access app must carry no mTLS rule. The console accepts its `common_name` (the client id, with JWT `type` `app`) only when
`SMOKE_ACCESS_CLIENT_ID` names it, and then only for `GET`/`HEAD` of the page,
its static assets, `/api/session` and `/api/buckets`. Every other route,
and every write, answers `403`. To retire it, delete the Service Auth rule and
the token, clear the two secrets and the Worker variable.

Production expects an existing `velmora-console` Worker on its custom
domain behind Access. Its Access settings, S3 host and credentials
(`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `ADMIN_TOKEN`) are provisioned
on that Worker. Production promotion preserves those bindings. The smoke
checks the anonymous Access redirect, an authenticated session response,
an authenticated static asset, and an authenticated read-only bucket
listing before and after deployment. Check that the retained collector
records include the console request and its S3 call. The S3 release
workflow deploys the private collector before console promotion.

## Tests

    node --test test/*.test.js

They cover:
- the JWT check: missing token, wrong `aud`, wrong issuer, expired, bad
  signature, unknown key and email, each one a `403`;
- SigV4 against AWS's worked examples, and the signing of every request
  type;
- streamed downloads with Range;
- the same-origin rules and the CSP.
