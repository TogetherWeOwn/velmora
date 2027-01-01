# PostgreSQL catalogue schema

The Worker uses the configured catalogue backend. These files apply only to
PostgreSQL and do not select a Worker backend or change D1. Run the migration
tool from a host with Python 3.11 or newer (with SQLite support) and `psql`.
Connect directly rather than through a transaction pooler.

## Roles and connection file

Provision the login roles `kofra_migrate`, `kofra_app` and `kofra_ro` out of
band. An administrator runs `psql -X -v ON_ERROR_STOP=1 -f pg/roles.sql`
from `workers/s3-bridge` once for a new target. Use `-v schema=NAME` with an
already created disposable schema. This bootstrap removes default PUBLIC
schema access and refuses to run after app access has been explicitly granted.
The migration login owns the schema
and its objects. The app role gets DML, sequence access, and trigger function
access, but cannot reach the schema until activation. Its sessions default to
read-only transactions so writes cannot autocommit if a proxy rejects `BEGIN`.
The adapter uses `BEGIN READ WRITE`. A catalogue write shares W1, then takes the
queue key (W1 XOR `2^61`) alone, so these writes follow each other. The host tools
take W1 alone, and so did older Workers. They keep every write that shares W1 out.
These writes stay out of the queue, so a download does not wait for an unrelated
write:

- the hot-tier counts (`hotc_*` and `hotg_*` in `meta`), which only add, with no
  lock;
- a download's one-row writes, with no lock: cache fill, safety-copy repair, read
  time, provider health and permit release;
- a permit acquire or renewal, which shares W1. An acquire also takes a key for
  its provider and one for its pool, and passes over a slot whose renewal is still
  open. While another session holds or awaits W1 alone, both lock
  `provider_permits` instead.

A download that repairs a safety copy joins the queue only if the object was
deleted in the meantime. The read-only login has
`pg_read_all_data` and is for trusted host tooling, not application traffic.

Pass the path of a regular, caller-owned `0600` file to `ops/pg-migrate.sh`.
The syntax is one literal `NAME=value` per line, with blank lines and `#`
comments allowed: no shell expansion, `export`, quote processing, or inline
comments. Required keys are `PGHOST`, `PGDATABASE`, and `PGUSER`. Use
`PGUSER=kofra_migrate` for direct PostgreSQL or `kofra_migrate.BRANCH_ID` for
PlanetScale routing, with that exact literal branch id in `PGBRANCHID`.
The server session must still identify as the bare SQL role `kofra_migrate`.
Optional libpq keys are `PGPORT`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`,
and `PGCONNECT_TIMEOUT`. Remote connections require `PGSSLMODE=verify-full`.
No value is passed in command-line arguments. Keep the file outside the repo.

`PGSCHEMA` defaults to `public`. The fixed public writer key (`PGLOCKKEY`, W1)
is `7413000001`; the migrator-only session key (`PGMIGRATELOCKKEY`) is
`7413000002`. For an isolated lane, set `PGSCHEMA` and a unique `PGLOCKKEY`
(signed bigint); the default migration key is the writer key XOR `2^62`.
If overriding a lane's migrator key, keep it distinct from all writer, queue and
other lane keys. Use the same schema and W1 key in every catalogue writer.
To apply the SQL directly in standalone tests, set `search_path` to the test
schema followed by `pg_temp` before
applying the baseline. Seed `usage_global(id)` with `1, 2` only for fresh tests.

## Fresh test databases

```sh
ops/pg-migrate.sh "$CONNECTION_FILE" --to 0001  # tables, constraints and fresh seeds
ops/pg-migrate.sh "$CONNECTION_FILE"            # secondary indexes, triggers, later stages
ops/pg-migrate.sh "$CONNECTION_FILE" --verify   # read-only, no writer lock
ops/pg-migrate.sh "$CONNECTION_FILE" --test     # standalone fixture; rolls back
ops/pg-migrate.sh "$CONNECTION_FILE" --activate # opt-in, never while an import marker exists
```

`--test` uses a fresh disposable schema only. It exercises trigger refusals,
reference maintenance, usage counters and key floors, comparing the same
fixture's checkpoints against SQLite. `--activate` is for fresh test
DDL; it is not the import activation procedure.

## Import path

1. Run `ops/pg-migrate.sh "$CONNECTION_FILE" --to 0001 --import-mode`. The
   pre-stage skips seeds and checks, under the writer lock, that no catalogue
   table contains rows, the app cannot reach the schema, there is no import
   marker, and the post-stage has not run.
2. The importer takes the writer lock and independently checks/claims the
   target, creates `_velmora_import_incomplete`, and copies all source rows,
   including `usage_global` ids 1 and 2. Populate `outbox.seq` in source
   `rowid` order. Copy foreign-key parents before children; constraints are
   live, secondary indexes and triggers are not.
3. Run `ops/pg-migrate.sh "$CONNECTION_FILE" --import-mode` after COPY has
   committed. The post-stage requires the marker, both usage rows and an
   inaccessible app schema. It restarts the `gc.id`, `usage_recounts.id` and
   `outbox.seq` identities above the copied values in the same transaction.
4. Verify source data counts and digests outside this tool. `--verify` also
   works while the verifier holds the writer lock on another connection; it
   checks identity positions without acquiring either advisory lock or
   activating the app. The import verifier removes the marker and grants the
   app schema `USAGE` in one locked transaction.

## Adding migrations

Each numbered PostgreSQL file is applied once and recorded with its SHA-256.
Do not edit an applied migration. Ordinary files are atomic; leave transaction
control and psql metacommands to the runner. Numbered PostgreSQL migrations
allow only printable ASCII, tabs, and LF line endings, with no backslashes
or unquoted psql variable references. Use dollar-quoted routine bodies
and unqualified catalogue object names so the same DDL works in each target
schema. A `55P03` lock timeout retries up to five times after the initial
attempt, with backoff. A statement or transaction budget expiry is not retried.
Use `--to NNNN` to stop
at a shipped stage. Online migrations (app schema access granted) use a 3 s
statement timeout and, on PostgreSQL 17+, a 3 s transaction timeout so an
acquired exclusive lock cannot stall readers indefinitely. Split changes that
cannot fit the budget, or run them with the app offline. Inactive/import
migrations are not subject to the 3 s execution budget. Outside
`--import-mode`, each transactional migration (fresh or online) and the
activation reach the server as one message, so network round trips do not
count against the budget; this needs psql 15 or newer and a batch under
128 KiB. `--verify` and `--import-mode` keep the older transport.

A file whose first line is `-- velmora: no-transaction` may contain only
idempotent `CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS` statements.
Each statement travels through a separate SQL `psql -c` argument in the same
session, not through the psql command interpreter on stdin. Concurrent SQL
requires the exact first-line directive. Each argument must be under 128 KiB;
concurrent commands also have a 256 KiB aggregate SQL argument limit.
`--check-migrations` rejects oversized concurrent SQL without connecting.
Only the migrator session lock is held through the index statements; short
precheck and ledger transactions use W1. A competing migrator retries the
session lock without waiting in PostgreSQL with a snapshot. The index statements run under a
90 s `lock_timeout` instead of 3 s: a concurrent build waits out older
transactions and takes only `SHARE UPDATE EXCLUSIVE`, which by itself blocks no
reads or writes. An `ACCESS EXCLUSIVE` request queued behind it (other DDL on
the table) would make later reads and writes wait; the migrator lock keeps
other migrations out, so run no manual DDL on the table while a migration runs.
The limit is 90 s per lock wait, and a lock timeout of the build itself is
not retried: the runner refuses at once (`55P03`), naming the indexes of the
file. Any of its indexes a cancelled build left invalid must be repaired as
for `VL015` before retrying. The 3 s prepare and ledger waits, and
`VL023`, are retried as before. The bound is per index build: 90 s for the
table lock and up to 90 s per wait phase for each long-lived non-app session,
plus build time, and about 26 s of prepare retries per file. With only app
sessions (`transaction_timeout` 30 s, PostgreSQL 17+) a build waits about
3 x 30 s. A caller's deadline covers every build applied in one invocation:
the merge gate applies all pending versions of one PR in one run, within
600 s. To stay inside it, land a migration with many concurrent builds in
separate PRs (separate apply runs), not just separate files. Several non-app
sessions (an operator, `kofra_ro`) holding transactions for minutes can still
push one build past it: end such sessions before a migration merge.
A failed concurrent index build can leave an invalid index (including after
that lock timeout). The tool refuses
to record the file or skip the invalid index on retry. Before reusing an
existing index in a pending migration, the runner compares its PostgreSQL
definition to the reviewed SQL, not just its name and validity. If the
normalization cannot establish a match, inspect and reconcile the index
before retrying.

`ops/pg-migrate.sh --check-migrations` is offline. The D1 migration set is
frozen at the PostgreSQL cutover baseline (`0003`); do not add D1 migrations
for new PostgreSQL changes. The historical baseline marker fingerprints the
exact D1 files as `<filename> <sha256 of raw file>\n`, sorted by filename.
Missing coverage, renamed files and byte changes fail the gate.

For each new PostgreSQL migration, put a SQLite test twin with the same
four-digit version in `migrations-local/`. The runner replays these twins in
memory and checks that they add the same tables, indexes and explicit column
additions; they are not Wrangler migrations. If a feature needs the new SQL in
Rust contract tests, update the relevant `testkit.rs` and `testkit_pg.rs`
fixture lists in the same feature PR. A pre-merge change must be safe with
old code still running. The post-cutover SQL allowlist is:

- Create a new named table or index. Table constraints must refer only to
  new tables. A historical table permits only non-unique indexes with plain
  column keys; a partial predicate may combine column-to-literal comparisons
  and `IS [NOT] NULL` with `AND` or `OR`. Declared table columns and names are
  checked against the SQLite replay and live manifest.
- Add a new nullable column, or a new `NOT NULL` column with a non-null
  literal default. No other `ALTER` is allowed.
- Seed a post-cutover table with `INSERT ... VALUES` containing only literals.
  `INSERT ... SELECT`, `UPDATE`, and `DELETE` are refused.

Defaults and check/index expressions accept only the supported literal,
operator, and built-in cast syntax and the functions `now`, `lower`, `length`,
and `coalesce`. `now` is not allowed in indexes. `least` and `greatest` are
also allowed in index keys and checks on post-cutover tables. Escape strings and Unicode escape syntax are
not allowed. Any other form needs review before it can be used.

`ops/pg-migrate.sh "$CONNECTION_FILE" --pending` reads the SHA-256-checked
ledger without taking either writer lock or changing the database. It prints
one pending migration filename per line in version order and exits 3 if the
list is nonempty, or 0 with no output if everything is applied. Missing or
inconsistent ledger history is an error. Before deploying code that needs
new objects, apply the reviewed migration and run `--verify`. Verification
checks every ledger entry, checks for the declared PostgreSQL-only objects,
and compares the historical schema to the frozen D1 replay. It still checks
schema ownership and grants.

The historical structural differences from D1 are PostgreSQL's mapped column
types and non-null PKs, the three identities, the `yenc_name` regex,
`tx_guard_ok`, documented index keys/null ordering, the translated trigger
functions, and the statement-level usage triggers (`0003`). Source PKs that
were nullable in SQLite require a copy census.

## The permit pool guard

Accounts of one provider can share a pool, with a limit on the permits that
are live in it at once. A Worker from before #538 can renew a permit after it
ended, when another account has already taken its place. The pool is then one
over its limit. #538 fixes this in the Worker, and a rollback to an older
Worker brings it back. The guard applies the same rule in the database: a
trigger on `provider_permits` skips such a renewal, whichever Worker sends it.
The Worker then drops that connection, as it does for every lease it lost.

```sh
ops/pg-migrate.sh "$CONNECTION_FILE" --permit-guard install  # as kofra_migrate
ops/pg-migrate.sh "$CONNECTION_FILE" --permit-guard check    # read-only, also as kofra_ro
ops/pg-migrate.sh "$CONNECTION_FILE" --permit-guard remove   # as kofra_migrate, twice
```

The guard is not a numbered migration, so it can be taken out and put back.
The runner installs only `permit_pool_guard.sql` with the SHA-256 that
`ops/permit_guard.py` holds. A trigger in a numbered file is still refused.

- `install` compares the table, its triggers, and the function with the shipped
  guard, under the table lock. It adds what is missing and never replaces
  something that differs. It waits 1 s at a time for open permit writes. After a
  `55P03` or a lost connection, run it again. A live guard is left alone.
- `check` exits 0 when the exact guard is live, 3 when it is not installed, only
  half of it is there or its removal was announced, and 1 when something differs
  or cannot be read.
- `--verify` reports whether the guard is live. It accepts the exact guard or
  none, and still refuses every other trigger that has no D1 twin.

The guard holds the lifetimes of a permit (`PERMIT_SECS`, `READ_PERMIT_SECS`) and
the `lease_until` of a seized slot (`SEIZED_UNTIL_MS`). A test fails when the
Worker's numbers differ from these. To change one, change the guard and its
SHA-256 in the same PR. Old and new Workers then disagree on the lifetime, so
the pool rule refuses renewals that are in time or lets a late one through. The
deploy check therefore refuses every move between two PostgreSQL Workers with
different numbers, in both directions, also when both have the pool rule or
neither has it. That PR must bring a safe order and change the check for it.

The check knows the statements that Workers renew a permit with, word for word,
and which of them has the pool rule. With any other one a version counts as
unknown. A PR that changes `RENEW_PERMIT` fails a test until it adds the new
statement to `RENEWALS` in `ops/permit_rollout.py`. Compare it with the guard
first. The check cannot see a rule that is written somewhere else in the Worker.

### Before a deploy and a rollback

Ship the guard in this order:

1. Install the guard, then run `check` and `--verify`.
2. Set the secret `VELMORA_PG_CHECK_CONNECTION` in the GitHub environment
   `production`: the text of a connection file for `kofra_ro` and the database
   that the Worker uses. The Cloudflare token of the job must be able to read
   the Hyperdrive config. Host, port, database and branch must be the same in
   both. Without `PGPORT` the file means port 5432. An origin without a plain
   port number, such as one behind Cloudflare Access, is refused.
3. Deploy the first Worker that has the pool rule.

The deploy job runs `ops/permit_rollout.py` before it changes the S3 Worker or
D1, and again just before an automatic rollback, also after a cancellation. It
reads the serving version from Cloudflare and the source of both versions from
their commits. When only one of the two has the pool rule, the guard must be
live in the database behind `CATALOG_PG_W`. Two versions of the same kind with
the same lease times, D1, and a first deploy do not need it. On PostgreSQL a
version whose source cannot be read is refused, with or without the guard: the
guard is right only for Workers with its own lease times. After the first check
the job looks at the serving version again, and stops when someone else deployed
in the meantime. The rollback needs more, on D1 too and also when no guard is
needed: just before it, Cloudflare must answer that the version of this run
serves alone, at 100%. The job cannot see a deploy by hand after its last look,
so do not deploy by hand while the job runs.

- **The deploy is refused.** The S3 Worker and D1 are as they were. The
  telemetry receiver, which comes first, can be new. Follow the reason in the
  log, then start a new run.
- **The lease times of a version are not known.** The log names the reason above
  that line. Its commit could not be fetched, or its message names no commit
  because it was deployed by hand: see the next part. Or it renews a permit with
  a statement that the check does not know: add that statement as above, then
  start a new run.
- **The rollback is refused.** The job replaced nothing. Repair the guard
  first, then roll back by hand as below. If the reason is another database, set
  the secret to the one that the Worker uses and install the guard there. If the
  guard cannot be repaired, fix forward with a Worker that has the pool rule.
- **The rollback is not confirmed.** Cloudflare did not answer that this run's
  version serves alone. The job replaced nothing, so the version that failed can
  still serve. The error names the versions. If it does not know this run's
  version, look for the message `ci <run>.<attempt> <commit>` in
  `wrangler versions list`. Run `wrangler deployments status` until it answers.
  `wrangler rollback` replaces whatever serves, so do not use it before that.
  - The version before the deploy serves: there is nothing to roll back.
  - This run's version serves alone: roll back by hand as below.
  - Another version or a split serves: someone deployed by hand. Leave it, and
    ask them. To replace it, use the check below with the version that serves,
    not with this run's. In a split, check each version that serves.

Before you roll back by hand, run the same check from `workers/s3-bridge`:

```sh
VELMORA_PG_CHECK_CONNECTION="$(cat "$KOFRA_RO_FILE")" \
  python3 -I ops/permit_rollout.py wrangler.toml "$SERVING_VERSION" "$TARGET_VERSION"
```

When it passes, run `wrangler deployments status` once more. Only if it still
names that serving version, run `wrangler rollback "$TARGET_VERSION"`.

### A version that was deployed by hand

CI marks each version with its commit: in the message for this check, and in the
variable `RELEASE_SHA` and the version tag for "Check the pending migrations
against production", which comes first in the deploy job. Do the same by hand,
from a clean checkout of a commit on `main`, and the next deploy can read it.
Set `commit=$(git rev-parse HEAD)` and add this to `wrangler deploy`:
`--message "ci 0.0 $commit" --var "RELEASE_SHA:$commit" --tag "$commit"`.

If the serving version has no such message, find out which commit it was built
from. `wrangler versions view` shows when and by whom. Then set the variable
`VELMORA_WORKER_SOURCE` of the GitHub environment `production`, or of your shell
for the check by hand, to the version id, a space and the full commit. The check
then reads the lease times of that commit, for this one version only.

The deploy job stops earlier when the serving version lacks the other two marks.
Name it there too, in a pull request that adds `--known <version id>=<commit>` to
"Check the pending migrations against production". That takes only a commit on
`main`. Then start a new run. With any other commit, roll back by hand as above
to a version from a deploy.

The variable names one version. If the serving version and the target both have
no commit, the check refuses a rollback between them. Fix forward instead: name
the serving version in both places, and let the job deploy a repaired commit
over it.

Nothing can prove that the commit is right, so do not guess. If nobody knows it,
or the build had changes that were never committed, no check can tell whether a
move is safe. Leave the version in place and let the owner decide on a planned
stop.

### When the guard differs

`check` names what differs. Find out who changed it before you touch it. Then
let `kofra_migrate` drop both parts in one transaction and install the guard
again. Until then the pool has no guard, so start no deploy or rollback.

```sql
BEGIN;
DROP TRIGGER IF EXISTS permit_pool_guard ON provider_permits;
DROP FUNCTION IF EXISTS permit_pool_guard();
COMMIT;
```

A database that was restored to a time before the guard does not have it.
Install it before the restored database serves. A restored branch also needs a
new `VELMORA_PG_CHECK_CONNECTION`.

### Taking the guard out

`remove` needs `npm ci` and a Cloudflare login that can read the Worker. It
works in two steps, a day apart:

1. The first run announces the removal. The guard keeps working, and from now on
   `check` exits 3, so no deploy or rollback can count on it. `install` takes
   the announcement back at once, also beside open permit writes.
2. A run 24 hours later takes the guard out. By then every deploy job that was
   allowed because of the guard has ended.

Both runs refuse unless every version that served in the last 24 hours has the
pool rule, all with the same lease times, and the serving one uses this database
(host, port, name and branch). The second run does all of this before it touches
the guard, and again after every wait for an open write. So when it fails or is
stopped, the guard is still there, or it is gone and every check had passed.

A download on a replaced version can run for longer than a day, so wait for a
quiet day. Cloudflare and PostgreSQL share no lock. Do not deploy or roll back
by hand during the second run, and never without the check above: the runner
cannot see a move that nobody checked and that goes live in its last seconds.
Later, a deploy or rollback to an older Worker is refused until the guard is
installed again.

## Bucket CORS

Stage `0004` adds `bucket_cors`, keyed by bucket ID. Apply and verify it
before deploying the Worker that supports bucket CORS. Its matching SQLite
stage is for local development and tests, not the frozen D1 catalogue.
The historical `pg-copy.py` import still requires the cutover checkout with
exactly stages `0001`–`0003`.

PostgreSQL backups include this table. CORS configuration is not part of
object recovery records; after rebuilding from those records, submit the
configuration again with `put-bucket-cors`. Turning `BUCKET_CORS` off leaves
stored configurations in place, so use `delete-bucket-cors` first if you want
to remove them.

## Usage counters

D1 moves the usage counters with per-row triggers (migrations 0020 and
0025). PostgreSQL writes a new row version per UPDATE and a transaction
cannot prune its own versions, so the same per-row triggers cost O(N^2) for
N rows changed in one transaction. Stage 0003 replaces them with statement
triggers over transition tables: each statement writes each `usage_global`
row at most once, each `usage_buckets` key once and each `usage_hours` row
once per rolled hour, with the same values at every statement boundary.
No query joins the two transition tables. PostgreSQL has no statistics
for them: a join may be cached with the first firing's (often one-row)
size and run as a nested loop, and any join is estimated at about
N*M/200 rows, which crosses the JIT thresholds. Deltas are summed over
`new_rows UNION ALL old_rows`, and rows are paired by key with GROUP BY
over the same union. `usage_outbox_failure` keeps its `last_error` column list to see SET
targets; it marks the statement and `usage_outbox_stage` counts the
failures in the same ascending-hour pass. `--test` compares the shared
fixture with SQLite, including mixed-hour statements that SQLite applies in
key order (checked with `EXPLAIN QUERY PLAN`).
