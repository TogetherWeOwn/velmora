# Catalogue recovery

The catalogue (D1) says which Usenet articles make up which object. Without
it the data is unreachable, so it can be rebuilt from two things that are
kept outside it:

1. **Recovery records** in the `SAFETY` bucket, written by the Worker
   before every commit and never deleted:
   - `m/<generation id>`: one per PutObject, CopyObject or CompleteMultipartUpload.
     Bucket (id, name, wrapped key), object key, metadata and every extent
     (sizes, offsets, digests, media header, wrapped file key).
   - `m/del/<tombstone id>`: one per DeleteObject that found an object.
   - `m/art/<extent id>`: the article plan of an extent (message ids,
     newsgroup, headers, spans, digests), written before its first POST.
     Written over only when a scrub repair replaces the plan or undoes that.
   - `m/rk/<access key id>`: one per revoked access key (the id and the
     time, never the secret), written before the key's row is deleted.
   - `m/tc/<tenant id>`: one per tenant (id, external reference,
     display name, time), written before its `tenants` row.
   - `m/td/<sha256>`: one per disabled management token (the digest,
     class, reason and time, never the token), written before its
     `mgmt_tokens_disabled` row.
   - `m/oc/<seq>_<request>_<nonce>`: one per reassignment (the new
     owner, the bucket ids and key ids it moves), written before the
     catalogue changes `owner` and `principal` (see "Moving buckets and
     keys to a tenant" below).

   With `RECORD_LAYOUT=tenant` the first three are written under the
   tenant they belong to instead: `m/x/<tenant id>/<generation id>`,
   `m/x/<tenant id>/del/<tombstone id>` and
   `m/x/<tenant id>/art/<extent id>` (see "Record layout" below). Both
   forms are read, always.

   Each record is sealed with XChaCha20-Poly1305 under a key derived from
   the KEK and is bound to its own name. Ids are time-ordered, so "every
   record newer than T" is one listing per layout.

2. **The KEK** in the escrow file. Without it neither the records nor the
   data can be opened.

A periodic **catalogue export** shortens a restore and brings back what
the records do not hold (access keys, grants, verification history).

## What a restore gives back

| State | From the export | From the records |
|---|---|---|
| Acknowledged PutObject, CopyObject, CompleteMultipartUpload, DeleteObject | up to the export | all of them |
| Buckets | yes | those with at least one write |
| Article plans | yes | for every extent that reached posting |
| Access keys and grants | yes, less the keys revoked since: the first replay step deletes them | no: issue them again |
| Tenants | up to the export | all of them, as created: the replay's first phases insert those the catalogue lacks. A later change of state (suspension, deletion) has no record yet |
| Disabled management tokens | up to the export | all of them: the replay's first phases insert those the catalogue lacks. A disable is never undone |
| Owners of buckets and keys (reassignments) | up to the export | the owner change records after the generations and tombstones, on the rows there are when the replay reaches them: buckets the records bring back, and keys only where the catalogue holds them (keys are issued again after a records-only rebuild, then moved again). Withdrawn records and those at or below the catalogue's `owner_change_seq` are skipped |
| Verification history | yes | no: pinned extents are posted (a no-op for articles that exist) and verified again; released extents come back as done, and every read still checks every byte |
| Open multipart uploads | up to the export | no: clients restart them |

The recovery point for acknowledged writes and deletes is zero as long as
`SAFETY` survives. With only the records (no export), the extents that
were never posted are read from their pinned copy in `SAFETY`, and posted
extents from Usenet.

Limits to know:

- A write that failed after its record was stored can come back in a
  replay: one whose catalogue batch failed (the client got a 500 and
  cannot know the outcome), or one that was refused and whose record
  could not be removed. Later acknowledged writes and deletes on the
  key sort above that record.
  - Without versioning, a later acknowledged write replaces it.
  - With versioning `Enabled`, replay can publish it as an older
    version. If listed, it can be requested by `versionId`. Once the
    entries above it are removed by `versionId`, a GET without one
    targets it. Either read can fail if its content is unavailable.
  - Over a saved catalogue, the replay must reach the record (check
    the restore point and the margin, an hour by default). Even then,
    a newer current object makes replay skip an absent older version
    (`superseded`). With versioning, a newer live version or delete
    marker can also block publication (`unpublishable`, or `duplicate`
    if replay finds a live twin).
  - A DeleteObject of such a key, also when nothing is live on it,
    leaves a tombstone above the record, so the delete holds in a
    replay. The exception is a record of a write that failed before the
    migration `0007_key_floors.sql` was applied: the catalogue has no
    mark for it, a DeleteObject that finds nothing live records
    nothing, and a replay publishes the record. A PutObject followed by
    a DeleteObject of the key, made now, covers it, provided the clock
    has not moved back since the failed write: without a mark, the
    order of the new ids against the record's rests on the clock alone.
- Replay order is id order. Before a record is stored, the catalogue
  raises the floor of the key to the record's id, in a statement of its
  own, and it accepts a publication or a tombstone only if its id sorts
  after the live generation and is not below the floor. So everything
  that is acknowledged on a key sorts after every record that was
  stored on the key before it, whatever became of that record's own
  request (a DeleteObject that found nothing left to delete, a batch
  that failed). A request whose id sorts lower (its Worker's clock is
  behind) is refused. The bridge deletes the refused attempt's record
  before it tries again under a later id (it keeps one that a replay has
  already published as a version), so its own retry leaves no
  unpublished record behind. If the record cannot be deleted, the
  request answers 500 without trying again (see the limit on refused
  publications below). The record stays below everything acknowledged
  afterwards, also below the client's retry of the same bytes, which is
  a new write. With versioning `Enabled`, replay can therefore add
  a version below the client's retry. None of this depends on the
  clocks of Worker instances.
- An extent restored from its article plan record alone (no pinned
  copy) is assumed posted: the record is written before the first POST,
  so a replay cannot tell an extent that was fully posted from one whose
  posting never finished and whose pinned copy was then lost. Such an
  extent is not in `damaged`; a read of it fails loudly. The last answer
  of every replay counts all of them in `unchecked_total`, kept versions
  and those of earlier replays included, and the replay script then ends
  with status 4, never 0. `safety_missing` counts only the ones whose
  records one call read: a zero there proves nothing.
- An article plan record that does not open is listed under
  `unreadable` and its extent is restored without a plan.
- A packed plan in the catalogue that cannot be read is replaced by the
  plan of the extent's record. When the record has no plan to give (it
  is absent, it does not open, or its plan does not fit the row), the
  stored value stays as it is, and the name of the extent's plan record
  (`m/art/<extent id>`) is listed under `unreadable`, whether or not
  such a record exists. That extent cannot be read from Usenet, and
  it is not counted in `damaged`. When it has no pinned copy either and
  its key has an older generation, its record is not published over
  that generation and is listed under `damaged_unpublished`, as below.
- An extent whose plan a scrub repair replaced after the restore point
  has the older plan in the saved catalogue, and the newer one on record.
  The older one is never written over the newer. A row in `post` takes the
  recorded plan when its job runs. It posts nothing for that, needs neither
  `SCRUB_REPLAN` switch, and verify decides its release as ever. `undo`
  does not put the older plan back there: it answers `released` or
  `another-plan`, and changes nothing. A row from before `PACKED_PLANS`
  cannot take the recorded plan and ends `dead` with `internal`. Any other
  row keeps the older plan, which the networks that did not lose it still
  serve, until a scrub finds the loss again. A row in `verify` can end
  `dead` for that loss. Both have their copy held: report them to
  Engineering.
- An extent with neither a pinned copy nor an article plan record cannot
  be read. Its object is restored anyway, reads of it fail, and the replay
  lists it under `damaged`. The exception: when the key has an older
  generation, live or deleted, the key stays as the older records leave
  it and the record is listed under `damaged_unpublished`, in every
  replay, with its id, the name of its bucket and its key. Such a
  record is far more often what a failed write left behind (a
  CompleteMultipartUpload whose parts were then collected) than an
  acknowledged object that lost its data, and the replay cannot tell
  the two apart. If it was acknowledged, the key answers with the
  object before it, or with 404 after a delete before it, instead of an
  error.
  - What to do about one: find out whether the write was acknowledged
    (the client's log, the application that owns the key).
    - Not acknowledged (a failed upload): nothing. The key holds what it
      should.
    - Acknowledged: the object cannot be read. Put it again from its
      source, or tell its owner. (When the cause is a packed plan that
      cannot be read, listed under `unreadable`, the articles may still
      be on Usenet; without a plan nothing finds them.)
  - The record stays in `SAFETY` either way, and no command removes it.
    A replay leaves it out only while the key has a live object that
    is newer than the record, so a PutObject on the key ends the report
    for replays over a catalogue where that object is live. The record
    is listed again after a DeleteObject of the key, and by a replay
    into an empty database, which reads the record before the newer
    ones; the key ends as the newer records say all the same.
  - Every replay that lists such a record exits with status 2 (status 3
    if the script sent a call again, Restore step 4), and for a record
    that stays listed that does not end. Exit status 2 from this list
    alone is then no new damage: compare the list with the list of the
    replay before.
- A CompleteMultipartUpload that got no answer from the catalogue and
  was sent again can leave two records of one object. The replay
  publishes one and counts the other in `duplicate`; nothing is missing.
  The object stands under the id of the later record, so a delete that
  came between the two attempts does not remove it.
- The record of a publication that the catalogue refused is deleted
  again, three tries in all. If the store fails every one, the record
  stays and replay can publish it as in the first limit above.
  A refused PUT or copy answers 500 then. A CompleteMultipartUpload
  can report that the upload does not exist (it was aborted). After
  replay, the object the client was told was not made can be current
  or, with versioning `Enabled`, listed below a later write or delete.
  Compare the replay's object and version lists with what is expected.
  Delete such a version by its `versionId` by hand,
  or, in a bucket without versioning, overwrite or delete the object.
- If a bucket was made again under the name of a lost one before the
  replay, the two have different ids and data keys. The replay does not
  touch the new bucket: it skips the records of the old one and lists
  them under `other_bucket`. Which of the two keeps the name is for the
  operator to decide; the records of the old one stay in the store.
- A bucket that never held anything can be deleted (`DELETE /<bucket>`
  with the admin token), and its name given to a new bucket. A catalogue
  from before that deletion names the deleted bucket again, so this is
  the case above the other way round: the replay skips the records of
  the new bucket, the one with the data, and lists them under
  `other_bucket`. To set it right, stay in `MAINTENANCE=restore` for all
  of this, because the stale bucket has its old grants again and one
  client write into it would keep it for good:
  1. run the replay to its end (`catalog-replay.sh` exits with status 2
     because of the `other_bucket` list, or 3 if it sent a call again;
     that is expected here);
  2. delete the stale bucket with `DELETE /<bucket>` and the admin
     token. This one change is accepted under maintenance once no replay
     is unfinished. The answer is `204`. Do not delete a bucket after
     the database was brought back and before the restore is armed
     (Restore, step 2): the catalogue cannot tell yet that records are
     still to be read;
  3. run the replay again from the same `since_ms`: it makes the bucket
     of the records and publishes them, and `other_bucket` is empty;
  4. turn `MAINTENANCE` off, during a hold on the safety copies only as
     "Deploying another setting during a hold" says, under "Scrub". Then
     make new access keys for the bucket
     (`POST /_admin/keys`, or grant an existing key with
     `POST /_admin/keys/<id>/grants`) and give them to the clients:
     grants are not in the records.

  A `409` in step 2 means the bucket in the catalogue has data on record
  as well. Then both buckets hold data under one name and nothing merges
  them: leave `MAINTENANCE` on, keep the list under `other_bucket`, and
  decide which bucket keeps the name as in the case above. The records of
  the other one stay in the store.
- A pinned copy is deleted once its extent was read back from Usenet
  and `SAFETY_MIN_AGE_SECS` have passed. A catalogue from before that
  moment still says `held` for the extent, and a replay from the restore
  point does not read records that old. The replay checks every `held`
  row against the store at its end and counts the ones without a copy
  in `held_missing_total`; a replay from `0` sets them right. It does
  not clear the collected parts of an upload that is open in a copy more
  than 30 days old (Restore step 2): the ones in this total stay in it
  until the upload is aborted ("After a restore" below).
- A part that left its upload and whose copy `GC_ORPHANS` took after
  the restore point also still says `held`. Nothing can read it again
  (no object or copy adopted it, no open upload lists it, and no write
  whose outcome is not known can name it: the key of its upload is not
  marked, or, when its upload is no longer known, no key of its bucket
  that an upload was begun on is), so the replay
  counts it in `held_dropped_total` instead, and it does not stop the
  restore. The collector closes its row once it runs again, 31 days
  after the replay ended ("After a restore" below). The replay can also
  mark the row `deleted`, when the record of a failed completion names
  the part and the key had an older object. Neither total counts such a
  part once no open upload lists it.
- One id stored under the names of both layouts (`m/<id>` and
  `m/x/<tenant id>/<id>`) is replayed once. The flat name is read
  first, and the tenant name only when the flat one gives no record
  (it does not open, and is then listed under `unreadable`). The tenant
  name is listed under `twins` either way. A write stores its record
  under one name only, so a twin is the trace of a blob that was put
  into `SAFETY` by hand; `catalog-replay.sh` exits with status 2 for it
  (status 3 if it sent a call again).
- An empty bucket that never had a write is not in the records.

## Revoking an access key

```
curl -X DELETE -H @<0600 header file with the bearer> <base-url>/_admin/keys/<access key id>
```

`204`: the key is gone. The Worker first stores `m/rk/<id>` in `SAFETY`,
then deletes the key's row (the wrapped secret with it) and its grants
in one batch. Earlier catalogue exports and D1 Time Travel (30 days)
still hold the wrapped secret, sealed under the KEK like every secret
in them. The next request with the key, signed or presigned (also
a URL presigned before), answers `403 InvalidAccessKeyId`. `404`: no
such key, also for a second call. After a `500` the key may still work,
and its record may already be stored (a later restore then deletes the
key): send the call again until it answers `204` or `404`. Revocation is accepted
under maintenance and during a replay.

`GET /_admin/keys` lists every key: id, kind, status, created time and
its grants (bucket and permission), never a secret, 500 per page in id
order; follow `next` with `?after=<next>`.

An **app password** is a key pair for the WebDAV gateway only: mint it
with `"kind":"app_password"` in the `POST /_admin/keys` body. Its id
starts with `APVL`. The S3 endpoint refuses it (`403
InvalidAccessKeyId`), and the WebDAV entry point refuses every other
key; nothing else about it differs (grants, revocation).

Its secret is wrapped under its own domain (`velmora/app-password/v1`,
not the S3 keys' `velmora/ak/v1`). A Worker built before key kinds
cannot open it, so after a rollback below that build every request
signed with an app password fails (`500 InternalError`) instead of
being accepted as an S3 key on the public endpoint. Rolling forward again
gives WebDAV users their access back. Revoking an app password instead
deletes it for good: its holder needs a new one.

## Granting a key on another bucket

```
curl -X POST -H @<0600 header file with the bearer> -H 'content-type: application/json' \
  --data '{"bucket":"<bucket>","perm":"rw"}' <base-url>/_admin/keys/<access key id>/grants
```

`200` with `{access_key_id, bucket, perm}`: the key now has `perm`
(`rw` or `ro`) on the bucket. A path limit that the key still keeps for
the bucket applies again ("Restricting a managed S3 grant to a path"
below). A second call may repeat the permission or widen it from `ro` to
`rw`. It never narrows it: `rw` to `ro`
answers `409 GrantNarrowingRefused` and changes nothing. A grant never
crosses owners: a bucket whose owner is not the key's principal
answers `409 CrossOwnerGrantRefused` and changes nothing (the check is
in the statement that stores the grant, so a reassignment that commits
at the same time cannot leave one behind; minting a key with
`POST /_admin/keys` answers the same for a bucket of another owner, and
then leaves the new key without that grant). On the admin interface,
to reduce a key's access, revoke it (and mint a new one), because
a revocation has a record and survives a restore, where a narrowed grant
would silently come back wide. A
client that holds one key and creates buckets uses this to open each
new bucket to its key. `404 NoSuchAccessKey` or `404 NoSuchBucket`: no
such key (also a revoked one) or bucket; `400`: `perm` is not `rw` or
`ro`, or the body has another field. Refused with `503` under
maintenance and while a replay is unfinished. The grant is stored in
one statement that writes only while the key and the bucket both exist,
so a revocation or bucket deletion running at the same time never
leaves it behind. Grants are not removed one by one (`DELETE` answers
`405`); revoke the key instead.

Grants, like keys, are catalogue rows only: a catalogue restored from an
export older than a grant does not have it, a widening (`ro` to `rw`)
made after the export is lost the same way, and a replay brings neither
back. Grant the key again after such a restore.

A remote run of `e2e/slice.sh` revokes the keys it made when it exits.

An export, or a Time Travel point, from before a revocation still holds
the key's row. The first call of a replay (`since_ms`) deletes every key
that has a `m/rk/` record before it replays anything. Until then, while
`MAINTENANCE = "restore"` or the catalogue is closed for a replay
(Restore, step 2), a request with a key the catalogue holds also checks
that key against its `m/rk/` record (one `SAFETY` lookup per request,
only then). Calls that create, fill, complete or abort a multipart upload
are refused without that lookup. So a key revoked after the export stays
refused although reads are served, also when maintenance is switched off
too early. A copy that was not closed has no
such protection with maintenance off: never skip the last command of
step 2, and keep maintenance on until the replay has ended (Restore,
step 6). A revocation record is never deleted: every later
replay deletes that id again. The ids the Worker mints are random, so a
new key does not get the id of a revoked one.

Tenants and disabled management tokens (when the build has the tenancy
catalogue) are brought back by the replay itself: its first phases, after
the revoked keys are deleted and the replay is on record as started, and
before any object. Every `m/td/` and then every `m/tc/` record is read,
not only those newer than the restore point: a present row is left as it
is, so the result does not depend on the restore point and a replay can
be repeated. One call reads at most the replay's record limit of names
in all, across the two phases (every name counts, a present row too),
looks up which of them have a row in one query per page, inserts the
missing ones, and answers `200` with the place to go on from, as every
other step does. A tenant record is also held to its row: a `409` with
`tenant_conflicts` means the catalogue holds a tenant's id under another
reference, or its reference under another id. The conflicting tenants
are not written and the saved place of the replay does not move, so the
replay stays unfinished; other rows of the same page may already be
inserted (they are skipped when the call is sent again). Keep
maintenance on and report the ids. A disable is never
undone: no call deletes its row or its record, and a management token
is refused when either exists, so a catalogue restored to before a
disable refuses the token before any replay ran. A tenant id is derived
from the tenant's external reference, so a replay gives each tenant back
the id its buckets are owned by. The management entrypoint serves
nothing under `MAINTENANCE = "restore"` or while a replay is unfinished.
This holds for a PostgreSQL point-in-time restore as for D1 (Restore,
step 2). Start the replay (`since_ms`) and run it to its end on builds
with the tenancy catalogue: a build without it begins at the objects
and restores no tenant state, and it answers `409` to a cursor within
the tenant state, recording nothing.

### Restricting a managed S3 grant to a path

Prefix writes default off. First verify the catalogue has no restricted
keys if any serving or automatic rollback version predates prefix support.
Check the wrapped format across all keys, including disabled ones. Stop
on unknown formats or an incomplete inventory. Keep all writers that
could create the new format fenced throughout that transition.

Only set the Worker variable `MGMT_GRANT_PREFIXES = "on"` once every
reader and rollback target understands the envelope and every writer
preserves the limits. This includes retries and reconciliation. Turning
it off blocks new prefix grants and grant changes on keys that hold a
restricted grant. Existing reads, enforcement, renames and revocation
continue to work.

Use the private management entrypoint. In the grant list of
`POST /v1/tenants/<t>/keys` or `PATCH /v1/tenants/<t>/keys/<k>`, include
`{"bucket_id":"<id>","access":"rw","prefix":"team/reports/"}`.
Use a relative slash-ended prefix of at most 1,024 UTF-8 bytes, without
control characters, empty components, `.` or `..`. Omission on a new
grant gives the whole bucket. Send the full replacement list and current
`if_seq` on a grant change. A retained restricted grant must include its
prefix even with a confirmed token. An explicit parent or sibling prefix
requires confirmation. Read back the management response and check signed
access. The admin interface shows only bucket permissions.

List objects or multipart uploads with exactly one `prefix` at or below
the allowed path. Unfiltered inventory requires a separately authorized
observer. Use single-object deletes. The restricted grant refuses bulk
delete, copy and bucket operations. One restricted grant also refuses
ListBuckets for the whole key, whatever its other grants. Read-only and
temporary key limits still apply. Expiry and IP limits on individual
grants remain unsupported.

Moving a bucket to another owner or deleting it drops its grants, not
their path limits. The key keeps such a limit until its next grant
change, which leaves exactly the limits it names. Until then the
management response does not show the limit and ListBuckets stays
refused. Sending the remaining grant list again clears it, also while
prefix writes are off.

A grant put back through the admin interface in the meantime is held to
the old limit, although that interface answers only the permission. The
management response then shows the prefix. To give the whole bucket, send
a grant list without the bucket, then one that names it without a prefix
and with a confirmed token.

The prefix map is authenticated with the signing secret in a versioned
envelope. A Worker that predates this format cannot serve the affected
key, including its other grants. Never roll back to such a build with
restricted records present. If compatibility is uncertain, fence affected
clients and writers, drain work and roll forward with the catalogue intact.
Check signed reads and sibling denials before reopening.

## Moving buckets and keys to a tenant

```
curl -X POST -H @<0600 header file with the bearer> -H 'content-type: application/json' \
  --data '{"buckets":["<bucket>"],"keys":["<access key id>"],"drop_other_grants":false}' \
  <base-url>/_admin/tenants/<tenant id>/assign
```

Builds with the tenancy catalogue only (elsewhere the route is `404`).
`<tenant id>` is an active tenant (`t_` and 16 hex digits) or `admin`,
which moves objects back. Name 1 to 32 buckets, 1 to 32 keys, or both.
Disabled keys move like active ones.

`200` with `{tenant, buckets, keys, drop_other_grants}`: every bucket
named has `owner` `<tenant id>` and every key named has that
`principal`, in one catalogue transaction. Grants on a moved bucket
held by keys of its old owner that do not move are removed in the same
transaction, so no grant crosses owners after the call. Those keys
get the same response as for an absent bucket. Managed S3 keys get
`403 AccessDenied` and legacy keys get `404 NoSuchBucket`.
The S3 path does no extra
catalogue read for a moved bucket: the owner check uses the rows it
reads anyway.

Errors (nothing is changed, and no record stands for the call):

| Answer | Meaning |
|---|---|
| `404 NoSuchTenant` | no such tenant (or not a tenant id) |
| `409 TenantNotActive` | the tenant is suspended or being deleted |
| `404 NoSuchBucket`, `404 NoSuchAccessKey` | a bucket or key named does not exist (also one deleted or revoked while the call ran) |
| `409 CrossOwnerGrantRefused` | a key that moves holds a grant on a bucket of another owner that does not move; `grants` lists them. Name those buckets too, or send `"drop_other_grants": true` to remove those grants |
| `400 InvalidArgument`, `400 MalformedJSON` | bad counts, a bucket name outside the naming rules, or a field that is not one of the three |
| `503 ServiceUnavailable` | under maintenance, or while a replay is unfinished |
| `503 ServiceUnavailable` (rollback) | the catalogue is behind its rollback stamp: replay the recovery records first |

`503 SlowDown` is not one of these: other reassignments kept committing
first, a replay began, or the stamp raise after the commit failed. The
move may be committed, or a replay may apply it; send the same call
again until it answers `200`.

**The record comes first.** Each call stores an owner change record
`m/oc/<seq>_<request>_<nonce>` before the transaction. `seq` is at least
the time of the call and above the last committed one (kept in `meta`
as `owner_change_seq`); the transaction commits only above it, so
reassignments commit in the order of their records, and it logs its
commit (`meta` row `owner_change:<name>`).

**No replay applies a move the catalogue refused.** Before a record is
stored, the catalogue gets a mark of it (`meta` row
`owner_change_void:<name>`); the batch that commits it (the call's, or a
replay's) removes the mark. A record whose transaction was refused is
withdrawn: one catalogue batch raises the sequence number to its own
(nothing can commit it afterwards, neither a call nor a replay) and
keeps its mark unless its commit is logged; then the record is stored
again marked withdrawn, and the mark goes. Every call first withdraws
every marked record it does not commit itself, and every record above
the last commit: those of earlier calls that failed before the catalogue
answered, wherever they fall among the commits, and withdrawals whose
store failed. So a call that answers `404`, `409` or `200` leaves no
record a replay applies, whatever came before it. A mark whose record
was never stored is kept for an hour (its put may still land), then the
sequence number is raised past it and it goes.

**Rollback stamp.** The route answers `503 ServiceUnavailable` on a
catalogue that is behind its rollback stamp (restored to an earlier
point, see "The rollback stamp"): there a committed move looks like a
failed call's, and withdrawing it would lose it. Replay the records
first. Every batch of a call is held to the stamp counter it checked,
and every call raises the stamp before it answers `200`, also one that
finds the move already done (a `503 SlowDown` there means the move is
committed; a retry raises the stamp and answers `200`).

**After a `500`** the call may or may not have committed, and its record
stands until the next call. Send the same call again until it answers:
it commits that same record instead of storing another one when it is
still the newest, or answers `200` at once if the first one committed.
A replay that runs before any further call applies such a record in its
place in the order. If a replay begins while a call waits for its
transaction and applies its record, the call answers `200`. If the
replay has not reached the record, the catalogue refuses the commit and
the withdrawal alike (a raise of the sequence number then could pass
records the replay has still to apply): the call answers `503`, the
record stays, the replay applies it, and the call sent again after the
replay answers `200`.

**Idempotent.** The same request again answers the same `200` and
stores nothing when the catalogue already holds its result. The bodies
`{"buckets":["a","a"]}` and `{"buckets":["a"]}` are the same request.
A bucket name outside the bucket naming rules answers `400` before
any lookup.

**Replay.** A replay (`POST /_admin/restore`) applies the owner change
records after the generations and tombstones, in name order, which is
the order they committed in. Each sets the owner and principal of the
objects it names (those that exist) and removes the grants of those keys
and buckets that would cross owners. A withdrawn record is skipped, and
so is every record at or below the catalogue's `owner_change_seq`: a
catalogue from an export or a point-in-time restore holds those already
(re-applying one would remove grants made after it), and a refused one
can never commit. The records after the restore point are applied, so
the catalogue ends with the owners it had; one rebuilt from the records
alone (no `owner_change_seq`; each bucket first comes back with the
owner its oldest record names) gets every record. The count is
`owner_changes` in the replay report.

To undo a reassignment, send the inverse call: the same buckets and
keys, to their old owner. That restores ownership only: grants the
forward call removed (those of the old owner's keys that stayed, and
with `drop_other_grants` those of the moved keys) do not come back.
Grant them again (`POST /_admin/keys/<id>/grants`) once the key's and
the bucket's owners match.

## Routine: export

`ops/catalog-export.sh` runs `wrangler d1 export`, compresses the SQL with
zstd, and uploads the parts to `velmora-catalog-export` (create it once
with `npx wrangler r2 bucket create velmora-catalog-export`). Run it from
cron, for example daily. D1 does not answer queries while an export runs.

The script prints the **restore point** in milliseconds. Under `d1/<db>/`,
the parts are named `<restore point>.<attempt>.part-000`, `-001`, and so on.
The script uploads `<restore point>.manifest.json` last. The format 2
manifest lists the attempt, its parts and their checksums. Concurrent
exports at the same restore point do not overwrite each other's parts.
The importer also reads format 1 manifests with `.sql.zst.part-NNN` keys.

Install the pinned Wrangler with `npm ci` in `workers/s3-bridge` before
running either script. They require the local Wrangler version from
`package-lock.json`, Python 3.10 or later with SQLite support, and `flock`.
The importer requires SQLite 3.37 or later. On the same host, run these
scripts as the same user with the same `TMPDIR` so they share
locks: exports lock by source database name, imports by resolved target UUID.

The exporter requires a full remote dump with schema and data. Its Wrangler
arguments are limited to configuration options (`--config`/`-c`, `--env`/`-e`,
`--cwd`, `--env-file`, and `--profile`). It has no single-file SQL size limit,
but refuses an export with any SQL statement over 100,000 bytes,
which D1 cannot import. Its summary gives the longest statement and the D1 file
size along with the snapshot sizes. Set `VELMORA_EXPORT_SIZES_LOG` to append
those measurements as JSON lines. The export warns at 60% of either the
statement limit or the paid plan's 10 GB
[database limit](https://developers.cloudflare.com/d1/platform/limits/).
If the D1 size is unavailable, the export warns, records `database_size_bytes`
as `null` in that log, and still publishes the snapshot.

Wrangler uploads each part by default. Splitting keeps each upload under
Wrangler's 300 MiB limit. `VELMORA_EXPORT_PART_BYTES` defaults to 268435456
(256 MiB) and accepts positive integers up to 300000000. At the default, the
1,000-part limit holds over 268 GB of compressed SQL. To use rclone for
uploads and restores, set `VELMORA_EXPORT_RCLONE_REMOTE` to the name of a
configured remote for the R2 S3 endpoint. On failure, the scripts report
where they kept private transfer logs. URL query strings are removed before
logging, and Wrangler's own disk logging is disabled. Staged SQL and parts
are removed locally even on failure.

Take a fresh export after every deploy that applied a migration. An
export carries the schema of its day and the list of the migrations
that were applied (`d1_migrations`), so an older one can still be
loaded and brought up to date (restore, step 2); a fresh one does not
depend on that.

D1 Time Travel (30 days) is the faster tool when the database still
exists: restore it to a timestamp, then replay from that timestamp.

## Restore

This procedure is for a writable D1 deployment or a separate restore target.
Do not run it against a frozen D1 backup: applying migrations, restoring a
point in time, and arming a replay all write to the database. Production CI
requires an explicit `CATALOG_BACKEND` and only applies D1 migrations for
writable `d1`. For a PostgreSQL catalogue, follow the point-in-time
restore in step 2; its roles, connection file and migrations are in
[the PostgreSQL catalogue schema guide](../pg/README.md).

Deploy a Worker revision with the incomplete-import replay guard before
using the batched importer. The arming SQL also checks the marker, but an
older Worker cannot enforce it on a direct replay call.

**Before running `catalog-replay.sh` or `catalog-check.sh`**, use the
Worker's HTTPS base URL, including any path prefix. Both commands keep
requests on that destination. They ignore extra HTTPS URLs, `connect-to`,
and `resolve` in the curl config and never follow redirects. When `next`
ends a transfer with a configured URL, its TLS and proxy settings stay
with that transfer. Put settings for the Worker after that `next`.
HTTP works only for `127.0.0.1`, `localhost`, or `[::1]`. Those HTTP
requests bypass proxies and ignore the curl config.

For HTTPS, install Python 3 with isolated mode (`python3 -I`) and keep
`catalog_curl_config.py` beside the shell scripts, even without a curl
config. The helper reads the first config in Linux curl 8.5 search order.
Use one supported TLS or proxy option per line. Use full names such as
`cacert`, `cert`, `key`, `proxy`, and `proxy-user`, or supported short
forms such as `-E`, `-x`, and `-U`. Abbreviations, nested configs, and
unsupported settings stop the command before it connects.

Both commands refuse `proxy-pinnedpubkey` even when the pin is correct.
An origin pin (`pinnedpubkey`) checks only the Worker. If your policy
requires proxy pinning, do not use these commands through that proxy.

**Check the outcome before retrying.** If the curl config adds an HTTP
URL, the command skips that URL but can send the intended HTTPS POST
and then exit 1. Check the Worker's logs and restore state first.

1. Set `MAINTENANCE = "restore"` and deploy. Every write now answers 503,
   and the jobs and the cron do nothing.
   Before bringing back an older catalogue, identify every key narrowed
   since the restore point from independent history covering all writers,
   including direct management calls. Revoke those keys on the current
   catalogue with `DELETE /_admin/keys/<id>` under maintenance and verify
   their independent `SAFETY` records at `m/rk/<id>`. Maintenance serves
   reads. Keep callers fenced if history or records are incomplete.
2. Check the age of the copy: the time since its restore point. This
   procedure is for a copy that is at most 30 days old. An older export,
   backup or retained branch can list upload parts that `GC_ORPHANS` has
   collected since ("After a restore" below). Step 4 has a separate rule
   for such an old copy. A new, empty database is not an old copy.

   `GC_ORPHANS = "off"` must be live by now, for a copy of any age
   (rule 1 of "After a restore"). Turning it off does not make an old
   copy an ordinary one.

   Bring the database back, one of:
   - Time Travel: `npx wrangler d1 time-travel restore <db> --timestamp <T>`.
     The restore point is `T` in milliseconds.
   - Export: find the newest complete export with
     `rclone lsf <remote>:velmora-catalog-export/d1/<db>/ --include '*.manifest.json' | sort | tail -n 1`.
     An export from before the manifests is one `<restore point>.sql` object
     (`--include '*.sql'`); it loads too, without checksums.
     The number before `.manifest.json` is the restore point. Set
     `VELMORA_D1` to the source database of the export. Create an empty
     database and set `VELMORA_IMPORT_DATABASE_ID` to its UUID from
     `wrangler d1 info <new db> --json` (use the same Wrangler config and
     environment as the import). Export `CLOUDFLARE_ACCOUNT_ID` for the target
     account. Run `ops/catalog-import.sh <new db> <restore point>`.
     The script resolves the supplied name or binding with the operator's
     config and checks the UUID. It then confirms the same UUID and name in
     `CLOUDFLARE_ACCOUNT_ID` and pins every subsequent D1 call to that account
     and UUID with a private config containing no database names or bindings.
     The pinned calls retain the shell credentials and explicit `--profile`
     and `--env-file` (use absolute paths with `--cwd`), not `--env`.
     A production catalogue also requires `VELMORA_IMPORT_PRODUCTION=yes`.
     The export carries the schema and the list of applied migrations, so
     apply migrations after loading it. Do not run against production without
     these confirmations. The script refuses a non-empty database. It caps
     the manifest at 1 MiB, legacy SQL at 5,000,000,000 bytes, and each part at
     its declared size. It stages at most one extra byte to detect overflow
     (which does not limit bytes already in flight). It also bounds
     decompression by the manifest's SQL size and checks every checksum
     before splitting. Legacy single-file exports have no checksums.

     Restore always uses statement-safe batches, even for small exports:
     table schemas first, INSERTs in foreign-key order, then the remaining
     statements (including indexes and triggers). A dependency cycle is
     refused, as are rows for a self-referencing table that cannot fit in
     one batch. `VELMORA_IMPORT_BATCH_BYTES` defaults to 1,000,000,000 bytes
     and cannot exceed D1's 5,000,000,000-byte file import limit. The script
     proves that every original statement is accounted for and rechecks each
     batch's checksum before loading it.

     Reserve local disk for the download and spool (about another SQL dump).
     The importer checks available space before fetching manifest parts (or
     before splitting a legacy download), using about 2.1 times the SQL size
     or the larger decompression/assembly requirement. It discards compressed
     bytes after verification, the SQL after spooling, and spools as used.

     Before batch 0, a single D1 import checks that the target is still
     empty and marks it incomplete. The marker blocks arming and replay.
     If loading stops before all batches are recorded as loaded, delete and
     recreate the target before retrying. The script never deletes databases.

     Verification counts the idle target in indexed pages of at most 5,000
     rows per query. If a verification query fails or is interrupted, rerun
     the same command with the same source, restore point, and target UUID.
     It verifies the counts saved from the dump without downloading or
     reloading any batches. If the counts differ, delete and recreate the
     target; never skip verification of a known mismatch. The opt-out
     (`VELMORA_IMPORT_SKIP_ROW_COUNTS=yes`) is accepted only on a fresh load
     and prints a warning. A retry cannot clear the marker by skipping.
   - Nothing: create a database. The restore point is `0`.
   - PostgreSQL point-in-time restore (PlanetScale branch restore):
     1. Maintenance first: step 1 is live before anything else, and
        stays on until step 6. Check that no deploy is running.
     2. Restore the catalogue into a new branch (a backup's start or a
        point in time is `T`, in ms; its host: see "Recovery drill").
     3. Bring that branch's schema up to date before the Worker sees
        it: a branch can be older than a migration (the tenancy
        tables `0007`/`0008`, for one).
        `ops/pg-migrate.sh <branch connection file> --pending` lists
        what the branch lacks (exit 3 when anything). Apply it with
        `ops/pg-migrate.sh <branch connection file>`, then
        `ops/pg-migrate.sh <branch connection file> --verify` must pass
        and `--pending` must print nothing.
        If production has the permit pool guard, install it here too:
        `ops/pg-migrate.sh <branch connection file> --permit-guard install`.
     4. Close the catalogue:
        `psql -X -v ON_ERROR_STOP=1 -f ops/pg-restore-arm.sql` as the
        migration role on the branch.
     5. Point both catalogue bindings, `CATALOG_PG_W` (writes) and
        `CATALOG_PG_R` (reads), at the restored branch, the same branch
        for both, and deploy with maintenance still on.
     6. Go on with step 3 (the KEK, if the secret is gone too: the
        records do not open without it), then step 4 from `T`. Step 4
        can take two replays. The first is from `T`. The second is from
        `0`: step 4 asks for it when the first ends with
        `held_missing_total` above 0, and always, after the abort, for
        a copy more than 30 days old. These rules decide whether to go
        on:
        - The last replay that step 4 asks for must end with exit
          status 0, or 4 followed by a successful `catalog-check.sh` (exit 0).
          For a copy more than 30 days old that is never the
          one from `T`: exit status 0 there, with `held_missing_total`
          0, does not end step 4.
        - `held_missing_total` above 0 gives exit status 2. After the
          first replay that alone is no reason to stop: go on as step 4
          says for the age of the copy. After the last replay it stops
          the procedure with maintenance on.
        - Exit 4 on the first of two passes also requires readback after
          the final replay if unchecked extents remain.
        - On a `409 OperationAborted` naming the KEK, keep maintenance
          on and traffic stopped. Restore the required key versions as
          in step 4, discard the cursor and restart the failed replay
          from the same restore point.
        - Anything else stops the procedure with maintenance on, after
          the first replay as after the last: a `409` with
          `tenant_conflicts`, exit status 3, or any other damage.

        One exception, for both replays: when the replay exits with
        status 2 (never 3: a retried call may have lost diagnostics),
        `damaged_total` and `other_bucket_total` are 0,
        `held_missing_total` is 0 too if this is the last replay, and
        the only list that is not empty, apart from `held_missing`, is
        `damaged_unpublished`, go on after resolving
        every entry as that list's notes say (above), and every
        unchecked extent as after status 4: the write was
        not acknowledged, and the key's current state (its live
        object, or 404 after a later delete) is the one its newer
        writes left. Record each entry and its resolution. An entry
        whose write was acknowledged is data loss: stop. Resolve the
        entries of the first replay before the abort and before the
        second replay. The second can leave them out, so its exit
        status 0 does not resolve them.
     7. After step 4 and before step 6: for each tenant created after
        `T`, its reference has its row
        (`SELECT id FROM tenants WHERE external_ref = '<ref>'`), and
        for each management token disabled after `T` its digest has its
        row (`SELECT 1 FROM mgmt_tokens_disabled WHERE token_sha256 =
        '<sha256>'`). Point reads by key only; never count or scan the
        tables.

   Then, for D1 (Time Travel, an export or a new database), bring the
   schema up to date and close the catalogue (a PostgreSQL restore did
   both in its own steps 3 and 4 above):

   ```
   npx wrangler d1 migrations apply <db> --remote
   npx wrangler d1 execute <db> --remote --file ops/restore-arm.sql
   ```

   The first applies the migrations the copy does not have yet (all of
   them on a new database, none on a current copy). The second records
   a replay as started. From then on the catalogue refuses every write
   until a replay has run to its end, whatever `MAINTENANCE` says: a
   deploy that switches maintenance off too early still answers 503.
3. If the Worker secret is gone too: `ops/kek-restore.sh <escrow file>`.
4. `VELMORA_ADMIN_TOKEN_FILE=<file> ops/catalog-replay.sh <base-url> <restore point>`.

   If the Worker answers `409 OperationAborted` and names the KEK, leave
   `MAINTENANCE = "restore"` in place. Keep external traffic stopped.
   The Worker could not open any recovery records, could not authenticate
   tenant state, or lacks a required KEK version. `replay_unfinished`
   stays `true` and the catalogue still refuses writes with 503.

   Restore all required KEK versions from the correct escrow file with
   `ops/kek-restore.sh <escrow file>`. Check `VELMORA_KEK_ACTIVE` on the
   restore Worker. Discard the old cursor. Start a new replay with the
   same command and restore point. Keep maintenance on through step 5.

   The script prints the counts. If it exits with status 2, review the
   damage lists before going on. This replay settles deletes that were under way
   and writes that to the safety bucket. A Worker with
   `SAFETY_READ_ONLY = "on"` refuses it with a 409: that mode is for
   drills, so remove the variable for a restore. For a copy older than 30
   days, abort open uploads and replay from `0` as below before readback.
   Exit status 4 means that no damage was found,
   but `unchecked_total` extents in service have no pinned copy, and a
   replay cannot tell whether their articles were ever posted. A file
   among them may be lost. After most restores of records this is the
   usual end, because a copy is released once its articles are verified.
   Running the replay again, also from a later restore point, does not
   clear it. The same holds after status 2 or 3 while `unchecked_total`
   is above 0: those statuses take the place of 4, and the script still
   prints the number. If `held_missing_total` is above 0, first run the
   replay again from restore point `0`, as said below: until then the
   check does not see the extents that it counts. Keep maintenance on and run
   `VELMORA_ADMIN_TOKEN_FILE=<file> ops/catalog-check.sh <base-url>`. It
   reads each of those extents back from Usenet, so it takes as long as
   downloading them, and it changes no file. Its exit status:
   - 0: every one was read back whole. Go on.
   - 1: check the outcome before retrying, as described above.
   - 2: `lost_files` names the files that are lost: every configured
     provider was asked, and the parity does not cover what is missing,
     or no record has an article plan for it, so that it was never
     posted, and it has no other copy (the replay names those among its
     damage too, except older versions).
     Settle each one before step 6. Of an extent that more than 100
     versions share, `lost_files_unlisted` counts the ones not named:
     while it is above 0, the list is not all that is lost, so do not go
     on by the list alone. Read `unresolved` too: status 2 takes the
     place of 4, and what is said there holds for those files.
   - 4: nothing is known to be lost, but the files under `unresolved`
     could not be read now, or a configured provider is disabled or only
     posts and was not asked. This is not a success. Bring the providers
     back and run it again until `unresolved` is empty. An extent that
     stays there with every provider up may have an article plan that is
     not whole or does not open (the replay lists that one under
     `unreadable`), so that no provider can be asked. Its articles may
     still be on Usenet, but nothing finds them without a plan. If no
     readable plan record can be brought back, settle its files as lost
     ones. `files_total` above the number of `files` means that some
     are not named.

   Before it ends, the check asks again for the extents that a provider
   failed to answer for, and only for those: 6 times, 35 seconds apart.
   `VELMORA_CHECK_ROUNDS=<n>` changes the 6. If a provider will be away
   for longer, a higher number saves the second download, because a new
   run of the script starts from the first extent and reads everything.
   Each round reads all of the extents that are left. What the first pass
   found is printed to stderr before the first wait, so it is not lost if
   the script is stopped then. A replay that is started later ends the
   check. An extent that is `released` in the catalogue has the evidence
   of its verification there, and is not read again.

   - If the copy is more than 30 days old, always replay twice.
     `held_missing_total` does not decide this: it can be 0 while parts
     of an open upload are gone. When the first replay, from the copy's
     restore point, has run to its end, always do both, with writes and
     collection still off:
     1. Abort every open upload, as "After a restore" below says.
     2. Run the replay again from restore point `0`. Do not go on to
        step 5 until this replay ends with `held_missing_total` 0.

     A total above 0 in the first replay is no reason to stop before the
     abort. All other rules for damage, and the rule for exit status 3,
     hold for both replays.
   - Replay from the copy's restore point first: its end checks every
     `held` row against the store. For a copy at most 30 days old (step
     2), leave its uploads open, and run it again from restore point `0`
     only if it ends with `held_missing_total` above 0. That reads every
     record, so it takes longer; it is always correct. A database copy
     older than `SAFETY_MIN_AGE_SECS` is likely to need it. Production
     ships `2592000` (30 days) now, for a temporary hold (#559), and
     development `0`. A younger database copy can need it too, whatever
     the age is: a safety copy can be released and deleted soon after the
     restore point, because its articles were posted long before that, or
     because the age was shorter then. With `0` that can be minutes after
     its post. A released copy that is still in the store, as under
     `EVICTION=paused`, is not counted.
   - Set `REPLAY_READ_AHEAD = "on"` on the restore Worker to enable
     bounded parallel reads and steps of up to 250 records and 1,000
     extents. Unset or `"off"` retains sequential reads and the 50-record,
     100-extent limits. The script prints the running rate after each call.
   - A call that gets no answer is sent again by the script after a
     wait. Leave that wait in place: the Worker may still be at work
     on the call it did not answer.
     If a replay completed after any retry, the script exits with
     status 3, also where this guide expects status 2. A retry can see a later catalogue state and omit damage
     that the lost response reported. Inspect the returned lists, but
     do not treat empty lists as proof that the replay found no damage.
5. Check: `GET /_admin/status` (`replay_unfinished` must be `false`), a
   listing, and a GET of a recent object.

   Reads under `MAINTENANCE = "restore"` are served before the replay
   reaches the owner change records, so a bucket moved after the
   restore point still answers its former owner's keys until then; in
   M1 every move is from `admin` (the operator's own keys) to a tenant,
   so that former owner is the operator.
6. Set `MAINTENANCE = "off"` and deploy, during a hold on the safety
   copies only as "Deploying another setting during a hold" says, under
   "Scrub". Issue access keys again if the
   database was rebuilt from the records alone. Keys revoked after the
   restore point stay revoked (`GET /_admin/keys` to check).

   Grant edits and renames have no recovery record. Step 4 removes the
   keys revoked in step 1. Keep external callers fenced while a prefix-aware
   issuer restores the intended access with replacement keys. Reconcile
   other changes from independent history using the current `seq` as
   `if_seq`. Verify revoked IDs, grant readback, permitted bytes and denied
   sibling access before resuming traffic.

From the first call of the replay to its last, the catalogue itself
refuses every write with 503, also when `MAINTENANCE` is already `off`:
a catalogue that holds a part of the records must not take new writes.
The same holds for the admin routes that change something, the queue
jobs and the cron. If a replay was stopped, run it again to its end.
Starting a replay again makes the earlier one void: a step sent with a
cursor of the earlier one answers 409 and does nothing, and the
catalogue stays closed until the replay that was started last has
ended. A replay that is started while another one has not ended must
start from the same restore point or an earlier one; a later one
answers 409. A database that was brought back without the last command
of step 2 is not closed at once: nothing in it says that a replay is
due. The rollback stamp (below) closes it at the next cron run.

The catalogue refuses the commit as well, not only the request: a write
that was already under way when a replay started answers 503 and
publishes nothing. A DeleteObject in that place answers 503 too; its
tombstone can stay on record, and the replay then applies it. The same
holds at any time for a DeleteObject whose catalogue batch failed
(500): its tombstone stays, and a later replay applies it. The object
the client still sees is then gone after a replay, unless a write was
acknowledged on the key after the failed delete.

No rollback while `restore_state` is `replaying` (`replay_unfinished`
is `true`): do not roll the Worker back to an earlier version, and do
not restore the database to an earlier point without step 2. A Worker
version from before this gate does not read the row and takes writes
into a catalogue that holds a part of the records.

The replay is idempotent. It can be stopped, repeated, or run over a
catalogue that already holds some of the records.

## Record layout

`RECORD_LAYOUT` says under which names the Worker writes **new**
generation, tombstone and article plan records:

| `RECORD_LAYOUT` | Generation | Tombstone | Article plan |
|---|---|---|---|
| `flat` (default, also when unset) | `m/<id>` | `m/del/<id>` | `m/art/<extent>` |
| `tenant` | `m/x/<tenant>/<id>` | `m/x/<tenant>/del/<id>` | `m/x/<tenant>/art/<extent>` |

Every write belongs to tenant `t_0000000000000000` today. The names
under `m/seg/` and `m/x/<tenant>/seg/` are the segments of a segmented
generation record: each holds a run of the extents of one object. A
restore reads a segment only through the generation record that names
it; the recovery copy also sends it to the remote store as a key of its
own, like any other key under `m/`, and before the record that names
it. No build writes them yet. Any other value of the variable refuses to start.

- A record is never renamed or moved: it is sealed under its
  whole name and would not open under another. Only an article plan is
  rewritten, and one that was replaced is in both layouts. Changing the setting
  changes where the next record goes, nothing else. It can be changed
  in either direction until a build has written segments (below); from
  then on `flat` is set only under the conditions of "Turning it off
  again" at the end of this section.
- Every reader reads both layouts whatever the setting says: the
  replay, the recovery copy, the intent sweep, and the lookup of an
  article plan (in the flat layout first, then in the tenant one,
  whatever the layout of the record that names it, because a plan
  can be written after the setting changed and a copy shares the
  extents of its source).
- The replay reads the two listings as one, in id order. A cursor of
  an older build is still read, so a replay can be continued across a
  deploy. Not across a rollback to a build from before segmented
  records: a cursor that stops inside a record carries the `name` of
  that record, which such a build refuses. Start that replay again from
  the beginning; a replay can be repeated.
- The names stay under `m/`, so what is true of `m/` stays true of
  them: the store refuses to delete them, and the recovery copy sends
  them under the same names.
- Revocation records (`m/rk/`) and tenant keys (`m/tk/`) keep their
  names in both settings.
- The directory is `m/x/`, after every other name under `m/` in key
  order, and it holds these records only. The names `m/t/`, `m/k/`,
  `m/u/` and `m/tref/` are left free for records about a tenant itself
  (its state, keys and usage), which are listed and numbered in ways
  that must not meet millions of object records.
- The tenant id is the whole prefix; there is no shard in the name. A
  record is never renamed, and a tenant can be moved from one shard to
  another, so the name holds what does not change. A shard is found
  from the tenant.

Turning it on, in two deploys:

1. Deploy a version that knows `RECORD_LAYOUT`, with the variable unset
   or `flat`. Let it serve until a rollback to an earlier version is no
   longer wanted.
2. Set `RECORD_LAYOUT = "tenant"` and deploy, alone in its deploy.
   From this deploy on the rollback floor below applies.

In production the variable is not set in `wrangler.toml`, and a value
set by hand in the dashboard or with `wrangler deploy --var` is gone
at the next CI deploy. The deploy job writes it from the variable
`VELMORA_RECORD_LAYOUT` of the `production` environment of the
repository (unset, empty or `flat`: flat; `tenant`; any other value
fails the job before the deploy). Step 2 in production:

1. Let nothing else merge to `main` until step 6 has passed.
2. Check that the version that serves production was deployed by a
   run of the tip of `main`: its message is `ci <run>.<attempt>
   <commit>`, and the commit is the tip. If the tip was not deployed
   (its deploy failed or was rolled back), stop: the switch would then
   deploy other code together with the variable.
3. Check that this run is younger than 7 days: the job `deploy
   (production)` takes the release artifact the run built, and it is
   kept for 7 days. If it is older, wait for the next deploy.
4. Check the other variables of the `production` environment that the
   deploy job writes into the config (every variable the step
   "Generate the production wrangler config" reads, including
   `RECOVERY_COPY_PARALLEL_FRESH` and the `VELMORA_*` variables): the run in
   step 5 deploys their values of now, not those of the serving deploy.
   Compare them with what the serving version carries:
   `wrangler versions view <id> --json` lists its variables and
   bindings in full (without `--json` long values are cut). Put
   any difference right, or confirm it is meant, before going on. Then
   set `VELMORA_RECORD_LAYOUT` to `tenant` in the `production`
   environment.
5. Run the job `deploy (production)` of that run again, and that
   job only. Running `deploy-build` again builds a new bundle from the
   same commit instead of deploying the one that this run archived. (A `workflow_dispatch` of `Deploy production` deploys the
   tip of `main` from a fresh build.)
6. Read the deploy log: the step "Generate the production wrangler
   config" names the layout the generated config carries, `tenant`,
   and the deploy message carries the same commit as the version that
   served before. Then check that the job ended green and that the
   version that serves production carries this run's message. A job
   that fails after the deploy rolls back to the version before it,
   but not always: with no version recorded before the deploy, the
   rollback is skipped; when Cloudflare does not confirm just before the
   rollback that this run's version serves alone, the step stops with an
   error and rolls nothing back ("The rollback is not confirmed" in
   `pg/README.md` says what to do then); the pool guard check can refuse
   it; and the rollback command itself can fail.
   A failed job sends the deploy alert only where its settings
   are present, and a failed send is only a warning in the log. So
   after a failed job, read which version serves before taking
   production as restored.
   Nothing else changed.

`wrangler secret list` must show no secret named `RECORD_LAYOUT`,
before and after: the Worker reads a secret where the variable is
absent, a deploy keeps secrets, and the deploy job cannot see them.

What to watch after the switch, in the Worker log:

| Line | Meaning |
|---|---|
| `recovery copy: pass=… retry=… records=… copied=… failed=… refused=… source_unreadable=… pending=… extra=… foreign=…` | a copy pass that did not copy everything: `failed`, `refused` and `source_unreadable` count records. A pass without an error logs the line without those three fields |
| `recovery copy: pass=… retry=… stopped: …` | a copy pass that stopped before its end |
| `dispatch: the sweep of unpublished writes was not sent` | the cron could not send the sweep jobs |

and in `GET /_admin/status`: `write_intents.anomalies`, which must not
go up.

Turning it off again (`flat`) is done the same way, with
`VELMORA_RECORD_LAYOUT` set to `flat` or removed. It does not lower the
floor: the tenant records that were written stay. It is safe until a
build has written segments. A segmented upload of a large object writes
segment records for as long as it runs, which can be days, and no
segment may be written under a flat name. So once a build that writes
segments has been deployed with its writer on, the layout is not set
back to `flat`: the writer is turned off first, and `flat` is set only
when no segmented upload is open.

With the recovery copy on, a pass that finds nothing to send costs 6
list calls here and 6 at the other provider (4 and 4 before), in either
setting, because both layouts are listed. Each of the four sweeps (the
tombstones and the generations of each layout) costs one more call on
each side while it holds records of the last hour, so a pass in the
hour after the setting changed, with fresh records in both layouts, can
cost 8 and 8.

The deploy job holds one rule between the layout and segments. A
generation record above 10,000 extents is a segmented one, so a prod
`MAX_OBJECT_EXTENTS` above 10,000 means segments can be written. With
that in the generated config and the layout `flat` (or
`VELMORA_RECORD_LAYOUT` unset), the step "Generate the production
wrangler config" fails and nothing is deployed: no segment is written
under a flat name. A value that is not a plain number
counts as above. `tenant` with any value passes.

## The rollback stamp

It finds a catalogue that was brought back to an earlier point without
the steps above (a Time Travel restore or an import with the Worker
serving).

- The catalogue holds a counter (`rollback_stamp`). `SAFETY` holds one
  small object per value the counter has reached:
  `rs/<catalogue id>/<counter, 20 digits>`. The objects are only put; no
  delete removes one. The body is the time of the raise in milliseconds.
- The counter is raised by every cron run, and by a write that must be
  covered at once, after its commit and before its `200`. A cron run
  whose raise loses to such a write goes on without a raise of its own.
- A restore takes the counter back and leaves the objects. **A counter
  behind the newest object, or no counter while an object exists, means
  the catalogue was rolled back.** The cron run checks this before it
  does anything else, and before it moves the counter. It checks it
  while a replay is on record as unfinished too. Garbage collection and
  eviction check it themselves before they delete anything.
- When it is found: `GET /_admin/status` shows
  `"catalogue_rolled_back": true` (and `replay_unfinished: true`), the
  cron logs it on every run, every write answers 503, and the jobs and
  the cron do nothing. Reads are served.
- **Way out: the restore above, from step 1.** In step 2 the database
  is already "brought back"; run the two commands. The restore point is
  the time the database was restored to, with one exception: if the
  database came back with a replay on record as unfinished (after the
  arming statement of step 2, `SELECT since_ms FROM restore_state` is
  not `-1`), the restore point is that replay's, not a later one. The catalogue holds
  the records up to that point at most. The route enforces it: a first
  call with a later `since_ms` answers 409 and names the value to send
  (`unfinished_since_ms`, with `margin_ms` 0). A second exception, which
  the route cannot see: if the row is already `replaying` with
  `since_ms` `-1` before you run the arming statement (check with
  `SELECT state, since_ms FROM restore_state` first), the database was
  restored a second time, to a point after an earlier arming and before
  that replay's first call. The time of this restore is then too late:
  take the restore point from the stamp object as described next, not
  from the bookmark time. If the time is not known,
  take the body of the stamp object of the counter the catalogue holds
  (`SELECT counter FROM rollback_stamp`) minus one cron interval, or
  `0`. The last step of the replay sets the counter level with the
  newest object and opens the catalogue.
- Only a replay that is started after the rollback does that. The last
  step of a replay that was started before it answers 409
  (`The catalogue was rolled back after this replay started`) and leaves
  the catalogue closed, whether that replay had ended or was still
  running at the point the database went back to: start a new replay
  with `since_ms`. The route tells the two apart by the time in the
  newest stamp object, so it also refuses in one harmless case: a raise
  that was under way at the moment the replay was started. Start the
  replay again then.
- `CATALOGUE_ID` (default `main`) is the `<catalogue id>` of the keys.
  Two catalogues over one `SAFETY` bucket need two ids. Do not change it
  for a catalogue in use: its objects would no longer be found, and a
  rollback would go unseen. The row keeps the id it was created with,
  so a Worker with another id refuses to use the stamp: the cron run
  fails before it sends a job, garbage collection and eviction retry,
  no stamp is raised, and `GET /_admin/status` shows
  `"catalogue_id_mismatch": true` with `"catalogue_rolled_back": null`.
  Put the id back.
- A new, empty database over a `SAFETY` bucket that already has stamp
  objects of its id counts as rolled back. That is the restore case
  "Nothing"; run the replay.
- A database restored from an export made before this table existed has
  no counter. The same holds: the replay sets it.

What the stamp does not see. In both cases the catalogue is rolled back
to a point after the last raise and before a commit, so counter and
newest object are level and nothing closes:

- **A.** A handler is killed between its commit and its raise. The
  write was not acknowledged. The window ends with the next raise, at
  the latest the next cron run (5 minutes).
- **B.** The raise fails after the commit (the counter cannot be moved,
  or three puts of the object fail). The write is answered `200`,
  because it is committed. The window ends with the next raise that
  succeeds. The cron logs `the rollback stamp was not raised` while its
  own raise fails.
- Writes that do not raise on their own are covered by the cron run
  only: a rollback to a point after the last cron run is not seen.

For all of these the rule stays: after any restore of the database,
run the restore steps above. The recovery records of every acknowledged
PutObject, CompleteMultipartUpload, CopyObject and DeleteObject are in
`SAFETY`, where a database restore cannot reach them, and the replay
brings them back.

### The write fence

Use it when a look at the catalogue has to stay true for a time. The case it was made for is the last look at the uses of an extent before a hold on the safety copies ends (#570).

`MAINTENANCE=restore` alone does not give that. A request reads it once, when it starts, and not when it commits. A CopyObject that was let in before can commit hours later: its client can keep the body open, and the Worker sets it no time limit. None of these signs shows that every earlier write has ended, and neither do all of them together:

| Sign | Why it is no proof |
|---|---|
| A new write answers `503`. | It says nothing of the requests that were let in before. |
| `open_writes` is `0`. | A CopyObject, a delete and a change of the versioning open no write intent. |
| Nothing changed for 20 minutes, or for any other time. | The request waits for its client. |

The fence is a mark in the catalogue. Every write of a client that adds a reference to an extent, or changes which version of a key is seen, checks for the mark in the transaction that commits it. It does so under the writer lock, which raising the fence takes too. So each such write has either committed before the fence, and a look after the fence finds it, or it is refused with `503`. The mark is that of the rollback stamp (`rolled_back_at`), so a request of an older Worker that is still under way obeys it as well. The row `write_fence` in `meta` tells the fence from a rollback.

While the fence stands every write of a client that starts answers `503`, and a job that starts then posts, releases and deletes nothing, also when `MAINTENANCE` is lost. A job that was under way before is not stopped (below). Reads are served. `DELETE /_admin/keys/<id>` still revokes a key, as it does under maintenance, so a leaked key can be shut off at any time. It changes no use.

A request that was let in before the fence can still finish under it when it adds no use and does not change which version of a key is seen. On the S3 API these are CreateMultipartUpload (`200`), AbortMultipartUpload (`204`), a part that is stored as one extent (`200`), and CreateBucket (`200`). The look stays true. The upload can only be completed after the fence is lifted: until then CompleteMultipartUpload answers `503`. On the management plane and under `/_admin` it is the same for the calls that make or change tenants, buckets, keys, grants, presigned addresses, pack plans and usage counts. `/_admin/replan` and `/_admin/evict` change more than that ("What the fence does not cover", below).

One operator does all of the steps and keeps the number. Every caller has the same bearer, so the Worker cannot tell them apart: anyone who has it can lift the fence, and `raise` gives everyone the number of the one that stands.

*After a replay, first.* Keep the hold and stop here when any call of an earlier replay could still be active, however long ago it was sent. In a version of the Worker from before the fence, the mark does not stop such a call: it looks at the state of its replay once, when it starts. Later it can still publish a version or apply a delete, after its replay has ended and while the fence stands, and `lift` then answers `200` for a look that is no longer true. From the version with the fence on, a replay that is over writes no version, delete or floor. It ends no held record either ("Held records", under Bucket versioning), except one it is writing at that moment. It can still add tenant rows, disable tokens and delete revoked keys, which changes no use. But a call goes on in the version it started in, also after a deploy, and nothing shows which one that is. So the rule here is the same for every call. A call of `/_admin/restore` could still be active when one of these is so:

- It got no answer or a `5xx`, also when it was sent again and the second one was answered. `ops/catalog-replay.sh` sends such a call again by itself. It prints `sent again` and ends with status `3`, or with `1` when it gives up.
- The script, or another caller, was stopped before the answer came.
- The output of a replay was not kept, or nobody can say whether another one was run.

A call that got its own `200` or `4xx` from the Worker has ended. For all others nothing shows it: no waiting time, no `complete` from the script, no `"replay_unfinished": false`, and no newer replay, which does not stop the calls of the one before. So do not go on to step 1. Keep the hold, raise the age in time ("Holding every safety copy", 4, under "Scrub"), and report it to Engineering.

1. *Stop new writes.* Set `MAINTENANCE = "restore"` in `wrangler.toml`, leave the settings of the hold as they are, and deploy. During a hold, compare the age and `EVICTION` before and after this deploy, and stop where "Deploying another setting during a hold" says so, under "Scrub". `wrangler versions view <id> --json` must show `restore` for every version that takes traffic. No waiting time is a part of the proof, here or later.
2. *Raise the fence.* Send `{"action": "raise"}`:

   ```sh
   curl -sS -X POST -H @<bearer header file> --data '{"action": "raise"}' '<base-url>/_admin/write-fence'
   ```

   The answer is `{"fence": <number>}`. Write the number down. When there is no answer, send it again: the number stays the same while the fence stands.
3. *Look.* Read the fence and what the look is about in one transaction:

   ```sql
   BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
   SELECT s.rolled_back_at AS fence
     FROM rollback_stamp s JOIN meta m ON m.k = 'write_fence' AND m.v = s.rolled_back_at
    WHERE s.id = 1 AND NOT EXISTS (SELECT 1 FROM restore_state WHERE state <> 'complete');
   -- here the query for the uses, for all extents of the work
   COMMIT;
   ```

   `fence` must be the number of step 2. With another number, or no line, the look says nothing.

   Before a hold ends, also record what it holds, for every extent of the work. It is the only thing to compare with when step 4 goes wrong:

   - the row and the answer of `inspect`, as in part 1 of step 5 under "Dead rows, one and then a few" (`inspect` answers while the fence stands);
   - the copy itself. Read it from the bucket that is bound as `SAFETY`:

     ```sh
     npx wrangler r2 object get '<safety bucket>/x/<extent>' --file <file> --remote
     sha256sum <file>
     ```

     The digest must be the `cipher_sha256` of the row. `inspect` does not do this: it looks for the copy of a `dead` row only, and there only at its size.

   When a copy is missing or has another digest, do not go on: keep the hold and report it.
4. *Do what needs the look*, with `MAINTENANCE` still `restore`. To end a hold, first check that `GET /_admin/write-fence` still answers the number. Then deploy the settings that end the hold, check the version that is deployed, and check the number once more. From this deploy on, only `MAINTENANCE` and the fence keep a new job from releasing and deleting copies. Keep `MAINTENANCE` at `restore` until step 5 has answered `200`.
5. *Lift the fence.* Send `{"action": "lift", "fence": <number>}`. Only the answer `200` with `{"lifted": <number>}` is the proof. The one call that takes the fence down gets it. It says that the fence stood without a break from step 2 to this call, and so that the look was true for all of that time, if nothing happened that the fence does not cover (below). Only then set `MAINTENANCE` to `off`, in a deploy of its own, and compare the age and `EVICTION` before and after it as in step 1. They must stay as step 4 left them.

   Any other answer is no proof, and neither is an answer that was lost. A second call with the same number gets `409`, also when the first one was your own. The `409` does not say when the fence went down, or by whom. A copy from before step 1 can have committed since, while `MAINTENANCE` still refused every new write. Go on with "When a check fails".

*When a check fails.* That is a `409` `WriteFenceLost` or no answer for `lift`, or `null` or another number from `GET /_admin/write-fence` (`write_fence` in `/_admin/status`). Another call lifted the fence, a replay ran, or the database was brought back to an earlier point. The catalogue does not say which, or when. What was read under the fence proves nothing. The same holds when any step has no proof, whatever the reason. Then:

1. Keep the hold. When step 4 was deployed already, put the hold back at once, and leave `MAINTENANCE` at `restore` until that is deployed and checked: a job that starts under it releases no copy.
2. Raise `SAFETY_MIN_AGE_SECS` in time ("Holding every safety copy", 4, under "Scrub"). Leave hours before the first `next_at` of the rows that wait, as it says there: nothing shows that the last job with the shorter age has ended (below).
3. When a replay ran, or may have run, do first what is said before step 1. Then begin again with step 1, and with a new look: what the last one said does not count. `raise` gives a higher number than before. It gives the old one only while that fence still stands, as after a `lift` that never arrived. When the new look has another line, that use has to be proven first. The drill answers `503` until the fence is lifted and `MAINTENANCE` is `off`, so begin again after it.

*When `MAINTENANCE` and the fence were both lost after step 4.* Until the hold was put back, nothing kept a job from working by the settings that end it. Jobs can have released copies, deleted them and written plans before `lift` answers `409`. That answer is true, but it comes too late. The settings of the hold bring nothing back, and they do not show that a copy or a plan is still there. A new look and a new `lift` do not show it either: they are about the uses, and both can pass with the copies gone.

Take both as lost whenever the fence was lost after step 4, unless the list of deployments shows that every version that took traffic since then had `MAINTENANCE = "restore"`. Then do this in place of the three steps above:

1. Put the hold back, with `MAINTENANCE = "restore"`, and check the version that is deployed. Raise `SAFETY_MIN_AGE_SECS` in time, as in 2 above.
2. Raise the fence, so that no new job and no write of a client changes what you are about to check.
3. Check every extent of the work, not a sample, against the record of step 3. Read each copy again and take its digest. Compare the row with its `plan_rev`, `plan_sha256`, `parity_sha256`, `safety_state` and `released_at`, the answer of `inspect`, and the uses.
4. Stop when a copy is missing or has another digest, when a row, a plan or a use is not as recorded, when there is no record of step 3, or when any of this cannot be checked. Leave the hold and `MAINTENANCE` as they are and report each such extent to Engineering. Do not send `arm` or `undo`, and do not write a copy back.
5. When everything is as recorded, that is true for the moment of the check. A job that began while both were lost can still be active and delete a copy after it, and nothing shows that it has ended (below). Report this as well. Begin again with step 1 only when Engineering has agreed to it.

A `409` `WriteFenceRefused` for `raise` means that a replay is not finished or that the catalogue is behind its rollback stamp. Restore first (above). That is a replay, so what is said before step 1 counts before the fence is raised again. When only `MAINTENANCE` was lost and the number is still the same, nothing was lost: deploy `restore` again and go on. To give up without ending the hold, lift the fence, check that `GET /_admin/write-fence` answers `null`, and set `MAINTENANCE` to `off` with the comparison of step 1.

What the fence does not cover:

- **SQL sent by hand.** It takes no writer lock and checks no mark. Send none that writes, from before step 2 until the fence is lifted.
- **A replay.** It writes under a mark of its own. Starting one ends the fence, and `lift` says so. A call of an earlier replay that is still active is another matter: in a version from before the fence it can add a use, or change which version is seen, under the fence, and `lift` does not say so. See "After a replay, first", above.
- **A restore of the database.** One to a time when this fence stood brings its number back, also when the fence was lifted since and writes were made. `lift` refuses when the rollback stamp shows that, but the stamp does not see every rollback (above). So after any restore of the database the look is void: run the restore steps and begin again.
- **A call of `/_admin/replan` (`arm`, `undo`) or `/_admin/evict` that was let in before.** It looks at `MAINTENANCE` and at the fence once, when it starts. It adds no use and no version, so the look stays true, but under the fence it can still change the plan of an extent or delete a copy. Send none from before step 1 until the fence is lifted, and have the answer of every one that was sent earlier. One without an answer counts as a job that was under way (next point).
- **Jobs that were under way when it was raised.** A job looks at `MAINTENANCE` and at the fence when it starts, and before most of its writes not again. One that goes on adds no use and no version, so the look stays true. It can still change the state or the plan of an extent, and release or delete a copy. It does that by the settings it started with, and step 1 leaves those of the hold as they are.

  No time proves that these jobs have ended. A queue job is given up 13 minutes after it began (`JOB_WAIT_MS`), by a timer in its own invocation, and what it has sent by then is not called back. The code relies on the platform to end such an invocation after 15 minutes, and does not check it. After 16 minutes (`JOB_MAX_AGE_MS`) a later invocation in the same isolate drops what a dead one left in memory. That stops nothing that still runs. GC deletes a copy at any age of its job: the catalogue sets no limit there. For a run of the cron and a call to `/_admin` the code has none at all.

Do not deploy a Worker from before the fence ([#598](https://github.com/TogetherWeOwn/velmora/pull/598)) while one stands, except to serve reads (below). It keeps to the mark, but shows it as `"catalogue_rolled_back": true` and has no call to lift it. Deploy a version that has the fence and lift it there. A fence that is forgotten stops every write: once `MAINTENANCE` is `off`, the cron logs `dispatch: the write fence stands` on every run.

*When the newer version does not answer.* The fence is in the catalogue, not in the Worker. It stands until a version that has it lifts it, and any such version can. Do not start a replay for this. It ends the fence, so the look is void, and on a Worker from before the fence it does not bring writes back (below). All of this is for a database that was not brought back. If it was, follow all of "Restore" from its restore point instead.

Check "Rollback floor" below and "Restricting a managed S3 grant to a path" above before deploying older code. Never deploy a Worker that cannot read the restricted keys in the catalogue. Every version deployed here needs `MAINTENANCE = "restore"`. When the look was for a hold, it needs both settings of the hold too, `SAFETY_MIN_AGE_SECS` and `EVICTION=paused`: put them back if step 4 had ended it, and follow "Deploying another setting during a hold" under "Scrub" for each deploy. `wrangler versions view <id> --json` must show all of them for every version that takes traffic. A rollback by hand brings the settings of the version it goes to, so use it only when those are the ones needed. Otherwise deploy the older code with these settings.

1. *Deploy another version that has the fence.* That is the code of any commit on `main` that contains #598. Take the newest one that answered before. When `GET /_admin/write-fence` answers the number, nothing was lost: the look is still true. After any other number, or `null`, go on with "When a check fails". Otherwise go on with the step of the fence that was next. When step 4 had been done and you put the hold back, do step 4 again. Then lift the fence as step 5 says. Its `200` is the proof, whichever version gives it, and writes come back as step 5 says.
2. *When none of them answers, writes stay off* until one does. A Worker from before the fence can serve reads until then. It answers `503` to every write of a client, and `404` to `/_admin/write-fence`. `/_admin/status` shows `"catalogue_rolled_back": true` and `"replay_unfinished": true`: here that is the fence and not a rollback, so leave it. Raise `SAFETY_MIN_AGE_SECS` in time during a hold ("Holding every safety copy", 4, under "Scrub"). Repair the newer version, deploy it, and go on with 1.

*When a replay was run on a Worker from before the fence all the same.* `ops/catalog-replay.sh` ends with status 1 there every time, also after it printed `complete`: such a Worker does not say how many extents are unchecked (`unchecked_total`), and running it there again changes nothing. The fence is gone, and `/_admin/status` shows `false` for both. That is no leave to take writes:

1. Leave `MAINTENANCE` at `restore`. Keep the whole output and the exit status of each run.
2. Deploy the code of a commit that contains [#707](https://github.com/TogetherWeOwn/velmora/pull/707), with the settings named above. It sends `unchecked_total`, and it can answer `ops/catalog-check.sh`, which versions a little older cannot. Run the same command there, to its end. Until such a version answers, writes stay off. For its exit status do what step 4 of "Restore" says: go on only after status 0, or after status 4 and a `catalog-check.sh` that ended with 0.
3. When the look had nothing to do with a hold, set `MAINTENANCE` to `off`. If you still need a look, begin again with "After a replay, first".
4. When it was for a hold, keep the hold and go on with "When a check fails", or with "When `MAINTENANCE` and the fence were both lost after step 4" where that applies. Both come back to "After a replay, first", and the calls of the older Worker count there too: if one of them got no answer or was sent again, or if the output was not kept, stop there. Before `MAINTENANCE` goes to `off` for any reason, check both settings of the hold and read the first `next_at` of the rows that wait ("Holding every safety copy", 4). With `off`, the next job releases every copy that is due, and `EVICTION=paused` does not keep it from that.

## Rollback floor

A Worker rollback (`wrangler rollback <version>`, or the dashboard) can
go to any of the 100 most recent versions. Some of those are older than
the code real data relies on. Never roll back past the floor:

- **Real buckets:** never to a version older than the first one built
  from a commit that contains #71 (`keep generation ids on a key in
  commit order`). An older Worker refuses a PutObject on a real bucket
  but still takes multipart uploads on one, with the ordering bugs #71
  fixed: a recovery record can then sort before the write it should
  follow, and a replay can bring back the wrong generation.
- **With `SERVER_SIDE_COPY=on`:** also never to a version older than the
  first one built from a commit that contains #76 (`harden CopyObject
  retries, replay and rollback repair`). A Worker from before migration
  0005 cannot read a copy, and does not know that a copy shares the
  extents of its source; one from before #76 lacks the fixes to copy
  retries and to the replay of copies. The #71 floor is later than
  #76, so it covers both.
- **Once `PACKED_PLANS=on` has been deployed:** never to a version older
  than the first one that knows `PACKED_PLANS` (migrations 0016 and
  0017). From then on the article plan of an extent can be one value on
  its row (`extents.plan`) and not rows in `articles`. An older Worker
  sees such an extent as one without a plan: it cannot read it from
  Usenet (cold reads answer unavailable), and its post, verify and
  release jobs of that extent fail and retry until they reach the
  dead-letter queue. With the switch on, this is the latest floor, so
  it covers the #71 and #76 floors too. A rollback to a version that knows the switch is safe with the
  switch on or off: off only stops new plans from being packed, and
  every such version reads both forms.

- **Once deploy 2 of "Shipping the gate" (the `PermitGate` class) has
  been deployed:** never to a version from before it; Cloudflare
  refuses it (code 100402). Before that, a version that knows `PERMITS`
  rolls back like any other. See "Permit gate".

- **Once `RECORD_LAYOUT=tenant` has been deployed:** never to a version
  older than the first one that knows `RECORD_LAYOUT`: the first one
  built from a commit that contains #133 (`tenant-prefixed names for
  new recovery records, behind RECORD_LAYOUT`). From then on a
  recovery record can be stored under `m/x/<tenant id>/`. An older
  Worker reads the flat names only:
  - its replay lists `m/g_` and `m/del/g_` and so passes over every
    write and delete recorded in the tenant layout: after a restore
    those objects are missing and those deletes are undone, with no
    error;
  - its replay looks for the article plan of an extent under
    `m/art/<extent id>` only. An extent whose plan was written in the
    tenant layout comes back without a plan and without a report, also
    when its object has a flat record (an extent is posted after its
    object is published; a copy shares the extents of its source). Once
    its pinned copy is released, such an extent cannot be read;
  - with `INTENT_SWEEP=on` it looks for the record of a sliced write
    under `m/<id>` only. For a write whose record is stored and whose
    commit is not in the catalogue (the write stalled or failed after
    the record, or the catalogue was brought back to a point before
    it) it finds none and removes the slices a day after the write; a
    later replay then publishes an object whose data is gone;
  - its recovery copy still sends the tenant records (they are under
    `m/`), but as plain keys: a generation record goes out without the
    two-minute wait and without its article plans first, a plan of the
    tenant layout is not sent when its extent is posted but by the next
    pass, and every pass lists the whole tenant layout (one list call
    per 1000 records, every 15 minutes).

  The store still refuses to delete the tenant records, because they
  are under `m/`. A rollback to a version that knows the switch is safe
  with either value: every such version reads both layouts. Setting the
  variable back to `flat` does not lower the floor, because the tenant
  records that were written stay. This floor is independent of the
  `PACKED_PLANS` floor: the later of the two versions is the floor.
- **Once `BUCKET_VERSIONING=on` has been deployed** (from then on a
  `bucket_versioning` row can exist): never, with writes open, to a
  version from before bucket versioning; it would retire versions for
  good (see the rollback hazard under Bucket versioning). Fix forward,
  or roll back with writes refused. The deploy that turns it on rolls
  back to a release with versioning, which is safe.
- **Once a delete of a `Generation` has been served** (from then on a
  held record can exist; see "Held records" under Bucket versioning): to
  a version from before held records only with `GC_MODE = "off"` in the
  version that is rolled back to, and never to replay with it.
  - Its disposable GC does not know that a delete can still lack its
    tombstone, and takes the bytes in its next run after such a delete. The
    next replay then brings the object back and every GET of it fails. The CI
    auto-rollback does not check this. Production has `GC_MODE = "off"`
    today, so do not turn it on in the deploy that first brings held
    records, or in any deploy that could roll back past them.
  - Its replay reports held records as `unreadable` and ends none, so a
    request that still runs can store its tombstone after that replay.
    Never run a restore replay with a version from before held records.

  These rows are the deletes that still lack their tombstone:

  ```
  SELECT count(*) FROM generations g
  JOIN key_floors f ON f.bucket_id = g.bucket_id AND f.key = g.key
  WHERE g.state = 'deleted' AND g.deleted_by IS NOT NULL
    AND f.unpublished <> 0;
  ```

  The same request sent again settles a row, and so does any later write
  or delete of its key that is acknowledged. The count can include keys
  marked by another write that failed. Keep `GC_MODE = "off"` on any
  rolled-back version from before held records even if this query returns
  0. `MAINTENANCE` stops new requests, not previously admitted generation
  deletes that can still commit after the query unless blocked by a
  standing write fence or active replay, and a standing write fence must
  be lifted before rolling back to a version that cannot lift it.
- **While a write fence stands** ("The write fence"): not to a version
  from before it. That version refuses every write, as it should, but has
  no call to lift the fence. Lift it first. A lifted fence is no hindrance.

Above the floor a rollback is still not free:

- A version from before #538 can put a provider pool over its limit. The
  permit pool guard in PostgreSQL prevents it. Before a rollback by hand,
  run the check in "The permit pool guard" in `pg/README.md`. The automatic
  rollback runs it itself and is refused without the guard.
- A version from before `REAL_DATA_READY` was set refuses PutObject,
  CopyObject and DeleteObject on a real bucket (403), while multipart
  uploads still go through. Clients see failed writes until the
  Worker is rolled forward again.
- The rule of the restore section still holds: no rollback while
  `replay_unfinished` is `true`.
- (Versions from before the recovery records, #64, write no record at
  all; they are below the #71 floor anyway.)

The CI auto-rollback only ever goes back to the version that served
before that run's deploy, which is above the floor once the floor has
been deployed. The floor matters for a rollback by hand. During a hold on
the safety copies such a rollback can end the hold: first read "Deploying
another setting during a hold", under "Scrub".

To find the floor (version IDs are per account, so they are not listed
here):

1. List every version, not only the last 10 that
   `wrangler versions list` shows: `GET
   /accounts/<account>/workers/scripts/<script>/versions?page=N&per_page=50`
   on the Cloudflare API, page by page.
2. A CI deploy carries the message `ci <run>.<attempt> <commit>`. A
   version made by a secret change (`workers/triggered_by` = `secret`)
   runs the code of the version before it.
3. Take the latest floor that applies: the merge commit of #133 (the
   one that brought `RECORD_LAYOUT`) once `tenant` has been deployed,
   else the merge commit of #121 (the one that brought `PACKED_PLANS`)
   once that switch has been deployed on, else the merge commit of
   #71. For each version, oldest first,
   check the commit: `git merge-base --is-ancestor <that merge commit>
   <commit>`. The first version for which it succeeds is the floor. A secret-change
   version takes the answer of the version before it. Treat any other
   version without a CI message (an upload by hand) as below the floor.

## More than one S3 host

`S3_HOST` is always in the `legacy` class. Extra hosts can be `legacy` or
`customer`. Both classes admit every key for now, because there is one
tenant; a later change binds tenants to classes. A request is checked
against the host it was sent to: a signature made for one host is refused
on another, and `CompleteMultipartUpload` names the host it was sent to
in `Location`.
A configured host may not be a subdomain of another configured host so
virtual-hosted requests remain refused.
Customer-class hosts return HTTP 404 for `/_admin` routes and HTTP 403
for bearer-token CreateBucket and DeleteBucket requests.

1. Attach the new host to the Worker as a Custom Domain.
2. Set the GitHub Actions variable `VELMORA_S3_HOSTS` to the full list of
   extra hosts, for example `s3.example.io=customer,archive.example.io=legacy`.
   Use up to eight lowercase hostnames without ports or spaces.
3. Let CI deploy. Check the smoke lines for an HTTP 403 with
   `AccessDenied` for each host. Index 1 is the primary host, followed
   by the extra hosts in list order.

To remove a host, remove its entry from `VELMORA_S3_HOSTS`, let CI deploy
successfully, then detach the Custom Domain.

## Management plane

The management plane is off by default and only reachable through a service
binding to `MgmtEntry`. Enabling it requires production `CATALOG_BACKEND = "pg"`.

1. Set the Worker secrets `MGMT_TOKEN_SHA256_STANDARD` and
   `MGMT_TOKEN_SHA256_CONFIRMED` with `wrangler secret put`, using the
   production Worker config and supplying each value on stdin. Use one
   64-character lowercase SHA-256 hex digest for the corresponding token
   class, or two comma-separated digests (no spaces) during rotation.
   Do not put the hashes in CI variables or pass them on the command line.
   Before switching on, run `wrangler secret list` against that same Worker
   config. It lists names only; both names must be present.
2. Set `VELMORA_MGMT_ENTRY=on` in the GitHub Actions `production`
   environment and follow the switch-only deploy procedure below.
3. From a caller with a production service binding to `MgmtEntry`, send
   `GET /v1/tenants/<tenant-id>` without an `Authorization` header. Expect
   the management plane's HTTP 401 `unauthenticated` response. A 503 means
   the plane is still off or otherwise unavailable. This probe uses no
   token; the console wiring read-back checks end-to-end authentication
   with a 200 for each token class.
   From the same private binding, `GET /v1/readiness` returns
   `200 {"status":"ready"}` with each credential class, including on an
   empty catalogue. It checks the same switch, restore gate and token
   revocations as a tenant read. It requires no tenant and makes no
   changes. Without a token it returns `401 unauthenticated`.

To turn it off, set `VELMORA_MGMT_ENTRY=off` and follow the same deploy
procedure. This writes `MGMT_ENTRY = "off"`; leaving the variable unset
adds no binding. Confirm the serving version shows `MGMT_ENTRY` off or
absent and that a request through the binding gets the off response
(HTTP 503). Do not create a Worker secret named `MGMT_ENTRY`.

For either change, follow the switch-only procedure in [Record
layout](#record-layout): first check the other variables read by the deploy
config generator (including the `VELMORA_*` variables) against the serving
version with `wrangler versions view <id> --json`. Use the next normal
`main` deploy, or rerun only `deploy (production)` of the run for the
tip of `main` while its bundle artifact is still available. Read the `management entry in the generated config:` log
line, then confirm the serving version carries this run's message and
shows the expected value with `wrangler versions view <id> --json`.

### Console downloads

Console download links, and the upload and delete links the confirmed
service token can also ask for (`objects:presign_write`), are off by default.
Before enabling them, verify the
console's production service binding to `MgmtEntry`, set `VELMORA_MGMT_ENTRY=on`,
and configure a customer S3 host in `VELMORA_S3_HOSTS`. The first customer host
must use HTTPS on a custom domain and serve uploaded HTML and SVG with a
sandbox CSP and `X-Content-Type-Options: nosniff`.

Set `VELMORA_MGMT_OBJECTS_PRESIGN=true` in the GitHub Actions `production`
environment and follow the switch-only deploy procedure above. Read the
`console downloads in the generated config: on` log line and confirm the
serving version carries `MGMT_OBJECTS_PRESIGN="true"`. Use the console's
service binding to issue a link for a test object and verify that it downloads
from the customer host.

To stop issuing links, unset `VELMORA_MGMT_OBJECTS_PRESIGN` or set it to
`false` and follow the same procedure. Confirm the log reports `off` and
the serving version omits the binding. Existing links expire within 900
seconds. To retire them immediately, use `DELETE /_admin/keys/<id>` for the
affected tenant's internal key. Do not create a Worker secret named
`MGMT_OBJECTS_PRESIGN`.

## Client settings

For browser uploads on a CORS-enabled endpoint, see [S3 bucket CORS](../../../docs/s3-compatibility.md).
On PostgreSQL, apply the bucket CORS migration before turning on `BUCKET_CORS`.
The switch defaults to `off`. The legacy D1 backend does not serve bucket CORS.

Write with parts of 16 MiB, start multipart at 16 MiB, keep about 16
requests in flight, and give rclone one connection per request:

- rclone, for a tree of files: `--s3-upload-cutoff 16M
  --s3-chunk-size 16M --s3-upload-concurrency 1 --transfers 16
  --s3-disable-http2` (in the remote's section of `rclone.conf`:
  `upload_cutoff = 16M`, `chunk_size = 16M`, `upload_concurrency = 1`,
  `disable_http2 = true`; `transfers` is not a remote key: pass
  `--transfers` on the command line).
  - rclone sends up to `transfers x upload_concurrency` requests at
    once: one PutObject per file below the cutoff, and up to
    `upload_concurrency` parts per file above it. Both are ceilings: a
    multipart transfer pauses between parts to read the next one. `16 x
    1` allows up to 16 requests in flight whatever the file sizes, as
    long as 16 files are being copied.
  - For one large file: `--transfers 1 --s3-upload-concurrency 16`.
  - More than 16 requests at once was not measured.
  - The global `--disable-http2` does the same for every remote of the
    command; `disable_http2` in the remote's section applies to this
    remote only.
- aws-cli, in `~/.aws/config`:

  ```ini
  [default]
  s3 =
    multipart_threshold = 16MB
    multipart_chunksize = 16MB
    max_concurrent_requests = 16
    preferred_transfer_client = classic
  ```

  `classic` keeps these three settings in force: on some instance
  types the default (`auto`) picks the CRT client, which ignores
  `multipart_threshold` and `max_concurrent_requests`.

Why these values:

- **Extents.** One extent holds 16 MiB. A part of 16 MiB is one full
  extent; a smaller part is an extent of its own. With `PACKED_PLANS` on
  (as in production), each extent costs the same catalogue rows and
  queue jobs whatever its size. Usenet articles
  follow the bytes instead (24 for a full 16 MiB extent, one for a tiny
  one), so fewer extents do not cut posts in the same proportion. A
  single PutObject above 16 MiB is stored in slices of 8 MiB (see
  below). With multipart from 16 MiB in 16 MiB parts, a file of 16 to
  95 MiB takes `ceil(size / 16 MiB)` extents. Measured on a test
  deployment, extents per file:

  | File | rclone or aws-cli, these settings | aws-cli defaults (8 MiB) | rclone `--s3-upload-cutoff 95M --s3-chunk-size 16M` |
  |---:|---:|---:|---:|
  | 16 MiB | 1 | 2 | 1 |
  | 17 MiB | 2 | 3 | 3 |
  | 40 MiB | 3 | 5 | 5 |
  | 95 MiB | 6 | 12 | 6 |

  At 95 MiB rclone reaches its cutoff and goes multipart, so that row
  is six parts of 16 MiB, not twelve slices.

- **Concurrency.** One UploadPart of 16 MiB takes 2.0 to 2.3 s through
  the Worker at 4 at once: it is encrypted and stored while it
  arrives. A small PutObject takes about 1.1 s, most of it round trips.
  Both gain from more requests at once. Measured on a test deployment
  from one client host, 256 MiB in 16 MiB parts and 40 PutObjects of
  1 MiB (MiB/s; three deployments for the first and last columns, two
  to seven runs each for the clients):

  | At once | Multipart, S3 test client | aws-cli | rclone `--disable-http2` | rclone default (HTTP/2) | 1 MiB PutObjects |
  |---:|---:|---:|---:|---:|---:|
  | 4 | 15.1 to 18.4 | 17.3, 18.5 | 14.8, 19.3 | 7.1 to 11.0 | 2.6 to 3.1 |
  | 8 | 20.5 to 27.1 | | | 10.7, 16.4 | 4.5 to 5.3 |
  | 16 | 19.6 to 27.8 | 24.0, 28.7 | 32.1, 27.8 | 7.5 to 15.0 | 8.1 to 9.3 |

  No answer was a 5xx, and no client retried. The table is from
  before uploads were stored while they arrive. With that, the S3 test
  client measured on one deployment (three runs each; the other
  columns were not measured again): 24.2 to 29.2 MiB/s at 4 at once
  (1 GiB, five runs), 30.5 to 39.4 at 8, 39.0 to 43.3 at 16, and 3.3
  to 3.7 and 10.2 to 11.3 MiB/s for the 1 MiB PutObjects at 4 and 16.
  - Big parts gain less than small files: the parts in one Worker
    isolate share its CPU, so one part takes about 4.3 s at 16 at
    once. An upload of at most one extent holds a window of a few
    chunks and counts 512 KiB against an isolate's 48 MiB
    `INFLIGHT_BUDGET_BYTES` whatever its length, so the budget does
    not hold such parts back. A slice of a longer upload, a copied
    part and a download count what they hold; one that finds no
    budget waits up to 20 s, then gets 503 `SlowDown`, which clients
    retry. None was refused in these runs.
  - rclone sends all its requests to one host over a single HTTP/2
    connection, and that one connection carries 7 to 16 MiB/s at any
    concurrency. `--disable-http2` gives each request its own
    connection.

A running `rclone rcd` keeps the flags it was started with: a changed
startup command takes effect only when the daemon restarts, and a
restart aborts the copies it runs.

## A PutObject or an UploadPart above one extent

With `MAX_PUT_BYTES` above `MAX_EXTENT_BYTES` (shipped: 99 MiB over
16 MiB), the body of one PutObject or one UploadPart may be larger than
one extent. PutObject defaults to 8 MiB slices. Streamed UploadPart uses
`MAX_EXTENT_BYTES`. An explicit `SLICE_BYTES` sets both sizes, capped at
`MAX_EXTENT_BYTES`. Each slice is one extent. The object has one generation
and one recovery record. The ETag of a PutObject or part is the MD5 of its
body. A part made by UploadPartCopy stays at `MAX_EXTENT_BYTES`.

### Large multipart uploads

The shipped configuration still limits an upload to 10,000 extents. Above
that setting, use the tenant record layout and publish a segmented generation
record. Each segment holds up to 4,096 extents. Complete writes the head only
after the segments are durable, and publishes the selected parts, the live
object pointer and the completion receipt in one catalogue transaction. The
upload revision guards that transaction. Existing records keep their names and
formats. The rollback version must read tenant and segmented records once a
writer has stored them.

The protected deploy generator's `1-tb` profile keeps `MAX_PUT_BYTES`
at 99 MiB, uses 16 MiB slices and admits up to 70,000 extents. Each
of 10,000 parts can hold up to seven extents. The profile sets
`MAX_OBJECT_BYTES` to 1,000,000,000,000 bytes. This setting defaults to
5 TiB and must be at least `MAX_PUT_BYTES`. It applies to new object
writes. A retry of a successful Complete still returns its receipt,
and GET can read objects published with a higher limit. See
[large-upload client settings](../../../docs/s3-compatibility.md#large-uploads).

For a large-upload deployment, size `MAX_OBJECT_EXTENTS` to the configured
part and slice sizes. With 16 MiB slices, 5 TiB takes at most 337,680 extents
across 10,000 parts, including space for a short extent in each part. A
1 GiB GET fan-out setting can cover a 5 TiB response. `MAX_PUT_BYTES`
accepts up to 5 GiB of decoded payload. Leave headroom under the ingress
plan's request body limit for transfer framing. The S3 limit of 10,000 parts
per upload still applies. Before raising the extent limit, drill replay from
R2 through the hosted Worker at the intended extent count. The format limit
of 786,432 extents measures record capacity. Local catalogue publication
and replay tests cover 327,680 synthetic extents.

On an endpoint with a 100 MiB request cap, 99 MiB of decoded data per part
can carry up to 1,038,090,240,000 bytes in 10,000 parts if the framing fits.
For a known-size 1,000,000,000,000-byte file, rclone v1.75.1 calculates
96 MiB parts by default. AWS CLI v2.31.23 and boto3 1.34.46 with
s3transfer 0.10.1 choose 128 MiB parts by default. AWS CLI and boto3 need
an endpoint that accepts that request size or a chunk-size configuration
such as 96 MiB. Size alone does not establish client compatibility or a
successful transfer. A 5 TiB upload needs at least 549,755,814 bytes of
payload per part on average, plus any framing.

- Before its first slice is stored, the request writes one row per
  slice into `write_intents`. The commit removes the rows. A request
  that died leaves its rows, and its slices in `SAFETY`.
- A sliced UploadPart has no recovery record: an open upload is in none
  (see the table at the top). Its commit stores the part and removes
  the rows in one batch, and the request raises the rollback stamp after
  it, before it answers (not with `DEFER_PART_STAMPS` on). If that fails it answers 503
  `SlowDown`; the part is stored all the same, and the client's retry
  replaces it. A client may instead take the part from ListParts, so
  CompleteMultipartUpload raises the stamp again, before the recovery
  record, for an upload that holds a sliced part. If that raise fails
  it answers 503 `SlowDown` and publishes nothing; the upload stays
  open and the same Complete succeeds once the stamp object (`rs/` in
  `SAFETY`) can be written.
- A sliced UploadPart that would take the upload above
  `MAX_OBJECT_EXTENTS` answers 400 `EntityTooLarge` before its body is
  stored. Parts in flight at the same moment are not counted, so
  CompleteMultipartUpload checks again and answers the same.
- A build before this one cannot complete an upload that holds a sliced
  part (it answers 400), and its AbortMultipartUpload leaves the slices
  after the first in `SAFETY` with nothing that collects them. Before a
  rollback to such a build, let the open uploads finish or abort them
  on this one. `SELECT COUNT(DISTINCT upload_id) FROM
  upload_part_extents` counts them.
- The request raises the rollback stamp before it writes its recovery
  record, and once more after the commit. If the first raise fails, it
  answers 503 `SlowDown` and publishes nothing.
- An UploadPart streams each sliced extent to `SAFETY` in batches of
  media chunks. Its admission charge is about 1 MiB regardless of slice size.
  The R2 size and MD5 must agree with the sealed stream before the
  extent can be committed, and the catalogue stores its ciphertext
  SHA-256 for recovery and verification. A sliced PutObject charges for
  one plaintext and one ciphertext slice against `INFLIGHT_BUDGET_BYTES`.

**The sweep** (`INTENT_SWEEP = "on"`, independent of `GC_MODE`) removes
what such a request left. Each cron run sends a job for up to 20
writes, the oldest first, whose rows are a day old or were given up by
their request. The job deletes the slices and then the rows. It deletes
nothing:

- of a write that has a recovery record in `SAFETY`. Its rows are
  marked `kept` and stay;
- while a replay is under way;
- while the catalogue is behind its rollback stamp.

With the switch off nothing is deleted and the rows stay; a later run
with the switch on removes them. Production ships with the switch off:
`waiting_writes` and `oldest_waiting_at` below count what the sweep
would take. Turn it on in `wrangler.toml` after a restore drill on a
deployed Worker has passed.

`GET /_admin/status` shows the table under `write_intents`:

| Field | Meaning | If it stays above 0 |
|---|---|---|
| `open_writes` | write intents younger than a day: PutObject and UploadPart requests that store slices, under way or dead. Other writes, such as a CopyObject, open none, so `0` does not prove that no write is under way | nothing to do |
| `waiting_writes`, `oldest_waiting_at` | writes that are due for the sweep: bytes in `SAFETY` that no object uses | the sweep is off, a replay is unfinished, the catalogue is rolled back, the cron could not send the jobs (it logs `dispatch: the sweep of unpublished writes was not sent`), or the jobs fail (each failed job logs `alert: intent sweep: a job failed and is tried again: class=…`, with the class `catalog`, `blob`, `crypto` or `internal`, and is tried again; a job of any kind that did not end or was dropped logs `job table: a job did not end and was given up` or `job table: a running job was dropped`, which does not name the sweep) |
| `kept_writes`, `kept_slices`, `oldest_kept_at` | writes with a recovery record and without an object in the catalogue: the request died between the two, its publication was refused and the record could not be removed, or the database was restored to a point before the commit and the restore was not noticed | run the restore steps above with a `since_ms` no later than `oldest_kept_at`. The replay reads only the records from `since_ms` (less the margin) on: it publishes those, a refused one too (the first limit under "What a restore gives back"), and its first step removes their rows. A `kept` row whose record is older than that stays, and so does the figure |
| `anomalies` | how often a write was marked `kept`, ever; it does not go down | see `kept_writes` |

These figures describe the catalogue as it is now. In a catalogue that
was never restored, no client was told `200` for a write that is
`open`, `waiting` or `kept`. After a restore of the database that no
longer holds: the rows are those of the restored point, and a write
that is `open`, `waiting` or `kept` there may have been answered `200`
later. Its recovery record is in `SAFETY`, the sweep deletes nothing of
it (the rules above), and a replay that starts before its record
publishes it. A row is never proof that an upload failed.

One such restore is not found by the rollback check: to a point after
the request raised the stamp and before its commit, when the request's
raise after the commit failed and no cron run has raised the stamp
since. The object was answered `200` and is missing from the catalogue.
A day later the sweep finds its record and marks the write `kept`:
treat `kept_writes` above 0 as an object that may be missing until a
replay from `oldest_kept_at` or earlier has run.

**With a restore.** The first step of a replay removes from
`write_intents` every row but the `kept` rows whose record the replay
does not read (a record from before its `since_ms`, less the margin): a
row of an earlier point may name slices that the replay publishes.
Slices of requests that were under way at that moment and never
published stay in `SAFETY` without a row, and no figure counts them.

A Worker version from before this table does not empty it. If such a
version ran a restore, run `DELETE FROM write_intents` on the database
before a version with the sweep is deployed again.

Going back to a Worker version from before this table needs nothing
else: the objects are ordinary generations, which it reads, posts,
verifies and replays. It answers `EntityTooLarge` to a new PutObject
above one extent.

## Full R2 garbage collection

`GET /_admin/gc-dry-run` on the admin host uses the regular admin bearer
and reports the full collector's next page while `GC_MODE` is `off`,
`disposable`, or `full`. It reads the catalogue and R2 without changing
either. Follow `next` as `?after=<cursor>` until it is `null`. Record
`gc_mode`, `scanned`, and `cutoff_ms` for each page. The queue is live, so
the cutoff and catalogue evidence are evaluated again on each request.

Each candidate names the `x/` object in `SAFETY` or the `c/` object in
`CACHE`, whether it currently exists, its queue timestamp, and the
authenticated tombstone ID and timestamps covering each generation that
references it. All timestamps are Unix milliseconds. The queue row,
every generation retirement, and every tombstone must be at least 31 days
old. Each tombstone must match the generation's bucket, key and retirement
time and sort after the generation. The original generation and all its
copy aliases must be deleted, with no open upload reference.
PostgreSQL records the exact tombstone ID for new retirements. Older
retirements rely on a bounded lookup in the recovery store.

The report lists rows kept for missing proof in `held`. This includes
superseded generations and historical or heavily copied extents whose evidence the
bounded lookup cannot prove. A blocked page returns HTTP 409, a `blocked`
reason and no deletion candidates. Stop the preflight on that result or
an error. A catalogue behind its rollback stamp, a replay in progress or
finished inside the grace window, and unsettled recovery records that
could publish another alias all stop collection. A versioning configuration
on any bucket also blocks collection because replay can treat a tombstone
as a versioned delete marker while retaining versions of a copy alias.

`GC_MODE=full` uses that same planner and rechecks the whole page in the
catalogue before issuing any R2 deletes. It handles ciphertext only.
Wrapped keys, article metadata and recovery records remain subject to
their own retention paths. `GC_ORPHANS` retains its independent rules.
Keep full GC off when enabling bucket versioning, across restores and for
31 days after any restore, including one undone before a replay recorded
it. Server-side copy must have used a publication mark since it was
first enabled, so failed copies can be ruled out from the catalogue.

## Upload parts that left their upload

Three things take a part out of a multipart upload for good: the part
is uploaded again under its number, the upload is aborted, or
CompleteMultipartUpload leaves the part out of its list. Such a part
was never posted. Its ciphertext stays in `SAFETY` (`x/<extent id>`),
and `GC_MODE` takes it only in a disposable bucket.

`GC_ORPHANS = "on"` (its own switch, in every bucket, whatever
`GC_MODE` says) deletes these copies and nothing else. The copy of an
extent goes when all of this holds in one batch of the catalogue:

1. the extent has an open `delete_safety` row in `gc`. For an extent
   that is still `staged`, only the three writes above queue one, in
   the batch that takes the part out of the upload, dated with that
   moment;
2. that moment is 31 days ago or more;
3. the extent is `staged` and has no generation: no object was ever
   made of it;
4. no `generation_extents` row names it: no object and no server-side
   copy reads it;
5. no part of an open upload names it. An upload in progress keeps
   every part it lists, however old it is;
6. no replay is under way, the catalogue is not behind its rollback
   stamp, and the last replay ended 31 days ago or more ("After a
   restore" below);
7. no key that could still get an object made of the part has a write
   whose outcome is not known (below).

**Why 31 days.** Nothing a request or a job does brings a dropped part
back: its extent id is never issued again, and only an open upload
that lists an extent can publish it. A database taken back to before
the drop does list it. D1 Time Travel reaches 30 days. For PostgreSQL,
check the actual PlanetScale backup and WAL retention and the age of
any protected backup or retained branch. Use only restore sources
within 30 days for the normal restore procedure while collection is
enabled. The 31st day is the margin between clocks. A database taken
back to before collection still has the part dropped with its row
open, and the collector deletes the absent copy once more.

**A write whose outcome is not known.** CompleteMultipartUpload stores
its recovery record, which names the parts it was given, before its
batch runs. If the batch does not run and the record cannot be removed
either, the request answers 5xx, the upload stays open, and the record
stays: a replay would publish it. The catalogue marks the key before
any such record is stored (`key_floors.unpublished`), and only a write
or a delete of the key that was acknowledged takes the mark away. While
the key of an upload is marked, the collector leaves the parts of that
upload. For a part that was uploaded again, and for the slices after
the first of a part above one extent, the catalogue no longer knows
the upload: those wait until no key of their bucket that an upload was
ever begun on is marked. The catalogue asks that of a bucket once a
day at most and keeps the answer for that day (`scan_cursors`, key
`orphans:bucket:<bucket id>`, value `clean:<time>` or `marked:<time>`
in milliseconds). A key that is marked after a bucket was found clean
holds nothing back that day, and need not: its record was stored then,
from a part list that a part dropped 31 days earlier is not in. The
marked keys:

```
npx wrangler d1 execute <db> --remote --command \
  "SELECT b.name, f.key, f.floor_id FROM key_floors f JOIN buckets b ON b.id = f.bucket_id WHERE f.unpublished <> 0"
```

A delete of a `Generation` (DeleteObjects) that ended after its batch and
before its tombstone was stored leaves the same mark. The object is
deleted in the catalogue, its record is only held, and a rebuild brings
the object back. So its bytes stay while the key is marked:
`GC_MODE=full` stops at any marked key, and `GC_MODE=disposable` passes
over the extents of every deleted object of a marked key and looks at
them again an hour later. The client's same request sent again ends
this, and so does settling the key as below.

To let the parts go, settle the key: PUT the object again, or DELETE
the key (a delete of a marked key stores a tombstone also when the key
has no object). The parts of that key's upload go with the pass after
that. The others go with the first pass after the answer about their
bucket is a day old. What holds a bucket's parts back now:

```
npx wrangler d1 execute <db> --remote --command \
  "SELECT k, v FROM scan_cursors WHERE k LIKE 'orphans%'"
```

`orphans:bucket:<bucket id>` = `marked:<time>` means the parts of
unknown uploads in that bucket wait for a marked key, as found at that
time. `orphans` is the position of the scan (`rest:<time>`: the next
pass starts then).

The `wrangler d1` commands above are for a D1 catalogue. For PostgreSQL,
check marks in a verified catalogue snapshot, using the same join and
`unpublished <> 0` predicate. Read the current scan position on the
active PostgreSQL catalogue with a read-only role and an indexed
lookup (`WHERE k = 'orphans'` or `WHERE k = 'orphans:bucket:<id>'`).

**Before turning it on.**

1. A record stored before the catalogue had `key_floors` (migration
   0007) set no mark. Such a record names only parts that were stored
   before it. This must print 0:

   ```
   npx wrangler d1 execute <db> --remote --command \
     "SELECT COUNT(*) FROM extents WHERE state = 'staged' AND created_at < COALESCE((SELECT CAST(strftime('%s', applied_at) AS INTEGER) * 1000 FROM d1_migrations WHERE name = '0007_key_floors.sql'), 9007199254740991)"
   ```

   A database with no row for that migration in `d1_migrations` (it
   was applied by hand, or the database was imported) counts every
   staged extent: put the time the migration was applied in place of
   the subquery.

   The Worker version that came with that migration is the first one
   that sets the mark. A version from before it may have served for a
   while after the migration was applied, and serves again after a
   Worker rollback: put the time from which only versions with the
   mark have served in place of `applied_at` when it is the later one.

   On PostgreSQL use a verified catalogue snapshot and the time from
   which only Workers that set the mark have served. The D1 migration
   ledger is absent from the PostgreSQL catalogue. In the snapshot run
   `SELECT count(*) FROM extents WHERE state = 'staged' AND created_at < :cutoff_ms`,
   where `cutoff_ms` is that time in Unix milliseconds. For a cutover
   snapshot, verify there has been no restore or pre-mark writer since
   the snapshot. Keep the unindexed count off the production primary.

   If it does not, leave the switch off until every key that had an
   upload before that time has been written again: PUT an object
   to it, and DELETE that object after if the key should hold none. A
   DELETE alone is not enough there: such a key carries no mark, and
   on a key with no object and no mark a delete stores nothing, so the
   old record would stay the newest one of the key.
2. Run it on a deployed test environment, with `GC_ORPHANS = "on"`
   and `GC_MODE` off there: with `GC_MODE=disposable` the older
   collector deletes a dropped part in a bucket flagged disposable as
   soon as it is dropped, and the run would show nothing about this
   one. Abort an upload, upload a part twice and keep one upload open.
   Then delete the row `orphans` of `scan_cursors` on that environment
   (the scan rests a day after a pass, and a database used before may
   hold a row from then) and wait until the row is back and reads
   `rest:<ms>`: the collector has then made a pass since the parts
   were dropped (the first cron run of a new deployment can be a
   quarter of an hour away). The copies of the dropped parts are still
   in `SAFETY` (`x/<extent id>`): the grace period holds them. Then
   date the `gc` rows of the dropped parts 31 days back, delete the
   row `orphans` again, and wait for a cron run. Then see both: the
   copies of the dropped parts are gone from `SAFETY` and their
   extents say `deleted` with the `gc` row closed, so the collector
   did run; and the open upload completes and reads back.

**What it costs.** While nothing is due, one row read per cron run. A
pass reads the open `gc` rows in windows of 500, oldest first, and a
job takes at most 100 parts; each part is one delete in `SAFETY` and
three rows written (the extent, the usage counter, the `gc` row), plus
one row per job for the position of the scan. After a pass over every
due row the next one starts a day later. With `GC_MODE` off the rows
of deleted and replaced objects stay open, and every pass reads them
again: one row read for each, plus one for its extent, once a day. The
parts whose upload is no longer known (point 7) need one statement per
bucket that reads every row of `uploads`, about two rows read per
upload ever begun. It runs once a day per bucket, whatever the number
of parts and jobs, and also while a marked key holds such parts back:
those are then refused for the rest of the day without another read of
the uploads. Two jobs that run at the same moment on an answer that is
a day old both ask: the read is then done once for each of them.

**After a restore.** A restore from within the normal window can still
return to an earlier branch of the catalogue's history. That branch
may list in an open upload a part that was dropped and collected on
the history that was kept. So the collector deletes nothing until
31 days after the last replay ended
(`SELECT state, finished_at FROM restore_state`): a catalogue that was
taken back takes no write before a replay has run to its end, and by
then every state of a history left before it is out of reach.

It cannot see a restore that was undone before the replay after it
ended, or in the minutes after it ended and before the next cron run
raised the rollback stamp: the catalogue that is brought back holds no
trace of the time it was away. So two rules stay as well, for every
Time Travel restore, also one that undoes another, and also one that
the rollback check did not report:

1. Before starting a production restore, ship `GC_ORPHANS = "off"`
   through the protected deploy workflow and verify the live setting.
   Keep the setting off in `main` across deployments for 31 days
   after the last restore. A dashboard override alone is lost on a
   deploy from checked-in configuration.
2. run the replay to its end before the switch goes back on. A restore
   can take away the mark of a write whose outcome is not known while
   its record stays; the replay publishes such a record and takes its
   parts into the object, so they are not collected.

A restore from an older export, backup, or retained branch (one more
than 30 days old, outside the normal procedure while collection is
on) can list parts that have already been collected. How the replay
counts such a part depends on its row:

- `held`: in `held_missing_total` while an open upload lists it, and in
  `held_dropped_total` once nothing can need it.
- `deleted`, which the replay itself sets when the lingering record of a
  failed completion names the part. If the key had an older object, the
  part is in `held_missing_total` while an open upload lists it, and in
  neither total after the abort. If the key had none, the replay takes
  the part into the object of that record, and neither total counts it
  while the upload is open.

A completion refuses a part marked `deleted` (`InvalidPart`), but not
one whose row still says `held`: once writes are open, a client that
completes such an upload gets an object whose bytes are gone, in place
of the one the key had. Only the abort prevents that. So after such a
restore keep writes and collection off. When the first replay of Restore
step 4 has ended, abort every upload that is open in the restored
catalogue (`SELECT id FROM uploads WHERE state = 'open'`, served by
`uploads_open`) before reopening writes, also when `held_missing_total`
is 0; clients start those uploads again. The public AbortMultipartUpload
answers `SlowDown` in restore maintenance. As the migration role, in one
transaction per upload (`<id>` the upload id, `<now>` the time in Unix
milliseconds), run the batch the abort runs. Each statement acts only
while the upload is still open, so running it again changes nothing:

```
BEGIN;
INSERT INTO gc(extent_id, action, due_at)
  SELECT p.extent_id, a.action, a.due_at FROM
    (SELECT extent_id FROM upload_parts WHERE upload_id = '<id>'
     UNION ALL SELECT extent_id FROM upload_part_extents WHERE upload_id = '<id>') p
  JOIN extents e ON e.id = p.extent_id
  CROSS JOIN (SELECT 'delete_safety' AS action, <now> AS due_at
              UNION ALL SELECT 'shred_key', <now> + 86400000) a
  WHERE e.state = 'staged'
    AND EXISTS (SELECT 1 FROM uploads WHERE id = '<id>' AND state = 'open');
DELETE FROM upload_part_extents WHERE upload_id = '<id>'
  AND EXISTS (SELECT 1 FROM uploads WHERE id = '<id>' AND state = 'open');
UPDATE uploads SET state = 'aborted', revision = revision + 1
  WHERE id = '<id>' AND state = 'open';
COMMIT;
```

Then, with writes and collection still off, run the replay again from
`0`. `held_missing_total` must be 0 before writes reopen; while it is
not, stay in maintenance and find out what still needs the parts listed
in `held_missing`. A collected part of an aborted upload now counts in
`held_dropped_total` if its row says `held`. One that the replay marked
`deleted` on a key with an older object is in neither total, so a
`held_dropped_total` of 0 does not mean that the abort failed. A client
that completes an aborted upload later gets `NoSuchUpload`.
A catalogue rebuilt from recovery records alone does not know the
parts that were not collected yet: their copies stay in `SAFETY`.

With the switch off nothing is deleted, and the rows stay for a later
run with the switch on.

## Object deletion and recovery copies

An accepted object deletion removes the live object pointer. A
server-side copy can continue to reference the same extents. The
catalogue queues GC when the last live generation stops referencing
an extent and no open upload uses it. With `GC_MODE = "off"` those
rows stay queued. `GC_ORPHANS` covers only dropped upload parts
and removes their `SAFETY` blobs. The production `CACHE` bucket's
configured lifecycle expires blobs 30 days from storage, independently
of the object deletion time. Check the live R2 lifecycle before quoting
its retention.

The live PostgreSQL catalogue stores each wrapped FileKey in
`extents.wrapped_file_key`. Single-document generation records under
`m/g_…` embed those wraps, including in each copy's manifest. For a
segmented manifest the wraps are in `m/seg/…`, and the head holds the
bucket key wrap and the segment digests. Tenant layout stores those
record types under `m/x/<tenant>/`. The tombstones in `m/del/` carry
the object name and deletion order. The plans in `m/art/` and their
addenda carry article locations. Tombstones and plans contain no
FileKey wraps. Retain the deletion order until recovery can no longer
resurrect an older generation of the key.

The off-site recovery store retains versions of the copied records.
Its Worker credential has no delete permission. A delete marker or
the disappearance of a record from an ordinary listing leaves older
versions retrievable. A purge must account for all versions and for
any exported recovery kits that contain the wraps. Posted Usenet
articles remain as ciphertext. A FileKey wrap remains usable by
anyone who can unwrap its bucket key.

For bucket erasure, account for all copies of the bucket key wrap,
including bucket rows, generation records and access exports. The
usual bucket-delete route refuses a bucket that has held data.

The current production PlanetScale schedule retains backups for two
days. Point-in-time recovery retains WAL from the
oldest available backup onward. Protected backups, custom policies
and restored branches can retain older rows. Check the live policy
and outstanding copies before quoting a deadline. Hyperdrive uses
uncached catalogue queries in production. The frozen D1 catalogue
and any retained catalogue exports or cutover snapshots have their
own expiry and can still contain pre-cutover wraps.

## Bucket versioning

A bucket opts in with PutBucketVersioning (`Enabled`, later
`Suspended`; never back to unversioned, and `MfaDelete` is
`NotImplemented`). Only the PostgreSQL catalogue serves it: on D1 the
`?versioning`, `?versions` and `versionId` requests answer
`501 NotImplemented`. A bucket that never opted in answers as before.

**The switch.** PutBucketVersioning is served only with the Worker
variable `BUCKET_VERSIONING=on` (on PostgreSQL; `on` on D1 fails the
Worker's start, as `BUCKET_CORS` does). Absent or `off`, it answers
`501 NotImplemented` and stores nothing. Everything else does not wait
for the switch: GET `?versioning`, ListObjectVersions, `versionId`
reads and deletes, and every write and delete follow the bucket's
stored `bucket_versioning` row whenever the catalogue has versioning.
A Worker deployed with the switch off therefore keeps the versions of
any bucket configured later. Turning it on is a separate, later
configuration deploy, and it is the floor event below: its own
rollback target (the release deployed with the switch off) already
understands versioning, so an automatic rollback of that deploy is
safe. Leave `wrangler.toml` without the variable (absent is off);
set it for the deploy that turns it on.

Versions are catalogue rows. A noncurrent version is a `generations`
row with `state = 'live'` that the `objects` pointer does not name, so
its extents stay in service; a delete marker is a row with
`state = 'deleted'` and `delete_marker = 1`, and no extents. A
noncurrent version counts in the usage counters as a live object
(`live_objects`, `live_bytes`); a marker does not. A delete without a
`versionId` stores a tombstone record under the marker's id before the
batch, as any delete does. A delete with `versionId` stores no record.

**Refused deletes.** A delete reads the bucket's status before its
batch. When versioning is configured in between, the unversioned batch
is refused (DeleteObject and DeleteObjects answer `SlowDown` for the
key, a conditional DeleteObject `501`, a key of DeleteObjects with an
`ETag` `NotImplemented`) and deletes nothing. A retry of
a plain delete leaves a marker; a retry of a conditional delete gets
`501` again, as every conditional delete on a bucket with versioning
configured does. Residual: a delete that was refused or lost keeps its
tombstone record, as a lost delete does without versioning, and a
replay of the records may apply it. The same records always replay the
same way. While the bucket is `Enabled`, the replay puts a numbered
marker over the key's retained version: nothing is lost, the version
stays readable by its id, and deleting the marker by its version id
restores the object. While the bucket is `Suspended`, the replay puts
a null marker that replaces the key's null version, as a Suspended
delete does: the null version is retired and deleting the marker does
not bring it back. Numbered versions of the key are kept either way.
A key of DeleteObjects with a `Generation` has no such residual: it is
answered `NotImplemented`, and what it can leave is a held record.

**Held records.** Under `m/del/` there are also records of version 2, from
deletes of a `Generation` (`docs/conditional-writes.md`, "Deleting one
generation"). They delete nothing. A restore's replay ends each one it
meets, as a tombstone or as void, so it writes to the safety bucket. Only
the catalogue that will be in service may decide that. A replay into any
other catalogue on the same bucket has to run with
`SAFETY_READ_ONLY = "on"`, as the production drill does: it leaves the
records as they are, counts them (`undecided_deletes`) and never opens its
catalogue for writes. Do not replay with a Worker from before held
records (see "Rollback floor"). By default replay scans from one hour
before the restore point (`margin_ms`, default one hour), which is not a
request-lifetime bound: a held record is stamped before awaited storage
and catalogue calls, so a request that is still running can hold an older
record. Where outstanding requests can predate that window, pass a larger
`margin_ms` or an earlier `since_ms`; `undecided_deletes` counts only
held records within the scanned window and does not prove that older held
records were settled.

**Restores.** A PlanetScale point-in-time branch restore (the
production restore path) keeps every version and marker: they are
rows. A replay of the R2 records keeps versions only where the
catalogue it replays into already has the bucket's versioning
configuration (`bucket_versioning` is not in the records). There a
replayed PUT replaces what a PUT under the current status replaces
(nothing while `Enabled`, the null version while `Suspended`) and is
stamped as a numbered or null version, and a replayed tombstone
becomes a delete marker only when its id sorts above every version and
marker the key lists: an older tombstone changes nothing (it neither
adds a marker nor retires a version), as an older delete never wins
over a newer write. An older replayed PUT is refused the same way. The
status used is the one at replay time, not the one at the original
write: replayed while `Suspended`, a version written while `Enabled`
becomes the null version and the key's next replayed write replaces
it, so set the bucket `Enabled` before a replay to keep every replayed
write as a version. Into a catalogue without the configuration, for example a fresh
one, a replay restores each key to its newest generation as on a
bucket without versioning: a replayed PUT retires the generation it
replaces, its extents are collected, and a replayed tombstone deletes
the key. Restore a bucket with versioning from a branch; replay only
the records after the branch's restore point.

**Known limit of record replay.** A permanent version delete
(`versionId`) and the removal of a delete marker store no R2 record.
A replay of the records after a restore point can therefore publish a
version that was deleted for good after that point, or bring back a
marker that was removed, under any later write of its key. A replay also drops every delete marker under
a newer version of its key, since an older tombstone changes nothing:
after the versions above it are deleted by `versionId`, the replayed
key serves the version the marker hid. This must have a record before the GC of
deleted versions is enabled (#382); until then, check the versions of
a replayed bucket against what its owner expects.

**Deploy order.** Apply and verify PG stage 0014 before deploying the
Worker that returns multipart SHA-256 checksums. Part evidence is
bound to the extent id, so an older Worker can replace a part without
carrying its checksum forward. D1 Workers keep the ETag-only multipart
response. The SQLite twin exercises the PG schema in native tests.

Apply and verify PG stages 0015 (`bucket_versioning`,
`generations.versioned`, `generations.delete_marker`) and 0016 (the
partial indexes `generations_versions` and `generations_null_versions`,
built `CONCURRENTLY` outside a transaction) before deploying the
Worker that serves versioning. That Worker reads `bucket_versioning`
in every write batch and in the GET lookup, so on a catalogue without
0015 every write and read fails. Without 0016, ListObjectVersions and
version lookups scan the superseded history of a key, and a `null`
lookup the numbered versions above it. D1 Workers do not read either
stage. The SQLite twins exercise the PG schema in native tests.

**Rollback hazard.** Once any `bucket_versioning` row exists, never
roll the Worker back below this release while writes are open. With
the switch, the first row can only appear after `BUCKET_VERSIONING=on`
has been deployed, so the floor is the deploy that turned it on:
after it, roll back (by hand or by the CI rollback after a failed
smoke) only to a release with versioning, or with writes refused. An
older Worker ignores `bucket_versioning` and the new columns: its PUT
on a key of a bucket with versioning `Enabled` retires the current
version for good (and its extents are collected) instead of keeping it
as noncurrent, and its DELETE retires the current version instead of
writing a marker. Those versions cannot be brought back short of a
branch restore. Fix forward instead, or roll back only with writes
refused (maintenance) until a release with versioning serves again.
Reads on an older Worker are safe: a noncurrent version stays `live`
and invisible (its extents stay in service and keep counting in
usage), and a delete marker is invisible.

An older Worker's PUT under `Suspended` writes an unstamped
generation (`versioned = 0`) without retiring the existing null
version, which can leave two live null versions of one key. The
current release tolerates that: `versionId=null` and ListObjectVersions
name the newest of them only, and the next PUT under `Suspended` or
delete of `versionId=null` retires all of them, the older ones first,
so that extents they share leave service with the newest.

**Cost.** `generations_versions` holds every live generation and
marker, and `generations_null_versions` every live null version and
null marker (in a bucket without versioning, every live generation):
two more index entries per PutObject, CopyObject and Complete, and two
removals when a generation is retired. A write batch probes the
newest listed id of the key (which orders a new version after every
listed one) and the key's null versions, each one index probe.

## Packed article plans

The article plan of an extent (where its ciphertext is on Usenet) is
either one row per article in `articles`, or one value on the extent's
own row (`extents.plan`, migrations 0016 and 0017). Packed, a 16 MiB
extent keeps under 1 KiB of plan in the catalogue instead of about
11 KiB, and its posting writes two rows instead of three per article.
Every reader takes both forms. The recovery records do not change: the
record of a plan (`m/art/<extent id>`) lists every article in both
cases, so a replay rebuilds either form from it.

To turn it on:

1. Apply the migrations and deploy with `PACKED_PLANS` unset (off).
   This is the first version that reads a packed plan.
2. In a later deploy set `PACKED_PLANS = "on"`. From then on:
   - a new extent's plan is stored packed;
   - a replay stores the plans it restores packed;
   - each cron tick packs up to 50 older plans and deletes their rows.
     Only a plan whose articles are all posted is packed; one that is
     still being posted is packed by a later tick.
3. A large backlog of older plans is packed faster by hand, 1 to 500
   extents a call:

   ```
   curl -sS -X POST -H @<bearer header file> '<base-url>/_admin/pack-plans?limit=500'
   ```

   The answer is `{"looked": n, "packed": n, "end": bool}`. Repeat until
   a call answers `"end": true`: the pass has been over every extent
   that has article rows. Rows that are left belong to plans that are
   not posted in full yet (`SELECT COUNT(*) FROM articles`).

Packing an older plan writes one row for the extent and one per article
row it deletes. The route answers 409 while the switch is off and 503
in restore maintenance. See "Rollback floor" before turning it on.

A packed plan carries a digest of itself and of its extent's id, and a
value that does not match it is never read as a plan: every read of
that extent fails instead. The schema keeps a plan on an extent in
service, so such a value is not dropped by hand. The replay (below)
replaces it: for each extent of a record it reads the stored plan, and
one that cannot be read gives way to the plan in the extent's record.
A plan that reads is left as it is.

## Release by the verify job

`RELEASE_AT_VERIFY = "on"` lets the verify job whose round passed release
the pinned copy itself when `SAFETY_MIN_AGE_SECS` is already over at that
moment (always, when it is `0`). The release job would ask the same
backbones the same question a moment later; with the switch on that
second round of `STAT`, its job and its writes are not made.

- What a release needs is the same: every article present on
  `REQUIRED_BACKBONES` backbones that count, by checks recorded under the
  claim of the job that releases, and the full read on record. The
  catalogue refuses anything less, whichever job asks.
- "Recorded under the claim" is told by the lease token each
  verification row carries (migration `0026_verification_claim.sql`;
  apply it before the Worker that writes the column), not by its time:
  a claim made in the millisecond an earlier one recorded a pass does
  not count that pass. A row from before the column is never presence
  for a release, though a full read stays on record. A check that ends
  in the millisecond of another row of its backbone, and that the
  catalogue does not keep beside it, is no evidence: the job hands the
  release to the release stage, which asks again a millisecond later.
- A backbone the releasing verify job did not ask itself is asked with
  `STAT` in that job first: one a job before it checked (a round that
  waited for propagation or made a repost), and one whose check began
  before the minimum age was over. If there is no provider slot or
  the extra check runs out of reconnects, the row goes to the release
  stage, which asks every backbone.
- Production ships with the switch off and a minimum age of `2592000`
  (30 days) now, for a temporary hold (#559): a passing verify round
  hands off to the release job, which releases nothing before that age is
  over. Development ships with the switch on and `0`. With the switch off
  and `0`, a passing round can schedule the release job without an added
  wait. With the switch on and a positive minimum age, a passing round
  that finishes before `SAFETY_MIN_AGE_SECS` has elapsed since the newest
  post hands off to the release job. A repost restarts that minimum age.
- The release by a verify job is one write to the catalogue: the copy
  goes from `held` to `released` and the row from `verify` to `done`
  together, or nothing changes. A job that dies leaves the copy held and
  the row at `verify` for the next verify job. No copy is `releasing`
  under a row at `verify`.
- The switch can be turned on and off at any time, and Workers of both
  values, and Workers from before the switch, may run side by side:
  none of them meets a state it does not know.
- `outbox` rows of such an extent go from `verify` to `done`, so the
  `release` count of `/_admin/status` stays near 0. The release counters
  (`releases_total` and the hourly `releases`) count these releases from
  migration `0025_usage_release_at_verify.sql` on. Apply it before the
  Worker that has the switch on: without it such a release is counted as
  a verify only.

## Permit gate

A provider permit is the right to hold one connection to one provider
account: `max_conns`, `max_ips` and the pool limits are enforced by
handing permits out. `PERMITS` chooses where they are kept:

- `d1` (default, also when unset): slot rows in the catalogue
  (`provider_permits`). Every acquire, renew and release writes a row.
- `do`: in the memory of a Durable Object (`PermitGate`, binding
  `PERMIT_GATE`). A holder (a job, a cold read) opens one WebSocket to
  each object it needs; its first acquire travels with the opening,
  and every renewal, further acquire and release is a message on it.
  Calls a job makes at the same moment travel together. Nothing is
  written for a permit: the permits of a session are kept with its
  socket, the object leaves memory between two messages and finds them
  again when the next one comes. When the socket ends (the job is
  done, its invocation ended or failed) its permits are free at once.
  The object stores one small record: written at the first start after
  a deploy, and every 10 minutes while permits of a class are live.

There is one object per provider account, named
`permits:account.<id>:0`. Accounts that share `pool_max_conns` have one
object for the pool (`permits:pool.<pool>:0`): a limit can only be kept
by an object that sees everything under it. Two optional vars change
that:

- `PERMIT_SHARDS` (1 to 64, default 1) divides each account or pool
  over that many objects, `permits:<unit>:<shard>`. One object answers
  its requests in turn, about 1,000 a second; an account needs a second
  object only when its permit calls come near that. Each object takes
  the slots `n` with `n % shards == shard` and the matching part of
  `max_ips` and of the pool limit. No account gets more objects than
  its smallest limit (`max_conns`, `max_ips`, `pool_max_conns`) less
  the one connection or address that limit keeps back for reads, so
  that every object has a connection and an address to hand out to a
  job. (`max_ips = 2` therefore means one object, whatever
  `PERMIT_SHARDS` says.) A holder asks one object first and the others
  only when that one has nothing left.
- `PERMIT_GATES = "one"` puts every account behind the same objects
  (`permits:all:<shard>`). That is the least duration to pay for (see
  "Cost") and the lowest ceiling on requests.

Change `PERMIT_SHARDS`, `PERMIT_GATES`, which pool an account is in, or
(with more than one shard) a provider's limits only while `PERMITS` is
`d1` and no gate holds rows (the query below is empty). An object
keeps the rows it seized under the old division, and the objects of
the new one wait for them without end: an account moved out of a pool
that still has other members gets no permit, and one moved into
another pool stops that pool too, until a round trip through `d1`.
With three or more shards, a change of `max_conns` while both versions
of a deploy run can also move address shares between objects and pass
`max_ips` for that time.

A permit is a limit on connections, not a guard of data: the lease
token of a job in the catalogue is unchanged and still fences every
write.

### Restarts

The object leaves memory about ten seconds after its last message and
comes back at the next one with every open socket and the permits kept
with it. That is not a restart, costs nothing and makes nobody wait.

A deploy can cut every socket. The object then knows no holder, while
Workers may still hold connections under permits of the old version.
So:

- The first start under a new version that is within the stored
  horizon of the old permits (whether or not a socket is still listed
  as open) waits until
  every one of them has run out: up to 125 s for jobs and 40 s for
  reads (the lease lengths plus 5 s), counted from the first request
  after the deploy (the cron's, at the latest). During the jobs' wait
  a read may use only the connection and the address that are kept
  back for reads. The wait is stored with the version, so later starts
  neither forget it nor begin it again.
- A start with no horizon ahead (nothing was handed out for more than
  10 minutes) hands out at once.
- Permits from before the deploy are neither renewed nor released by
  the new object. A job that cannot renew stops and is retried by the
  queue, as it does when a slot row is lost.

Not covered: an object that is reset without a deploy (it crashed, its
machine was lost) while holders are connected through it. Their sockets
are cut, their permits are free at once, and each of them goes on
until its next renewal fails. A job renews every 20 s and before every
call to the provider, and a call may run for 80 s: up to about 100 s
for a job, 25 s for a read. In
that time the account can be asked for more connections than
`max_conns`; the provider refuses the extra ones and the job that was
refused is retried. Closing this would take two stored rows for every
busy period of every object.

The version comes from the `CF_VERSION_METADATA` binding; without it
the object answers every request with an error.

Every time the object comes into memory it logs one line, `permit gate
started: sessions=… jobs_until=… reads_until=… warm_until=… seized=…`.
`warm_until` in the future is the wait after a deploy.

### Turning it on, and back

Old and new Workers run side by side during a deploy, one side asking
the catalogue and one the gate. The slot rows decide between them, so
the two together never exceed a limit: the gate hands out on a provider
only while it holds every slot row of its part of it under the holder
`do-gate:<gate>`, and every other row of the account (and of every
account of its pool) is held by a gate of the same account or pool. It
takes a row only when the row is free, so the gates start once the
catalogue's callers have let go of the whole account. A gate told to
retire keeps its rows, renamed `do-gate-idle:<gate>`, once none of its
own permits is live; the rows of an account or pool become free
together, when its last gate has retired. With several shards the
address and pool limits are shared out among the gates, so the account
is either all the gates' or all the catalogue's, never part of each.

A gate that comes into memory under the version it last ran as takes
what it stored about the rows. Its first start under a new version
(every change of `PERMITS` is one), the cron (every 5 minutes) and
every return to charge ask the catalogue again. Do not edit `do-gate:`
rows by hand while `PERMITS` is `do`.

1. Ship the class and its binding with `PERMITS = "d1"`, in the three
   deploys of "Shipping the gate" below. Nothing calls the gate yet.
2. In a deploy of its own, set `PERMITS = "do"`. Do not change a
   provider's limits, pools or the provider list in that deploy, and do
   not split its traffic by percentage: both sides must agree on the
   slots. Jobs and cold reads pause until the rows have changed hands:
   at most the length of the permits still held (120 s for jobs, 35 s
   for reads), usually a few seconds.
3. Check:

   ```
   SELECT provider_id, holder, COUNT(*) FROM provider_permits
    WHERE holder IS NOT NULL GROUP BY 1, 2;
   ```

   Every row reads `do-gate:<gate>`. `/_admin/status` shows the permits
   in use as before.

To go back, set `PERMITS = "d1"` in a deploy of its own and keep the
`PERMIT_GATE` binding. The first acquire that finds no free slot (and
the cron, every 5 minutes) tells each gate that still holds rows to
retire; the gates free them once their permits have run out. The query
above is then empty or shows job holders. In `d1` mode a gate that
cannot be reached delays only this hand-back, not the cron's other
work.

`PERMITS = "d1"` is not quite the code from before the gate: the cron
and an acquire that finds no free slot (at most every 30 s) read the
slot rows once more, to find gates to retire, and a job closes its
provider sessions before it frees their slots.

A rollback to a version from before the class (deploy 2 below) is not
possible once deploy 2 is live: Cloudflare refuses it. This includes
the automatic rollback of deploy 2 itself; if that deploy fails, fix
forward (below). `do-gate:` and `do-gate-idle:` rows never run out by
themselves. To clear them by hand, only with no Worker in `do` mode and
after the longest permit has run out (125 s):

```
UPDATE provider_permits SET holder = NULL, lease_until = 0, pool = NULL
 WHERE holder LIKE 'do-gate:%' OR holder LIKE 'do-gate-idle:%';
```

### Shipping the gate

A Worker version that declares a Durable Object class can never be
rolled back past: Cloudflare refuses a rollback, a `versions deploy`
and a traffic split to any version from before the class (code 100402
for a class declared by `exports`; 10210 for the legacy `[[migrations]]`
array). So the class goes out on its own, with the same code that has
already run, and nothing that uses it comes in the same deploy. The
production tables change in three pull requests after the code, each a
deploy of its own, in this order. Production now declares the class
(deploy 2), so the rollback floor it sets is in force, binds it
(deploy 3), and takes its permits from the gate with `PERMITS = "do"`
(deploy 4):

| # | change to the production tables | rollback | merge the next one when |
| - | ------------------------------- | -------- | ----------------------- |
| 1 | none: the code that knows `PERMITS`, with `PERMITS = "d1"` and no class or binding | as for any release | its deploy job is green, it alone serves 100 %, and in a status check after it the outbox `done` count has risen and every provider is healthy |
| 2 | `[exports.PermitGate]` alone | none past it, ever | its deploy job is green |
| 3 | the `PERMIT_GATE` binding and `[version_metadata]` | to deploy 2 | its deploy job is green and the active version has the binding |
| 4 | `PERMITS = "do"` (step 2 above) | `PERMITS = "d1"`, or to deploy 3 | n/a |

Merge each one only when the deploy before it is live and green, then
deploy it. The deploy job ships the tip of main and rolls back to the
version it replaced, so two of these on main go out as one deploy:
2 with 3 would put the binding into the one deploy that has no
rollback, and 3 with 4 would
make the job's rollback target a version without the binding, which
strands the gates' slot rows (below).

Deploy 2 adds, at the top level of `wrangler.toml` (never with
`[[migrations]]`: once a class is declared by `exports`, a deploy that
declares it by `[[migrations]]` again is refused, code 100403):

```toml
[exports.PermitGate]
type = "durable-object"
storage = "sqlite"
```

Deploy 3 adds:

```toml
[[durable_objects.bindings]]
name = "PERMIT_GATE"
class_name = "PermitGate"

[version_metadata]
binding = "CF_VERSION_METADATA"
```

Rules for deploy 2:

- It goes out with `wrangler deploy` at 100 %, through the deploy job,
  once deploy 1 meets the condition in the table above. Deploy 1 changes
  the slot path that every post and verify job takes, which runs
  thousands of times in one status interval, so a fault there shows
  before deploy 2. Faults that appear only after hours cannot be ruled
  out this way: after deploy 2 they are fixed forward. A version that
  adds a class cannot be uploaded with `versions upload` together with
  its binding, and cannot share traffic with an older version.
- Every change already shipped has run cleanly before it. Changes that
  ship after it are above the floor it sets and roll back to it or
  later like any other release.
- If its smoke test fails, the deploy job's automatic rollback is
  refused (code 100402) and the job fails at that step. The new version
  keeps serving. Nothing is bound to the class and the code is the code
  of deploy 1, so run the smoke test again; if it still fails, set
  `MAINTENANCE` as needed and ship a fix forward. The class stays.

After deploy 3 a fault is undone in the ordinary way: a rollback to
the deploy 2 version (the job does it). After deploy 4, set
`PERMITS = "d1"` again or roll back to the deploy 3 version, which
keeps the binding, so the gates can hand their slot rows back (see
above). Never roll back to a version without the `PERMIT_GATE` binding
while the query above shows a `do-gate:` or `do-gate-idle:` row: no
Worker could then tell the gates to let go, and those slots stay taken.

Never delete the class to undo it. An unused class with no object
costs nothing. Removing it takes a version without the class in its
code plus a `state = "deleted"` entry under `[exports.PermitGate]` in
one deploy (a deletion is refused while the code still exports the
class), and is a class change of its own, with no rollback. After a
deletion, a rollback to a version that declares the class creates it
again, empty, and a later rollback to the deleting version deletes it
again with whatever it held. Never reuse the name of a deleted class.

### Cost

Measured on a throwaway deployment (three accounts capped at two or
three connections, four gate objects, 11 extents of 16 MiB per mode):

| per 16 MiB extent              | `PERMITS=d1` | `PERMITS=do` |
| ------------------------------ | ------------ | ------------ |
| rows written to the catalogue  | 55.8         | 49.2         |
| of those, slot rows            | about 6      | 0            |
| billed requests to the gates   | 0            | 13 to 31     |
| rows written by the gates      | 0            | about 1.3    |
| gate duration, GB-s            | 0            | 0.12         |

- A job opens one session with each gate it takes a slot at: one
  billed request each, about two per job. The gates were entered 31
  times per extent; 13 is that count with a message as a twentieth
  and the end of a session as nothing, which is how they are priced
  as far as the price list says. Renewals and the release
  are messages on it, billed at a twentieth of a request. An extent is
  about five job runs (the post, its retries and the checks).
- A permit writes nothing. A gate writes its record once per
  10 minutes of use and twice after a deploy (once more for each
  further account or pool it serves), whatever the load.
- A gate is in memory only while it answers: its sessions keep the
  permits while it sleeps. An idle deployment asks each gate once per
  cron run and writes nothing.
- The time a job takes to get its slots was 47 ms at the median
  against 354 ms with slot rows; the first job after a start of a
  gate that has to ask the catalogue for its rows took 3.1 s.

At the list prices of late 2026 that is $3.2 to $3.4 per TB posted in
gate mode against $3.3 with slot rows: about the same bill, with the
slot rows out of the catalogue's write path.

## The route

`POST /_admin/restore` (admin bearer; 409 unless `MAINTENANCE=restore`)
does one bounded step and answers with counts and `next`. Send
`{"since_ms": <restore point>}` first (optionally `"margin_ms"`, default
one hour: records that much older than the restore point are replayed
too), then `{"cursor": <next>}` until `next` is null. The answer names
generation ids and record names, never object keys.

The catalogue keeps the place the replay has come to. A cursor that is
ahead of it (a later phase, a later record, another restore point)
answers 400, so no part of the records can be left out; a cursor that
is behind repeats a step, which changes nothing.

It also keeps what the replay was started as. A replay of a drill
(`read_only`) steps over held records, so nothing but a drill goes on from
its cursors, and a drill goes on from no cursor of a restore: both answer
409, whatever the request and the Worker's variables say. In
`restore_state` such a replay has a `reached_phase` below -50 (100 less
than the phase it is in). It is never `complete`. Only a new restore,
begun with `since_ms`, ends that. A Worker from before this rule finds
every cursor of a drill ahead of the replay and answers 400.

## A GET above GET_FANOUT_BYTES

One invocation has `cpu_ms` of CPU (300 s), and every byte of a GET is
decrypted in it: a single GET stopped after about 9 GiB read from the
cache, with `exceededCpu`. A GET, whole or ranged, of more plaintext
than `GET_FANOUT_BYTES` (shipped: 1 GiB) is therefore served in
sub-ranges of that size. The invocation that answers the client checks
the signature and the grant and sends the headers, the same as for any
GET. While the runtime streams one sub-range into the client's response,
the Worker can open the next one through the `SELF` service binding. It
waits for the current sub-range to finish before reading the next
response body. The window holds at most two sub-ranges. Canceling the
download stops the active stream and cancels any in-flight request or
unread response. Each sub-range is an invocation of its own, with its
own `cpu_ms`. A smaller GET is served as before.

- **The binding.** `[[services]] binding = "SELF"` must name this
  Worker (`service` equal to `name`; each environment names its own).
  Without it a GET above the size answers 500 and logs `fanout: no
  service binding or stream`; smaller GETs are not affected.
- **A sub-request** is `GET /_fanout` with one header that carries a
  token: bucket id, generation id, offset, length and an expiry of two
  minutes, under an HMAC keyed from the active KEK. It is refused (403)
  if it carries a header that the edge adds to a request from the
  Internet, or if the token does not verify. Every sub-range of one
  download is read from the generation the first invocation found,
  whatever is written to the key meanwhile.
- **A failure after the first byte** cannot change the status line. The
  response has a `Content-Length`, and the stream is aborted: the client
  sees a broken transfer, never a short one that looks complete. The log
  has `fanout: download aborted (<class>)`. The client asks again with
  `Range: bytes=<received>-` and `If-Match: <the ETag it was sent>`:
  each request reads the object that is live when it arrives, and
  without the condition a key written to meanwhile would give the rest
  of another object (with it: 412). A sub-range after the first that
  answers 503 before its first byte is asked for again, up to three
  times, before the download is given up; a 503 of the first sub-range
  is the answer to the client.
- **Limits.** `GET_FANOUT_BYTES` is from 1 MiB to 2 GiB. When the
  catalogue is not frozen, a GET of more than 8,192 sub-ranges (8 TiB at
  1 GiB) is refused with 500 before any byte. Sub-requests count against
  the first invocation's subrequest limit (10,000) and are not billed
  as requests; their CPU is.
  One download of 100 sub-ranges was read whole on a deployed Worker.
  If the platform ever stops a download at a fixed number of
  sub-requests, the log has `fanout: download aborted (transport)` at
  the same sub-range each time: raise `GET_FANOUT_BYTES`.
- **Frozen catalogue.** The front checks every requested extent for a
  cache or safety copy before sending object headers. It budgets up to
  two HEADs per extent plus the sub-ranges and retry reserve in 9,500
  subrequests. Each child also has a 9,500-call budget, counting both
  tiers and possible re-reads. A missing extent or an over-budget plan
  returns 503 with `Retry-After: 30`, even when the sub-range count by
  itself fits. An over-budget download can use smaller client `Range`
  requests during the freeze. Neither the front nor its children refill
  the cache or update the catalogue.
- **A sub-range that ends short.** A sub-response is refused unless it
  declares the length asked for. Should its body still end early, the
  download comes out shorter than its `Content-Length` and the close
  fails, which aborts it: a client never takes it for a complete
  response, and must not keep the bytes of a transfer that failed.
- **A deploy during a download.** The next sub-request is answered by
  the new version. A version that does not know the token (from before
  this feature, or with another token format) refuses it, and the
  download aborts as above.
- **Off.** `GET_FANOUT_BYTES = "0"` (or unset) serves every GET in one
  invocation, as a version from before this feature does. Nothing is
  stored for this feature: going back needs nothing else.

Measured on a deployed Worker with an object of 12 GiB (768 extents of
16 MiB), sub-ranges of 1 GiB:

| | wall | CPU per sub-range of 1 GiB | CPU of the first invocation |
|---|---|---|---|
| whole object from the cache | 536 s (22 MiB/s) | 20 to 40 s | under 0.2 s |
| 5 GiB range from the cache | 252 s (20 MiB/s) | 20 to 40 s | under 0.2 s |

A read from Usenet (an extent that is neither in the cache nor a safety
copy) goes extent by extent, over `COLD_SOCKETS` connections at once:

- **Verified, then sent.** The articles of an extent arrive on whichever
  connection is free, and each is checked against its hash. A read of the
  whole extent also checks the extent against its own hash. For the last
  extent of a range that is not to be cached (see "Cold-read cache
  admission"), the read may ask only for the articles that hold the
  range, and then the hash of the extent is not checked. In both cases
  every chunk is authenticated as it is decrypted, and only then sent.
  The cache write of an extent normally runs beside the read of the next
  one. If the next extent cannot charge the bytes for a rebuild, the GET
  waits for its own previous cache write, then tries that charge once
  more before giving up on that rebuild attempt. A cache write that fails
  does not fail the read.
- **One step ahead, no further.** The Worker reads one extent ahead of
  the client and holds one cache write, all within
  `INFLIGHT_BUDGET_BYTES`. A client that stops reading stops the Worker
  after that extent, and a client that goes away ends the read.
- **Before deploying with a custom request budget.** Check that it fits
  a cold read and a rebuild from stored parity. With 16 MiB extents,
  `INFLIGHT_BUDGET_BYTES` must be at least 43,658,464 bytes even for one
  cold socket. Raise a lower budget before deploying. `PARITY=off`
  stops writing new parity but does not remove this requirement. The
  shipped 48 MiB budget already fits.
- **A failed article.** An article a provider lacks, or sends wrong, is
  asked for from the next provider that has a connection or a permit. A
  provider that said it lacks one is asked once more after the other
  articles, as a fresh article can take a moment to appear. A range read
  that asks for its own articles first goes on with all the others, over
  the same connections, as soon as one of them does not arrive intact. A
  retry after that, and every extent that another one of the range
  follows, is read whole from the start. A connection that breaks is
  opened again a bounded number of times, and a provider that keeps
  failing is left for the others. The read fails only when no provider
  can supply an article, and then the download breaks as described
  above: never a short body that looks complete.
- **A slow connection.** A connection that takes over three times as
  long per article as the others, and over a second, holds up every
  extent. It is ended and another is opened in its place, at most
  eight times for one set of connections (a download opens a new set
  after it ended one, see the next point); after that the read goes on
  with fewer connections.
- **A client that stalls.** A verified extent waits five seconds for
  the client. Then it is dropped, with its share of the byte budget,
  and the connections are ended; when the client reads again, the
  extent comes from the cache. The connections are also ended when the
  download waits for anything but a provider (room in the byte budget,
  a cache write) for longer than their slots allow: no connection sits
  idle on a slot that ran out. After that the next extents are read
  only when the client asks for them, until it asks for one within
  five seconds of taking the one before; a client slower than about
  3 MiB/s is served that way throughout.
- **Other requests in the same isolate.** A request that waits for
  room in the byte budget, and that the download alone keeps out, goes
  first: the download charges for its next extent after it, so a
  second large request is not kept waiting until the download ends, and
  the two take turns. The download waits for it five seconds at most. A
  request that other requests keep out, or that fits beside the
  download, is not waited for: a small read is not slowed down by a
  large upload that waits. A read that found every provider connection
  taken waits for its room the same way before it tries again, inside
  its forty seconds. A download that has begun waits up to a minute for
  room before it ends short, and no longer once those forty seconds are
  over; a request that has sent nothing waits twenty seconds and
  answers `503 SlowDown`.
- **The log.** Each invocation that read from Usenet writes one line,
  `cold read: extents=64 opened=8 open_ms=70 broken=0 slow=0
  refetched=0 p1=1536/1074007040 warm_ms=... read_ms=... wait_ms=...
  send_ms=... put_ms=...`: connections opened, broken and ended for
  being slow, articles asked for a second time, articles and bytes per
  provider id, and the milliseconds spent asking the cache, reading,
  waiting for room in the byte budget, waiting for the client, and
  writing to the cache. Time a rebuild spends waiting for this GET's
  previous cache write counts in `read_ms`. The log names no key, bucket,
  message-id or host.

Measured on a deployed Worker with an object of 6 GiB (384 extents of
16 MiB) that was in neither bucket, one provider reached through a
proxy, `COLD_SOCKETS = "8"`, sub-ranges of 1 GiB:

| | wall | CPU per sub-range of 1 GiB |
|---|---|---|
| 2 GiB range from Usenet, before (one connection) | 812 s (2.5 MiB/s) | 50 to 90 s |
| 2 GiB range from Usenet, eleven runs | 152 to 212 s (10 to 13 MiB/s) in seven, 244 to 298 s (7 to 8 MiB/s) in four | 42 to 60 s in the faster runs, 55 to 89 s in the slower ones |
| whole object from Usenet, six runs | 393 and 400 s (15 MiB/s) in two, 666 to 803 s (8 to 9 MiB/s) in four, some hours later | 34 to 37 s in the faster runs, 56 to 77 s in the slower ones |

The cache write sets the pace: one extent takes one to two seconds to
write, and only one write fits in the byte budget beside the next read.
In a slower run every part is slower by about the same factor, and the
CPU time rises with the wall time (about 0.6 s of CPU per second in
every run), while no article is asked for twice and at most a few slow
connections are replaced. Why one run is slower than the next was not
found.
The earlier drill (an object of 12 GiB, in the first table) read a 2 GiB
range from Usenet at 1.3 MiB/s, and one such GET lost its provider
connection in the second sub-range and broke after 1,152 MiB; a
connection lost now is opened again.

## Scrub

The scrub checks released extents on every counting backbone and queues repairs through verify (`src/scrub.rs` in the bridge crate). `SCRUB` is off by default.

**Schema rollout.** Merge only after the PostgreSQL cutover. Apply PostgreSQL migrations `0005`, `0006` and `0010` (the age sample's key on `scrub_copies` and its indexes, in one transaction) with `ops/pg-migrate.sh`, then run `--verify` before enabling `SCRUB`. `0020` comes with a later release, see "Due loss confirmations and catch-up". **Known limit: `0010` needs an empty `scrub_copies`, that is, a catalogue on which `SCRUB` was never enabled.** It backfills no key: its unique index `scrub_copies_unkeyed` fails the stage on a populated table (unique violation on `backbone`), and a single leftover copy per backbone is caught at run time, where the sample refuses that backbone (`scrub-sample-unkeyed`). A deployment that already ran the scrub needs a backfill that this release does not ship. PostgreSQL builds the three indexes on the existing extent table concurrently without holding W1; how long a build waits for older transactions is the runner's, described in `pg/README.md`. If a build fails (an error, a cancel, or a lost connection), it can leave an INVALID index behind, and the rerun then stops with `VL015`. To recover, drop that index with `DROP INDEX CONCURRENTLY IF EXISTS <name>;` (`extents_scrub_pending`, `extents_scrub_enrolled`, `extents_scrub_watch`, as the error or `SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;` names it) and rerun the migrator. The scrub ships no D1 migration: the frozen D1 never takes its schema, and local development and the tests take its SQLite twins, `migrations-local/0005_scrub.sql`, `0006_scrub_indexes.sql` and `0010_scrub_age_index.sql`. `0005` is additive and runs online in one message within the 3-second budget; `0006` builds the indexes as above. Leaving the switch off prevents scheduled work, not migration work.

**PostgreSQL precondition.** Do not enable `SCRUB` on a PostgreSQL catalogue while the frozen D1 is still the rollback target. A scrub repair moves a released extent of any age back to `held` and writes the repair only to PostgreSQL; a rollback to D1 replays only extents created after the cutover, so D1 would count that extent on a backbone that lacks it. The Worker enforces this: with `CATALOG_BACKEND` `pg` or `pg-frozen`, `SCRUB=on` needs `D1_ROLLBACK_RETIRED=1`, set only once the D1 rollback window has closed. On a D1 catalogue the Worker refuses `SCRUB=on`: the frozen D1 has none of the scrub's schema, and with `SCRUB` off nothing reads it.

**Turning it on.** Verify the schema of the active catalogue backend first, then enable `SCRUB` separately. Each counting copy has an existence check (`SCRUB_INTERVAL_DAYS`, 30) and a full read-back (`SCRUB_FULL_INTERVAL_DAYS`, 90). The first checks are spread across their intervals from activation or release, whichever is later. Healthy checks return to their phases after retries, and repair-source reads do not complete a copy's checks.

**Schedules.** `SCRUB_FULL_INTERVAL_DAYS=off` schedules no full read-back: copies are enrolled with no full deadline, and a full deadline left from a cadence with no loss on record is moved to never without a read. A loss still gets its confirming read in full. A loss on record whose extent a visit finds held by no live object is looked at again on the STAT cadence, not parked at never. A legacy pending loss's recheck is marked as asked for once and kept across any switch of the cadence. Switching between `off` and a number of days walks the enrolled extents again (a bounded page a run, as a change of the counting backbones does) and moves each copy's full deadline to the new kind; a copy with a loss on record keeps its confirming read. The existence check has no `off`: `SCRUB=off` is the switch for the whole scrub.

**The age sample (`SCRUB_AGE_SAMPLE_PER_WEEK`, 16; 0 turns it off).** Each week (Unix time in 7-day steps), each run, after its due checks and within what they leave of its quota and time, reads in full, on each counting backbone, the next of the oldest released extents by the newest post of their articles, through the same check as a scheduled full read-back. The order is one for every plan kind: each copy carries that time (`scrub_copies.posted_at`, index `scrub_copies_age`, PostgreSQL stage `0010`), set once when the copy is enrolled, from a packed plan's post time or the latest of its article rows; packing a plan gives the same time, and a repack or a repost does not move it. An extent with any article whose post time is unknown has the time 0 and is not sampled (packing keeps such a plan's time unknown). These are passed over and not counted: an extent that no live object holds, one whose copy is not enrolled, one with a loss of that copy (full or STAT) already on record (it is confirmed and repaired by the scheduled check at its own deadline, never sooner), one whose plan or parity addendum cannot be read or whose articles are not all posted, one with any article re-posted (a repair, or verify posting what a backbone lacked), whose fresh copy says nothing of retention, an extent no longer released, and a legacy recheck still pending. The sample waits while any released extent still waits for enrollment (the first enable, a change of the counting backbones or of the full cadence): one of those may be older than everything enrolled. The week's count is taken before each read, so runs that die read no more. A reservation whose week has ended by the time it would be made, or by the time its read would begin, stops that backbone's sample; a later backbone in the same run then starts on the new week. A backbone reads at most `SCRUB_AGE_SAMPLE_PER_WEEK` + 1 times in a week: the extra one a read that began just past the week's turn (on a session opened lazily) and was counted against the old week. A run reads at most 8 per backbone. The sample runs after the run's due checks, which leave it 2 extents of the run's quota (`SCRUB_EXTENTS_PER_RUN`) while the week still has reads to make, fewer if that would leave the due checks under the breaker's 8 (so at a quota of 8 none, at 9 one), so it reads even when the due backlog is larger than the quota. Each read logs `scrub: sample <extent> backbone=<backbone> posted_age_days=<days|unknown> result=<intact|lacking>`. The age is from the newest post of any of the extent's articles, never from its upload; `unknown` when one of its articles has no post time on record. A copy found lacking is an alert (`scrub-sample-miss`) and a loss on record, confirmed after `SCRUB_CONFIRM_SECS` and repaired as any other loss; sample reads count toward the breaker like any full check, so a backbone that has dropped every old article trips it. The week's counts per backbone are one row of `scan_cursors` each (key `scrub-sample:<backbone>`), read with a range of its primary key:

```sql
SELECT k, v FROM scan_cursors WHERE k >= 'scrub-sample:' AND k < 'scrub-sample;';
```

`v` is JSON: `week`, `taken`, `ok`, `missing`, `oldest_ok_ms` (the oldest posted age read intact this week), `youngest_missing_ms` (the youngest found lacking) and `unknown_age` (reads with no post time on record, left out of the two ages): the retention the backbones keep for this data. At 16 extents of about 8 MiB on two backbones the sample reads about 270 MB a week and writes about 64 small rows a week.

**Turning it off.** Use the durability fence below: pause eviction and repairs, wait, turn `SCRUB` off, then put back what the fence itself changed, as its step 4 says. During a hold on the safety copies eviction stays paused. A scrub run that started before the change keeps the old settings until it ends; with repairs on it could re-pin an extent from an R2 copy that an eviction under the new configuration, which no longer reads the scrub's loss records, deletes at the same moment. The additive schema can remain, and the normal verify pipeline continues handling extents already re-pinned. Write-ahead PUT intents (`scan_cursors` keys `scrub-put:<until>:<extent>`) left by a run or an eviction step that stopped are reconciled by later scrub runs, eviction steps and the dispatcher's 30-minute eviction check, with `SCRUB` on or off.

**Durability fence (for every `SCRUB` toggle and every change of the release rule).** The release rule's inputs are which backbones count (`release`, `enabled` or `read` on a provider), `REQUIRED_BACKBONES` and `VERIFY_MODE`: eviction and the scrub both apply the rule, so a change of any of them is made through the fence. Switching `VERIFY_MODE` from `light` to `body` keeps every extent released on `STAT`-only evidence until it is re-verified with a full read: count those first. On a production snapshot of 2026-11-25 that was 160,958 extents, about 1.67 TB, or about $25 a month of R2 that eviction would otherwise free, and each of them is a full Usenet read and a safety write at no more than `SCRUB_REPAIRS_PER_RUN` per run. Precondition: no eviction and no scrub run in flight across the change.

Before step 1, record `VELMORA_EVICTION` (`on`, `paused`, or unset, which is `on`), `VELMORA_SCRUB_REPAIRS_PER_RUN`, and `EVICTION` as it is deployed ("Reading the deployed settings", below). When the variable and what is deployed do not agree, change nothing and report it. When `EVICTION` is `paused` already, that pause belongs to something else, such as a hold ("Holding every safety copy", below): the fence uses it and does not end it. During a hold, also compare the settings around each deploy of the fence, as "Deploying another setting during a hold" says: only what the step itself changes may differ. A change that can make released extents unreleasable, such as one backbone less that counts, is better made after the hold: step 5 says why.

Steps:

1. Deploy `EVICTION=paused` and `SCRUB_REPAIRS_PER_RUN=0`. No eviction starts, a queued eviction step does nothing, and no scrub run re-pins. A scrub run can still write a lost extent's only cache fill to the safety store (`scrub-protect`). That write deletes nothing and moves the row's eviction sequence, so no eviction claimed under the old configuration can act on that row.
2. Wait at least 16 minutes (`JOB_MAX_AGE_MS`). This wait is the fence. It gives the evictions and scrub runs that started under the old configuration the time to end. They are queue jobs, and the fence relies on the platform to end the invocation of a queue job after 15 minutes. The code does not check that, so the wait is no proof that a given copy is safe ("What the 16 minutes prove", below). It does not cover a call to `/_admin/evict`: make none from before step 1 until the wait is over.
3. Deploy the change, still with `EVICTION=paused` and `SCRUB_REPAIRS_PER_RUN=0`.
4. Put `SCRUB_REPAIRS_PER_RUN` back as recorded. Put `VELMORA_EVICTION` back to the recorded value only when the fence set the pause itself and no hold needs it now. Ask Engineering whether one began since. Otherwise, or when you cannot tell, leave it `paused`. Deploy. Every eviction and re-pin from then on is decided under the new configuration, and every Worker still on an older one is paused and makes no re-pins.

   When a hold now needs a pause that the fence set, hand it over: write the value from before the fence into the record of the hold, whose step 5 then puts that one back.
5. Wait for the sweep. It runs only while `EVICTION` is on (for a pause that stays, see below). The dispatcher's next eviction check (at most 30 minutes) finds that the rule's fingerprint (the backbones that count, `REQUIRED_BACKBONES`, `VERIFY_MODE` and `SCRUB`, which decides whether a loss on record keeps a row from promotion) differs from the one the last sweep covered and logs `evict-sweep-start rule=<fingerprint>`. Promote-only steps then walk the whole eviction order, whatever the cap, and write every kept cache fill to the safety store, including one whose safety count outlived its copy. The fence ends with `evict-sweep-done rule=<fingerprint>`. Drains wait meanwhile. On the 2026-11-25 snapshot a sweep reads about 217,000 rows in about 1,090 steps. Under the current rule it writes nothing. A switch to `VERIFY_MODE=body` would write 504 fills (8.2 GB): about $0.003 of R2 operations once, and $0.12 a month of storage until those extents are re-verified. The first check after this release finds no rule on record and runs a sweep as well, so the release depends on no count made before it. Each step reads one keyset window of at most 200 rows of `extents_evictable`.

   *While `EVICTION` stays `paused`* there is no sweep, and the fence is not finished. The check still runs every 30 minutes, but it does not compare the rule and sends no eviction job. So no `evict-sweep-start` and no `evict-sweep-done` is logged, and nothing else says that a sweep is owed. A sweep that was under way when the pause began stays where it is. The new configuration itself is in force from step 3.

   What is missing is the write of the kept cache fills. An extent that the change made unreleasable, and whose only R2 copy is its cache fill, can lose that copy to the cache's 30-day rule before the sweep comes. So report an unfinished fence to Engineering, and write it into the record of the hold with the time of step 3. After the pause ends, the first check starts the sweep. The fence is finished when `evict-sweep-done rule=<fingerprint>` is logged after that, for the configuration that is deployed then. Do not wait for `evict-sweep-start`: it is not logged when the pause had stopped a sweep half way. When the change was taken back during the pause, the rule can be the recorded one again, and then no sweep is owed. This shows the rule that the last finished sweep covered, read-only. It does not change during a pause:

   ```sql
   SELECT v FROM scan_cursors WHERE k = 'evict-rule';
   ```

**Due loss confirmations and catch-up (stage `0020`).** Each run first looks at up to 4 due loss confirmations (fewer when a quarter of `SCRUB_EXTENTS_PER_RUN` is less), taking the backbones in turn, a different one first in each run, and starting none after a quarter of `SCRUB_RUN_SECS`. The rest of the run is the due work as before, the one due longest first, which can hold more confirmations. A confirmation is found by the deadline of the check that saw the loss, never by another check of the same copy, and is not looked at before it. These looks count toward the quota, the breaker and `SCRUB_REPAIRS_PER_RUN` as any other. When one breaks off, that backbone gets no more of them in the run, the other work still tries it, and the confirmation goes behind the other due ones with the time of its loss kept. A STAT check due on several backbones asks them at the same time once their connections are open, and a healthy check writes its clocks and its result together.

**The next production deploy ships this change, and no step in it checks for the migration.** All of these must hold before that deploy:

1. `0020` is applied with `ops/pg-migrate.sh`, and a `--verify` after it passes. It builds two partial indexes concurrently, `scrub_copies_stat_loss_due` and `scrub_copies_full_loss_due`, and `SCRUB` can stay on. If a build fails, drop the INVALID index by its name as described above and run it again. The Worker from before this change does not use them. Without them the new Worker gives the same answers, but every run scans the whole of `scrub_copies` twice for each backbone.
2. Engineering has cleared the deploy.
3. The deploy falls in a gap between repair batches, that is, batches of `SCRUB_REPLAN_RECOVERY` ("A repair no provider can post", below). The gap is open when every use of every extent of the last batch is proven (its step 5), nothing is stopped, and no row of the next batch is armed. It lasts until this deploy has passed and an hour of runs looks right under "Watching it": arm nothing before that. A hold on the safety copies stays on through it. Check after the deploy that it is still on ("Holding every safety copy", 2). The scrub's own repairs (`SCRUB_REPAIRS_PER_RUN`) are no batch and go on.

Take the first snapshot under "Watching it" before the deploy, the next an hour after the deploy, then one each day until nothing is overdue. No setting changes.

Turn `SCRUB_REPAIRS_PER_RUN` to `0` through the fence and look for the cause when a `scrub-incident` is logged, `suspect` or `unrecoverable` rises much faster than before, or runs end `stopped`. If fewer due checks are answered than come due over a day ("Watching it" has both in the same unit), the backlog is not shrinking: compare `ms=` and `ended=` of the runs with the count of `runs` a day (288 when none is missed).

To roll it back, deploy the Worker from before it. `SCRUB` can stay on, no fence is needed, and the indexes can stay. Every deadline and loss time it wrote means the same to the older Worker, which goes back to looking at confirmations in order of their deadline. Two things to know:

- Run `ops/pg-migrate.sh`, `--verify` included, from a checkout that has `0020`, also while the older Worker runs. An older checkout refuses the database with "applied migration history does not match the shipped files". That says nothing about the Worker.
- A `scrub-incident` can be logged for a time. In the old order the losses that wait can come up in one bunch, which is enough to trip the breaker. Treat it as any other incident: it ends once enough clean checks follow, and until then that backbone gets one repair a run.

**Rolling back below the age sample's release.** In this order:

1. Turn `SCRUB` off through the fence (steps above) while this release still runs.
2. Remove `SCRUB_FULL_INTERVAL_DAYS=off` (unset it, or set a number of days): a Worker from before it refuses that value, and with it its whole configuration. `SCRUB_AGE_SAMPLE_PER_WEEK` is ignored by it and may stay.
3. Deploy the older Worker. **After stage `0010`, `SCRUB` must stay off while any older Worker runs**, or `scrub_copies_unkeyed` must be dropped first: an older Worker enrolls copies with no age key, the second such copy of a backbone violates that unique index, and its scrub run then stops at enrollment and makes no checks or repairs at all.

The rest of the additive schema (`scrub_copies.posted_at`, `scrub_copies_age`) and the `scrub-sample:` rows of `scan_cursors` can stay. Copies enrolled under `off` keep no full deadline under the older Worker; a full cadence returns only with this release and a number of days. Rolling forward again: copies the older Worker enrolled (only possible with the index dropped) have no key, and the sample refuses their backbone (`scrub-sample-unkeyed`) until they are keyed or removed.

**Rolling a change back.** Rolling back is itself a change of the same kind: apply the durability fence again, with the old values in step 3. The fence's 16-minute wait drains invocations. It is not a rollback window, and it does not replace the D1 rollback precondition above. The reasons for the fence follow.

**Turning it on again after it was off (known residual).** Precondition: no eviction and no scrub run in flight across a `SCRUB` toggle. With `SCRUB` on, eviction keeps the copies of an extent whose loss the scrub has on record, and the scrub re-pins a loss only once its first sighting is 32 minutes old (two queue invocations). Together they make sure that an eviction which checked the extent before the loss was recorded has deleted before the re-pin. With `SCRUB` off, eviction does not read the scrub's loss records, so that it never needs the scrub tables before they are applied. Loss records from before the toggle stay old. On the first run after `SCRUB` is turned back on, the scrub may therefore re-pin from an R2 copy that an eviction started under the old configuration is still about to delete. That needs that eviction's R2 delete to be stalled across the redeploy. No cheap fence closes this: one would need a new catalogue column recording when the scrub was last switched on. To meet the precondition, turn it back on through the durability fence above. A first enable has no old loss records and needs no such step. The same precondition and the durability fence apply when a backbone is made to count again (`release` back on, or a provider of it enabled). Eviction counts only losses on the backbones that count now, so a Worker still on the old provider list does not see that backbone's aged loss records, while the new configuration may re-pin from them at once.

**Retiring a backbone.** Eviction deletes an extent's last R2 copy only while the extent is releasable under the backbones that count now. The rule is the release rule itself (`verify::release_rule`), applied to the passes its release recorded for its current plan: `REQUIRED_BACKBONES` counting backbones, plus a full (`BODY`) pass on one of them under `VERIFY_MODE=body` or when the release relied on one (a sampled or escalated extent). With `SCRUB` on, the scrub must also have no loss of it on record there. Evidence that cannot be read is no release. A pinned extent's cache fill is deleted only while its safety copy is in place, whatever `SCRUB` says: a blob under its safety key whose size and SHA-256, as R2 checked them at the put, are the ones the catalogue records. A copy written by a streamed put (an upload's own copy) has no checked digest, so a pinned extent's cache fill stays until the extent is released. The check runs after eviction claims the row, and the claim is checked again before the delete; the scrub moves the row's sequence before it deletes a safety object, and never deletes one whose digest R2 checked. A kept fill does not stop the drain. When the scrub finds a safety object whose bytes are not the extent's (`scrub-bad-safety-copy <extent>`), one compare-and-set on the extent's sequence, read before its check, first stops counting it. The object is then deleted only where the scrub holds verified bytes of the extent (a repair, which read them); elsewhere it is kept, as its intact chunks may be the last readable bytes (each chunk is authenticated on its own, so range reads of them still serve verified bytes), until a verified write replaces it. If a cold fill counted the copy it wrote in between, nothing is uncounted or deleted. A fill whose write the delete still takes came from Usenet, which still has the bytes; the next read fills again. Any other safety copy goes only with its extent, by GC, where GC runs (`GC_MODE`). `/_admin/evict` applies the same rule, read for each extent right before its deletes (a fill it keeps is counted in `cache_kept`), and is refused while `EVICTION=paused`. An extent whose evidence names a backbone that stopped counting keeps its R2 copies, so retiring a backbone grows the hot tier until its extents are verified elsewhere. With `SCRUB` on, the scrub re-verifies such an extent when it next looks at it (a passing check, or its own deadline): it is re-pinned from verified bytes (`scrub-reverify <extent> unproven=[...]`), verify reads the counting backbones its evidence does not name in full, posting what one lacks, and the release then records evidence on the backbones that count now. These re-verifies come out of `SCRUB_REPAIRS_PER_RUN`; one past the run's re-pins is looked at again after `SCRUB_CONFIRM_SECS`. An extent eviction keeps for want of a release whose only R2 copy is its cache fill gets that fill written to the safety store at once, from its verified bytes (`evict-promote <extent>`), whatever `SCRUB` says. A step writes at most 8, each after taking its share of the jobs' memory, and moves its cursor past a kept fill only once it is written: the next step goes on from the first one left (a minute later when memory was short). The safety store has no lifecycle rule, so the cache's 30-day rule can no longer take the extent's last R2 copy once eviction has looked at it. Only a released extent's fill is written. An extent whose state is `deleted` (its safety copy was given up: a restore without one, a drill) keeps its fill under the same rule, unwritten. With `SCRUB` on, eviction also gives each extent it keeps for want of a release a scrub deadline at once, so its re-verify is due at the next scrub run instead of at its next scheduled check. Those re-verifies share `SCRUB_REPAIRS_PER_RUN` with repairs, so a backlog of N such extents takes about N / `SCRUB_REPAIRS_PER_RUN` runs; size it from the count of extents the change leaves unreleasable. The safety copy it writes is the durable one. Cache copies still expire after 30 days under the `CACHE` lifecycle rule. That does not reach a kept extent's only R2 copy, whatever the cap. An extent becomes unreleasable only through a change of the rule's inputs, and the sweep (step 5 of the fence) writes its fill then, but not while `EVICTION` is `paused`. A loss the scrub records keeps the extent from eviction, and the scrub writes a fill that is its only R2 copy to the safety store at the sighting, and again on every look that does not re-pin it (`scrub-protect <extent>`). A cold GET of an extent that is already unreleasable uses SAFETY as its fill destination (`fill-protect <extent>`). After the confirmed write it reads the requested span from that copy. If safety protection fails (`fill-protect-failed <extent>`), the request stops before serving the extent. On the 2026-11-25 snapshot every released extent (1,098,057) is releasable under the current rule, so today no fill takes that path. With `SCRUB` off nothing re-verifies. What keeps a retired backbone's extents safe is the operator rule. Do not stop counting a backbone, or disable its providers, while extents may hold their only verified copies there. Add the replacement first. Keep the retiring providers readable (`release: false`, still `read` and `enabled`) until the extents are verified on `REQUIRED_BACKBONES` counting backbones. Apply the durability fence above to each change.

**One-time catalogue writes.** Production runs the scrub on PostgreSQL only: the frozen D1 has none of its schema, and the Worker refuses `SCRUB=on` on a D1 catalogue. The counts below come from the tests' write meter, which counts rows written by D1's billing rules on the SQLite catalogue: a sizing of rows touched, not a PostgreSQL measurement. For 500,000 already released extents on two counting backbones, the migration creates about 500,000 pending-index entries. The first enable enrolls those extents: the write meter finds 8 rows per extent (six for the two copies with their due and age index entries and two for the extent's enrollment update), or about 4.0 million rows, excluding run overhead.

**Recurring catalogue writes.** The write meter finds 3 rows per standalone healthy STAT check (one extent summary and a copy's clock and index entry) and 4 per healthy BODY check, which also moves the extent's `last_verified_at` forward. At 500,000 extents and two counting backbones, two STAT checks per 30 days and two BODY checks per 90 days cost about 4.3 million rows per 30 days, assuming separate visits. Checks that share a visit share the extent summary write. This excludes run state, provider permits, enrollment of new extents, and repairs. Each new release also writes one pending-index row even with `SCRUB` off.

**Reads and repairs.** STAT does not download bodies. Full checks read the actual bytes on the selected backbone. Healthy checks write no blobs or `verifications` rows. A repair can write a verified safety copy and pays for the existing verify and release stages.

**Holding every safety copy.** Production ships with a minimum age of `2592000` (30 days) now, `SAFETY_MIN_AGE_SECS` in the `[vars]` of `wrangler.toml`. That is a temporary hold (#559): the age was `0` before it and can change again. With an age above `0` no copy is released before its newest article is that old. Development (`[env.dev]`) ships with `0`. With an age of `0` a copy can be released minutes after its extent passed verify, and eviction can then delete it. A longer age does not make a released copy `held` again. Hold the copies when you want to be able to go back for a time, for example until a first full copy of the data to another place is checked, or while plans are replaced (below). It takes two settings, and `wrangler.toml` has only the first:

| Setting | What it keeps | What it does not keep |
|---|---|---|
| `SAFETY_MIN_AGE_SECS` above `0` | A copy stays `held` until its newest article is that old. | A copy that is released already, or whose newest article is older than the age. Such a copy is released by the usual rules. |
| `EVICTION=paused` | The bytes of every copy, `held` or `released`. | The state. A copy is still released, and `undo` then answers `released`. |

1. Before you change anything, record for step 5: `SAFETY_MIN_AGE_SECS` in `wrangler.toml`, the variable `VELMORA_EVICTION` (`on`, `paused`, or unset, which is `on`), and both settings as they are deployed. Read those with `wrangler versions view <id> --json`, for every version that takes traffic. A version without `EVICTION` has eviction on. When the file and the variable do not agree with what is deployed, or a value cannot be read, change nothing and report it. Then change only what the hold still needs, and record each change:

   - *The age.* It counts from the newest article of an extent. So it must be more than the time since that article was posted and the time that the work and its check will take, together. If the age that is deployed is long enough, leave it. If not, raise it. The deploy workflow has no variable for it, so this is a commit. That commit must also change the age that the test `config_loads_from_documented_vars` expects (`crates/velmora-bridge/tests/contract.rs`), or CI refuses it.
   - *The pause.* Set `VELMORA_EVICTION` to `paused`. If it is `paused` already, leave it: that pause belongs to something else, such as another hold or the durability fence (above).

   Deploy what you changed.
2. Check that the hold is on. The file and the variable do not prove what is deployed: every version that takes traffic must show both settings ("Reading the deployed settings", below). From then on wait 16 minutes (`JOB_MAX_AGE_MS`). Then check each copy that the work depends on ("Checking a named copy", below). Nothing brings back a copy that was deleted before the hold, and an older job can still release or delete one after the wait.
3. Do the work and check its result in full.
4. When it takes longer, raise the age, and deploy it hours before the first row is due, not minutes: a job that started with the shorter age can still release a copy, and nothing shows that the last one has ended. Check it as in step 2. The longer age counts for the rows that wait already. This gives the first date, in milliseconds:

   ```sql
   SELECT min(next_at) FROM outbox WHERE stage = 'release';
   ```

   It is the first date of all rows, uploads that have nothing to do with the work included. For the rows of the work alone, add `AND extent_id IN (...)`. A deploy moves no date: a row keeps its old `next_at` until that is due, and its job then finds the longer age and puts the row off. So an old date after the deploy does not mean that the longer age is not on.

5. To end the hold, put back only what this work changed, and after plans were replaced only as "Ending the hold after a replacement" says, below. First read the settings as in step 1. Put nothing back, keep the hold and report it when the record of step 1 is missing, when the settings are not the ones this work left, or when Engineering has not confirmed that no other work needs the longer age or the pause. Otherwise:

   - *The age.* If this work raised it, set it back to the recorded one. The rows that wait are still released on the date they have. No call moves that date, and a shorter age counts only for the rows that come to `release` after it.
   - *The pause.* If this work set it, set `VELMORA_EVICTION` back to the recorded value, `on` or unset. If it was `paused` before, leave it `paused`, unless the durability fence handed that pause over: then the value to put back is the one from before the fence. When a fence waits for its sweep, finish its step 5 after this deploy.

   Deploy what you changed, and check what is deployed as in step 1. The 30 days that production ships now are a hold of their own (#559), and this step does not end that one.

*What the 16 minutes prove.* A job works by the settings it started with. The hold counts for the jobs that start after its deploy. One that started before can still release a copy, or delete one. The wait gives these older jobs the time to end:

- It makes it unlikely that an older queue job still runs. Such a job is given up 13 minutes after it began (`JOB_WAIT_MS`), and the platform is expected to end its invocation after 15 minutes.
- It does not prove that none does. The code does not check that the platform ended it, and what a job has sent is not called back. A run of the cron and a call to `/_admin` have no limit in the code at all.

A longer wait proves no more, and neither does the write fence ("Jobs that were under way when it was raised", under "The write fence").

*Checking a named copy.* **No check shows that a copy stays safe**, because nothing shows that the last older job has ended. There is only a check that it is safe at that moment. Make it for every extent the work depends on, not for a sample:

1. Read the rows, read-only. There must be one line for each extent:

   ```sql
   SELECT id AS extent, safety_state, encode(cipher_sha256, 'hex') AS cipher_sha256
     FROM extents WHERE id IN ('<extent>') ORDER BY id;
   ```

   `safety_state` must be `held`. `released` passes only for a copy that was recorded as released before the hold began, and only for work that does not need `undo`: nothing but `EVICTION=paused` keeps such a copy.
2. Read each copy from the bucket that is bound as `SAFETY`, and take its digest. It must be the `cipher_sha256` of the row:

   ```sh
   npx wrangler r2 object get '<safety bucket>/x/<extent>' --file <file> --remote
   sha256sum <file>
   ```

Make it after the wait of step 2, again right before each step of the work that cannot be taken back, after a gap in the hold (below), and before you report the result. As it says nothing of the time after it:

- *When every copy passes,* go on only with work that can bear the loss of one of them later. For work that cannot, the hold is not enough, however long you wait: report it to Engineering before you begin, and wait until they have said how a loss is covered, for example by a second copy in another place whose digest was checked in the same way.
- *When a copy fails, or cannot be checked,* stop the work. Leave the hold as it is, send no `arm` and no `undo`, do not write a copy back, and report each such extent.

*Reading the deployed settings.* In `workers/s3-bridge`, this prints the settings of every version that takes traffic:

```sh
npx wrangler deployments status --json --env="" | jq -r '.versions[].version_id' |
  while read -r id; do
    echo "version $id"
    npx wrangler versions view "$id" --json --env="" < /dev/null | jq -r '
      .resources.bindings as $all
      | ("SAFETY_MIN_AGE_SECS", "EVICTION", "MAINTENANCE", "SCRUB_REPLAN_RECOVERY") as $name
      | "  \($name): " + ([$all[] | select(.name == $name) | "\(.type) \(.text)"] | first // "not set")'
  done
```

`EVICTION: not set` is eviction on, and `SCRUB_REPLAN_RECOVERY: not set` is `0`. A version with fewer than four lines, a type other than `plain_text`, or no version at all was not read.

**Deploying another setting during a hold.** A deploy does not keep what is deployed. It writes all settings anew: `SAFETY_MIN_AGE_SECS` and `MAINTENANCE` from `wrangler.toml` at the tip of `main`, and `EVICTION` and `SCRUB_REPLAN_RECOVERY` from the variables `VELMORA_EVICTION` and `VELMORA_SCRUB_REPLAN_RECOVERY`, as they are when the job runs. So a deploy that is meant only to start or stop writes, or to arm rows, ends the hold when the file or the variable has changed since. Do this for every deploy that changes `MAINTENANCE` or `VELMORA_SCRUB_REPLAN_RECOVERY`, in both directions:

1. *Before.* Read the deployed settings and keep the output. Then compare the age and `EVICTION` in four places: as recorded for the hold, with each later change of it; as deployed, in every version that takes traffic; the age in the `[vars]` of `wrangler.toml` in the commit that will be deployed; and `VELMORA_EVICTION`. **Stop and do not deploy when they are not the same in all four, or when one cannot be read.** When only the file or the variable is wrong, the deployed hold still stands: put it right, or report it, and begin again. When what is deployed is not as recorded, do what 4 says. Look at the other two settings as well: only the one you mean to change may differ from what is deployed.
2. *Deploy* that one change. Do not change a setting of the hold in the same deploy.
3. *After.* Read the deployed settings again, whatever the run says. A run whose commit is no longer at the tip of `main` fails before it deploys, and a run that fails later can put the version before back. The setting you changed must have its new value, and the other three must be as in the output from before, in every version that takes traffic.
4. **Stop when the age or `EVICTION` is not as before, or cannot be read.** The hold may be off, and jobs that started since work without it. Do not go on with the work, and send no `arm` and no `undo`:
   - Put both settings of the hold back at once, and deploy. When `MAINTENANCE` is `restore`, leave it there until that deploy is checked: a job that starts under it releases and deletes no copy. When more than one version takes traffic, the deploy job refuses to run: first do what "When traffic is split" says, below.
   - Begin again with step 2 of the hold: check the settings, wait, and check every copy that the work depends on. The jobs from the gap are older jobs now.
   - Report the gap, also when every copy passes. Go on only when Engineering has agreed.

   When only the setting you changed is not as meant, the hold still stands. Find out why, and begin again with 1.

*When traffic is split.* While more than one version takes traffic, the deploy job stops with "active deployment is not a single version at 100%; refusing to deploy" and the settings stay as they are. A version without the hold goes on working without it, however small its share is. So give one version all the traffic by hand:

1. Read the deployed settings. Choose among the versions they list, which take traffic already:
   - *One has the hold:* the age and `EVICTION` as recorded. Take that one. When writes must stay stopped, its `MAINTENANCE` must be `restore` as well.
   - *None has all of that.* Take the first of these that there is: a version with `MAINTENANCE` at `restore`, under which no job that starts releases or deletes a copy (clients then get `503` for each write); one with `EVICTION: paused`, which keeps the bytes of every copy (of several, the one that also has the recorded age, or if none has it, the one with the longest age: under a shorter age more copies become `released`, and `undo` no longer works for those); the one with the longest age. Unless the version has both the recorded age and the pause, this is no hold. It only lets the deploy job run.
2. First keep merges and new deploys away as 3 says, and let every "Deploy production" run that is running or waiting finish: one that has read a wrong value can still deploy it once the split has ended. Then read the deployed settings again and choose again by 1, because a run that passed its version check before the split began can deploy and end the split itself. When only one version is left, go on with 3. Otherwise give the chosen version all the traffic, in `workers/s3-bridge` and in a terminal (without one, the command answers its own questions with yes):

   ```sh
   npx wrangler rollback '<version id>' --env=""
   ```

   This also works for the newer version. All settings of the version come with it. When the command says that secrets have changed since that version, type `n` (Enter means yes), take the next version by 1, and report it. Then read the deployed settings again. They must list the chosen version alone.
3. Put the file and `VELMORA_EVICTION` right in either case, because the next deploy writes the hold from them. From step 2 on the deploy job can run again, and a deploy ends the hold while one of them is wrong. So until both are right, let no production deploy start, and let nothing merge to `main` but the change that puts the file right. Put the variable right first and then the file. The first deploy after that merge then finds both right, whether the merge starts it or a person does. When the version has the hold, it is on now, and no deploy is needed for it. When it does not, a deploy must run as soon as both are right: start it by hand, unless the merge that put the file right has started one. The hold is back only when the deployed settings show it. If that deploy fails, the job can put back the version you chose, which has no hold: read the settings again, find out why it failed, and deploy again.

Then go on with 4: wait, check every copy, and report the gap. Report the split too, because you ended it.

There is one exception. When writes must stop at once, as for a restore of the database, deploy `MAINTENANCE = "restore"` first. No job that starts under it releases or deletes a copy, so make the comparison after it, and put the hold right before `MAINTENANCE` goes back to `off`.

After the steps that end a hold, the values to compare with are the ones those steps left. Every other production deploy ships the Worker too, with the same effect. So during a hold read the deployed settings after each of them, and do what 4 says when the age or `EVICTION` is not as recorded. A rollback by hand brings back the settings of the version it goes to, so read those with `wrangler versions view <id> --json` first. When its age or `EVICTION` is not that of the hold, do not roll back to it, except to end a split (above): deploy the older code with the settings of the hold.

The storage in R2 grows during a hold, and each row that waits sends itself two queue messages a day. `scrub-stalled` comes later for a repair that is stuck, by the length of the age, so look at the `dead` rows in `/_admin/status`. It can also name a replaced plan that only waits, with "safety copy intact". A hold does not keep the copy of an object that is deleted or overwritten where GC runs (`GC_MODE`), or of an upload that never finished.

**A repair no provider can post (`SCRUB_REPLAN`, `SCRUB_REPLAN_RECOVERY`).** Verify repairs a loss by posting the article again to the network that lost it. A network that only takes reads has no provider to post to, and the same message-id posted elsewhere does not reach it, because the networks that still have the article take it for a duplicate. Verify then reads the loss again round after round until the row is out of attempts and `dead`, with the safety copy still held (`scrub-unpostable`, then `scrub-stalled`). For such an extent verify can replace the article plan (`src/replan.rs` in the bridge crate): the sealed bytes of the safety copy, checked against the extent's SHA-256, are posted under new message-ids by the providers that do post. The extent keeps its plan until every article of the new one was read in full from `REQUIRED_BACKBONES` networks that count. One guarded batch then replaces the plan. The row goes back to `post`, whose job posts nothing here and stores the plan's recovery record, and then to `verify`, which decides the release by the usual rules. The safety copy is held up to that release.

Both switches are off by default and a deploy starts nothing. Neither changes the release rule, so neither needs the durability fence.

- `SCRUB_REPLAN=on` lets verify do this for the scrub repairs that are in verify and those to come. A row that is already `dead` stays so.
- `SCRUB_REPLAN_RECOVERY=<n>` (0 to 8) lets an operator arm up to `n` dead rows a call, by name. Verify works on those and no others.

A row has the attempts of any verify row for all of it. It posts one plan at most, and sends an article again only when the provider it goes to answers that it lacks it. The replaced plan stays on record in `scan_cursors` (`replan:<extent>:<plan_rev>`).

*Dead rows, one and then a few.* Do this only when Engineering has approved the rows, and only during a hold ("Holding every safety copy", above). With a minimum age of `0` the copy is released, and `undo` refused, before anyone has read the object back through its new plan.

These rows can wait. A `dead` row keeps its copy `held` until it is armed, with both switches off too, and reads are served from that copy. When a full copy of the data to another place is wanted first, finish and check that one before step 1.

1. Set `VELMORA_SCRUB_REPLAN_RECOVERY` to `1` and deploy. This changes no row, but the deploy writes the settings of the hold anew. So compare the age and `EVICTION` before and after it, and stop where "Deploying another setting during a hold" says so (above).
2. List the rows, read-only, and keep the output:

   ```sql
   SELECT e.id AS extent, o.generation_id AS generation, e.plan_rev,
          encode(e.cipher_sha256, 'hex') AS cipher_sha256
     FROM outbox o JOIN extents e ON e.id = o.extent_id
    WHERE o.stage = 'dead' AND o.last_error = 'missing-pending' AND e.safety_state = 'held'
      AND e.scrub_result IN ('repairing', 'stalled', 'unrecoverable') AND e.plan IS NOT NULL
    ORDER BY o.updated_at, e.id;
   ```

   This is the row's own target, and `/_admin/replan` is given nothing else. Its `generation` is the version the extent was uploaded with. That stays so when this version is overwritten or deleted and only a copy still uses the extent, as after a rename (a copy, then a delete).

   Before a row is armed, also record every use of its extent: each place in a live version that has it. The drill is given these. The output has object keys, so keep it private:

   ```sql
   SELECT ge.extent_id AS extent, b.name AS bucket, g.key, g.id AS generation, g.size, ge.seq,
          COALESCE(p.generation_id = g.id, false) AS is_current,
          ge.plain_offset AS first, ge.plain_offset + e.plain_size - 1 AS last,
          encode(e.plain_sha256, 'hex') AS plain_sha256
     FROM generation_extents ge
     JOIN extents e ON e.id = ge.extent_id
     JOIN generations g ON g.id = ge.generation_id AND g.state = 'live'
     JOIN buckets b ON b.id = g.bucket_id
     LEFT JOIN objects p ON p.bucket_id = g.bucket_id AND p.key = g.key
    WHERE ge.extent_id IN ('<extent>')
    ORDER BY ge.extent_id, g.id, ge.seq;
   ```

   One extent can have several uses: copies, versions, or two places in one version. The row's own `generation` need not be among them. Each line is proven for itself in step 5, with its own `generation`, `size` and range. Do not arm the row, and report it, when a use cannot be proven: there is no line, `is_current` is false on one (the drill reads the current version of a key and no other), or `last` is below `first` while `size` is not `0`.

3. Write one of them to a file and ask what would be done. This changes nothing:

   ```json
   {"action": "inspect", "extents": [{"extent": "<extent>", "generation": "<generation>",
     "plan_rev": 1, "cipher_sha256": "<64 hex digits>"}]}
   ```

   ```sh
   curl -sS -X POST -H @<bearer header file> --data @<file> '<base-url>/_admin/replan'
   ```

   Go on only with the outcome `ready`. Any other outcome names what keeps the row from it, such as `no-safety-copy`, `no-unpostable-loss` or `another-generation`. Leave that row as it is and report it.
4. Send the same file with `"action": "arm"`. The outcome is `armed`. A second call answers `running` and changes nothing, so a call without an answer can be sent again.
5. Wait. The dispatcher takes the row up, and nothing else is to be sent. `inspect` shows how far it is: `step` goes `armed`, `planned`, `posted`, `live`, and then `stage` goes `post`, `verify`, `release`. A network that does not have the new articles yet is waited for with the usual waits, about 7 hours for each. The plan is replaced when the outcome is `replaced` and `stage` is `release`. The row waits there, with its copy held, until the minimum age is over. It is `done` when its copy is released.

   The network can also have the article again before the plan is replaced. `inspect` tells the cases apart, always with the entry from step 3, unchanged:

   | `outcome` | `stage` | also | Case |
   |---|---|---|---|
   | `replaced` | `release` | `step` is `live`, `plan_rev` is one above the entry's, the copy is `held` | A new plan. It can be taken back. |
   | `running` | `release` | `step` is not `live`, `plan_rev` is the entry's, the copy is `held` | Healed: the old plan passed verify. The copy waits for the minimum age. |
   | `not-dead` | `done` | `plan_rev` is the entry's, the copy is `released` | Healed, and the copy is released, also during a hold when its articles are older than the age. |
   | `running` | `post`, `verify` | | Still on its way. Wait. |

   Anything else is not settled: stop and report it. A healed row has no new plan, so there is nothing to take back, whatever its read says.

   Now prove the extent in each of the first three cases, by reading exactly its bytes back from Usenet. Every use recorded in step 2 needs its own proof. One attempt at one use is these four parts, in order:

   1. *Before.* Send `inspect`, and note the whole answer, `live_at` included. Run the query for the uses again: it must give the lines recorded in step 2, no more, no fewer and none changed. Then run this, read-only:

      ```sql
      SELECT e.id AS extent, o.generation_id AS generation, o.stage, o.next_at, e.safety_state,
             e.scrub_result, e.released_at, e.plan_rev,
             encode(sha256(e.plan), 'hex') AS plan_sha256,
             encode(sha256(e.parity), 'hex') AS parity_sha256,
             encode(e.cipher_sha256, 'hex') AS cipher_sha256
        FROM outbox o JOIN extents e ON e.id = o.extent_id
       WHERE e.id = '<extent>';
      ```

      `generation` and `cipher_sha256` must be those of the row's own target, `stage` and `plan_rev` those of `inspect`, and `safety_state` that of the case. For a new plan `scrub_result` must be `repairing`, `stalled` or `unrecoverable`.
   2. *Read.* Send `POST /_admin/drill/<bucket>/<key>?range=<first>-<last>` with the values of this use. Both ends are included. For an object of `size` `0`, send no `range`.
   3. *Whose answer it is.* Before you look at `match`, the answer must be a `200` with `"source": "nntp"`, `"extents": 1`, the `generation` and `size` of this use, a `range` of exactly its `first` and `last` (`null` for `size` `0`), and a `rebuilt` that is there and is a whole number, `0` or more. An answer with another `generation` is of another object: the key was overwritten. Its `"match": false` says nothing of this extent, which a copy can still use and which can be sound.
   4. *After.* Do part 1 again. Nothing but `next_at` may differ, except that `scrub_result` may be another of its three values.

   What an attempt says:

   - **Proven:** parts 1, 3 and 4 hold, `match` is `true`, `plaintext_sha256` is the `plain_sha256` recorded in step 2, and `rebuilt` is `0`. Do not use `running` for this: it is `null` for a range that starts later in the object.
   - **Rebuilt:** the same, but `rebuilt` is above `0`. The bytes are right, but that many data articles were not found intact by this read, and were made again from parity. So `"match": true` can hide articles that no network has any more. This is not a proof. Stop, keep the copy held and report it. It is no reason to take the plan back, and a later `0` does not settle it by itself.
   - **No answer:** a `503`, or none at all. It says nothing. Wait 10 minutes before the next attempt. Each use gets 5 attempts in all, the first one included and whatever they ended with. When they are used up, stop and report it. Neither a `503` nor used-up attempts are a reason to take a plan back.
   - **Mismatch:** parts 1, 3 and 4 hold, and `match` is `false`, or it is `true` with another SHA-256 of 64 hex digits. Stop, and confirm it with one more attempt at this use, if one is left. Take the plan back (below) only when that attempt is a mismatch too, the case is a new plan, and no attempt at any use of the extent had `"match": true` with the recorded digest under this `live_at`, rebuilt or not. Take back this row and no other, with the `live_at` from part 1. In every other case report it and take nothing back.
   - **Anything else:** another status, a field that is missing or not as part 3 asks, or a change that part 1 or 4 found. Stop, report it and take nothing back. When the uses changed for a known reason, such as a copy or a delete by the customer, record them again as in step 2 and prove every line anew.

   A proof says that these bytes could be read from Usenet through this plan at that moment. It does not say how many networks have them: the read takes each article from any one provider. A `rebuilt` of `0` says that no parity was used, so it does not say that the parity articles are there. The release checks, which ask each network that counts, stay as they are. A proof says nothing of the rest of the object.
6. Then set the variable to the size of the next batch, 8 at most, with the comparison of step 1 before and after the deploy, and repeat from step 3. Start a batch only when every use of every extent of the last one is proven, and nothing is stopped. Before each batch, look at the first `next_at` of the rows of this work that wait at `release`. It must leave time for the batches that remain and for the full reads below. When it does not, raise the age first ("Holding every safety copy", 4). Once the longer age is checked as deployed, count that date as later by the time you added, also while `next_at` still shows the old one.

   After the last batch, and before that first date, read every version that has a use in full from Usenet. The proofs of single extents do not replace this, and this does not replace them. Take one version at a time:

   1. Do part 1 of step 5 for each extent of this work in the version.
   2. Read the version with the drill in ranges that follow each other without a gap, from byte `0` to `size - 1`. Send the first without `state`, and each later one with `&state=<state>` from the answer before it. Each answer must be a `200` with `"source": "nntp"`, the `generation` and `size` of the version, exactly the `range` that was sent, `"match": true`, a `rebuilt` that is there and is `0`, and a `running.bytes` one above the last byte of the range. The last one must have `running.bytes` equal to `size`. Repeat a range that got no answer with the same `state`, after 10 minutes, 5 attempts in all with the first. An object of `size` `0` was read in full in step 5.
   3. Do part 4 of step 5 for the same extents.

   On anything else, stop and report it. Never take a plan back for a full read: a `"match": false` does not say which extent it is about. A `rebuilt` above `0` with `"match": true` means that data articles somewhere in that range were not found intact: keep the copies held, as in step 5. When the answer is `"match": false` and is otherwise about this version and range, make a new attempt of step 5 at each use in that range, with 5 attempts again. Only what step 5 says of one use can lead to taking its plan back. When all of them are proven, the fault is elsewhere in the object.

   A version that still has a `dead` row, or is no longer the current one of its key, is not proven: keep the hold and report it. When the first date comes near before all are read, raise the age in time. After the last version, run the query for the uses once more, for all extents of this work, and compare it with what was proven and read. For a line that is new or changed, prove the use as in step 5 and read its version in full, then run the query again. This finds what is left to read. It does not end the hold: a copy can add a use right after the query.

*Ending the hold after a replacement.* The last look at the uses counts only while nothing can write to the catalogue, from before that look until the hold has ended. A copy that commits in between is a live version nobody read, and once its key is overwritten no drill can read it. Neither `EVICTION=paused` nor asking again stops a write.

**Part 2 needs the write fence ("The write fence", under "The rollback stamp"). Until a version with it is deployed and Engineering has approved its use for this hold ([#570](https://github.com/TogetherWeOwn/velmora/issues/570)), do not go past step 6: keep the hold, raise the age before the first date, and report it.** For as long as that lasts, the operator who armed the rows tracks the first `next_at` of the rows of this work and gets the longer age deployed and checked in time ("Holding every safety copy", 4). The report names that operator and the date. Whoever takes the work over is named there before the first one leaves it.

After a replay, keep the hold and stop if any call of it could still be active ("After a replay, first", there). Otherwise, with that approval and a time agreed for it (writes of clients answer `503`, and no new job runs), one operator does all parts:

1. *Stop new writes.* Set `MAINTENANCE = "restore"` in `wrangler.toml`, leave the settings of the hold as they are, and deploy. Compare the age and `EVICTION` before and after this deploy, and stop where "Deploying another setting during a hold" says so (above). `wrangler versions view <id> --json` must show `restore` for every version that takes traffic, and a signed PUT to a test bucket must answer `503`. No replay and no SQL by hand may write either.
2. *Raise the write fence*, and write its number down. From here on no earlier write of a client can add a use or change which version of a key is seen. Nothing else shows that: a request looks at `MAINTENANCE` once, when it starts, and a CopyObject that started before can commit long after. The 16 minutes are for queue jobs and do not cover it. Neither `0` for `open_writes` in `/_admin/status` nor a quiet catalogue proves that every earlier write has ended. (A replay does refuse such commits. It is for a restore: do not start one for this.)
3. *Look for the last time.* Run the query for the uses in the transaction of step 3 there, for all extents of this work. `fence` must be the number. Every line must be one that was proven, in a version that was read in full, and none may be new or changed. Then record the row, the answer of `inspect` and the digest of the copy for each extent, as step 3 there says.
4. *End the hold* as in "Holding every safety copy", 5, with `MAINTENANCE` still `restore`. Check the number before the deploy, and again after the deployed version was checked.
5. *Lift the fence* with the number. Only its own `200` completes the proof. After any other answer, or none, put the hold back before anything else, with `MAINTENANCE` at `restore`, and go on with "When a check fails" there. After the `200`, set `MAINTENANCE` to `off`, in a deploy of its own, with the same comparison: the age and `EVICTION` must stay as part 4 left them.

The drill, `arm` and `undo` answer `503` too while writes are stopped, so nothing can be proven or taken back then. When part 3 finds another line, keep the hold, lift the fence and set `MAINTENANCE` to `off`, with the comparison of part 1. If the version is the current one of its key, prove and read it as in steps 5 and 6, and begin again with part 1. If it is not, the drill cannot read it: keep the hold and report it. When only `MAINTENANCE` is lost and the fence still has its number, what part 3 said stays true: deploy `restore` again and go on. When the number is gone or another one, what part 3 said is void: keep the hold, or put it back, and begin again. When both were lost after the deploy of part 4, first do what "When `MAINTENANCE` and the fence were both lost after step 4" says there.

Stop, and set the variable back to `0` with the comparison of step 1, when a row is `dead` again, a row stays `posted` for more than a day, step 5 or 6 says to stop, or a `scrub-incident` is logged. Keep the hold until it is settled. The row keeps its copy, and its old plan unless `step` is `live`. A row armed again goes on with the articles it has already posted. It does not post others. A `dead` row at `live` is first put back with `undo`, below.

*Taking it back.* With both switches off no plan is replaced from the next job on, and a row that was on its way is read as before. To put a replaced plan back, send `inspect` with the `plan_rev` of the plan that was replaced, add the `live_at` it answers to the row, and send that with `"action": "undo"`:

```json
{"action": "undo", "extents": [{"extent": "<extent>", "generation": "<generation>",
  "plan_rev": 1, "cipher_sha256": "<64 hex digits>", "live_at": 1800000000000}]}
```

That works while the safety copy is held, that is, until the release (`released` afterwards). The row is then `dead` again, and `arm` proves and uses the same new plan. After a call without an answer send the same file again, with the same `live_at`: it finishes that undo and no other. When the row was armed again since, or the file has no `live_at`, the outcome is `another-activation` and nothing is changed. Take a new `live_at` only to undo the plan that is live now. The outcome `changed` means that another call or job changed the row meanwhile: send `inspect` before anything else.

*The recovery record* (`m/art/<extent>`) follows the catalogue. A replacement is on record when its row leaves `post`, and an `undo` when it answered `undone`. Until then the record still names the plan before. A rebuild from the records in that time gives that plan, with the safety copy held: the new plan was read in full, and the old one is served by the networks that did not lose it. The record is stored in both layouts, the flat one first, and a rebuild reads the flat one first. So it takes the later plan when a call ended between the two puts, also after an `undo`, whose plan has the lower `plan_rev`. The next `post` job, `undo` or `arm` stores a record that a call left behind. Each put names the record it replaces, and R2 refuses it when another one is there by then. A put that arrives late therefore never brings back a plan that was replaced or undone since. A record of a later revision than the catalogue has had stays as it is, also after an `undo`: the catalogue was restored from before it. A catalogue restored from between a replacement and its `undo` makes the replacement live again, and its `post` job puts it on record. Send the `undo` again when you still want it.

With the recovery copy on (`RECOVERY_COPY`), the `post` job also queues a job that sends the new record to the other store, in both layouts. A job of the copy reads the record again after its put, and sends it again when it was stored anew meanwhile. A plan it read before the change does not stay over there when its put arrives last: it is there only until the next put, and a restore in that moment can read it. When the record changed during each of three puts, the job fails and is tried again, or a walk is asked for. The job of the new record can be lost, and an `undo` queues none. The copy then keeps the plan it has until its next walk, once a day. The same holds for a put that the other store takes after its sender gave up on it. A restore from the copy alone gives that plan until then: the one that was replaced after a lost job, which can lack articles by that time, and the replacement after an `undo`, which was read in full. When the record of one layout no longer opens here, the job counts it (`source_unreadable`) and sends the plan of the other layout under its name, which is the plan a rebuild here takes.

*Going back to an older Worker.* It reads a replaced plan as any packed plan. A row it finds in `verify` halfway ends its round and starts over on the plan the extent has. It stores a plan's record under the current `RECORD_LAYOUT` only, and over whatever is there. A rebuild it makes reads the layout of the generation record first, and the two can differ while an `undo` has no answer. So turn both switches off first, send each `undo` that had no answer again, and wait 15 minutes: a job that started before can run that long, and still replace a plan. Then deploy the older Worker when this is `0`:

```sql
SELECT count(*) FROM outbox o JOIN extents e ON e.id = o.extent_id
 WHERE o.stage = 'post' AND e.plan_rev > 1;
```

The automatic rollback of a deploy does not wait for this. So turn no switch on in the deploy that first brings this Worker, only in a later one: a rollback of that one leaves this Worker in place. After the newer Worker is back, send no `undo` for 15 minutes. A job of the older one can run that long. Do not let an older Worker run the jobs of a catalogue restored from before a replacement: it writes the old plan over the record of the new one.

**Watching it.** One row:

```sql
SELECT runs, checked, ok, suspect, repaired, unrecoverable, stalled, incidents, bytes_read,
       last_run_at, last_unrecoverable_at, last_incident_at, last_incident, incident_body_by, lease_until
  FROM scrub_state;
```

Whether it keeps up is a question per backbone and per kind of check (STAT and full). These queries read index ranges only. Each gives a **snapshot**, not a rate:

```sql
-- $1 = the backbone, $2 = now in ms. Single checks: overdue now, and those
-- that today's deadlines put into the next day.
SELECT count(*) FILTER (WHERE stat_at <= $2) AS stat_overdue,
       count(*) FILTER (WHERE full_at <= $2) AS full_overdue,
       min(LEAST(stat_at, full_at)) AS oldest_due_at,
       count(*) FILTER (WHERE stat_at > $2 AND stat_at <= $2 + 86400000) AS stat_next_day,
       count(*) FILTER (WHERE full_at > $2 AND full_at <= $2 + 86400000) AS full_next_day
  FROM scrub_copies WHERE backbone = $1 AND LEAST(stat_at, full_at) <= $2 + 86400000;
-- Single loss confirmations that are due, by the deadline of their own check.
SELECT count(*) AS losses_due, min(due_at) AS oldest_due_at, min(loss_at) AS oldest_loss_at
  FROM (SELECT stat_at AS due_at, stat_loss_at AS loss_at FROM scrub_copies
         WHERE backbone = $1 AND stat_loss_at IS NOT NULL AND stat_at <= $2
        UNION ALL
        SELECT full_at, full_loss_at FROM scrub_copies
         WHERE backbone = $1 AND full_loss_at IS NOT NULL AND full_at <= $2) l;
```

The **flows** come from two snapshots and the log lines of the runs between them. For one backbone and one kind:

- Answered: the sum of its number in `due_answered_by_backbone=` (`{"<backbone>": [STAT, full]}`), the checks that were due and got an answer, good or bad.
- Came due: overdue at the end, less overdue at the start, plus answered.

The backlog shrinks when more are answered than come due. A check moved without an answer (its extent was deleted, is being repaired or cannot be read) lowers "came due" by one, and so does an answer whose log line was lost. Do not compare either flow with `checked`: that counts visits to extents, and one visit can answer several checks. `stat_next_day` and `full_next_day` are a forecast from the deadlines on record, not arrivals: they leave out checks that a run moves into that day later, such as the confirmation of a loss not seen yet.

Each run logs one `scrub: checked=... ended=...` line. `loss_visits=` counts the visits its first share completed, by extent: one can answer several confirmations and routine checks of that extent, and confirmations that the rest of the run answers are not in it. `loss_age_ms=` is the age of the oldest loss among the due confirmations it found for that share, up to 8 extents for each backbone. `due_wait_ms=` is how long the longest overdue check on the first page of the other work had waited, read after that share, and 0 when nothing was left due; it is not the longest wait of the whole run. `refetched=` counts articles recovered from a different provider during repair-source reads. Unreferenced extents are never read. A busy, unknown, or interrupted copy check leaves its deadline unchanged (a loss confirmation among the first looks of a run is moved to now) and removes that backbone from scheduled checks for the rest of the run. The next run can try it again. A repeatedly interrupted oldest BODY check can postpone STAT work on that same backbone across runs; other backbones continue. Visits without a completed check or repair watch do not spend the quota. Held extents' copy checks wait for their repair watch. A run that deferred due checks but could complete none logs `alert: scrub-no-progress`, even when it ends idle.

**Alert lines** (`alert:` in the Worker logs; no key, bucket, message-id or host):

| Line | Meaning | What to do |
|---|---|---|
| `scrub-sample-unkeyed backbone=<backbone>: ...` | A copy of that backbone has no age key: it was enrolled before stage `0010`. The sample skips the backbone (every run), so it measures nothing there. | Stage `0010` assumes an empty `scrub_copies`; key the copy (a backfill this release does not ship) or remove it, then the sample resumes. |
| `scrub-sample-miss <extent> backbone=<backbone> posted_age_days=<days>: ...` | The age sample read that backbone's copy of one of the oldest live extents, and it lacks articles: an old article the backbone no longer serves, or an outage. The loss is on record and is confirmed after `SCRUB_CONFIRM_SECS`. | Nothing for one extent: `scrub-repair` follows if it is confirmed. If they repeat at about the same age, that is the backbone's retention for this data: report the age. |
| `scrub-repair <extent> source=<usenet\|parity\|cache\|safety> lacking=[<backbones>]` | A loss seen twice; the extent is held again and its outbox row is in verify. | Nothing: verify posts what a backbone lacks and the release follows. |
| `scrub-incident <backbone> <lost>/<checked>` | At least 8 extents and more than 12% of checks of the same kind on this backbone failed. At most one re-pin per run triggered by a confirmed loss on a blocked backbone, until 8 clean checks. A re-pin triggered elsewhere must still pass full verification on unresolved copies, including blocked backbones. A BODY incident requires clean BODY checks. | Inspect provider outages, purges and throttling. `last_incident` names blocked backbones; `incident_body_by` identifies those that need BODY recovery evidence. |
| `scrub-stalled <extent> ... safety copy <intact\|written again\|missing, not written>` | A re-pinned extent is still held when its repair should have ended (minimum age + every verify wait + one confirm interval). "intact" / "written again": the copy is pinned in R2. "missing, not written": the copy is gone and could not be written back; it is tried again after `SCRUB_CONFIRM_SECS`. | Look at the extent's outbox row: no provider that posts to the backbone that lacks the article, or a backbone that refuses the stored message-id. For "missing, not written", check the SAFETY bucket now: until the copy is back, the extent has one copy fewer. |
| `scrub-unpostable <extent> lacking=[...]` | A confirmed loss on a backbone no enabled provider posts to. The extent is still re-pinned (unless the run is past its re-pins or under an incident there): verify cannot post it to that backbone, so with two backbones that count it stays pinned (then `scrub-stalled`). | Give that backbone a provider with `post: true`, or let verify replace the article plan (`SCRUB_REPLAN`, above). |
| `scrub-repair-copy-missing <extent>` | Re-pinned, but the safety copy could not be written back (twice). | The watch looks again after `SCRUB_CONFIRM_SECS` and tries to write it from Usenet or the cache. Check the SAFETY bucket if it repeats. |
| `scrub-no-progress ended=... checked=0` | Due checks were deferred or repair reconstruction had no slot, and no scheduled check finished. | Inspect provider health, permit usage and pending due work. |
| `scrub-deferred <extent>` | The read of that extent broke off twice in a row while every backbone answers `STAT`; or, for a loss seen before (`suspect` or `unrecoverable`, kept on record through the break), a look broke off and the last look of it that ended is more than two `SCRUB_CONFIRM_SECS` old (its looks since broke off, or the scrub did not reach it: paused, or runs that ended early). | Look at the providers' health; an interrupted scheduled check stays due for the next run. |
| `scrub-reverify <extent> unproven=[<backbones>]` | A released extent is not releasable under the backbones that count now (one that held it stopped counting): it is re-pinned and verify reads the listed backbones in full. | Nothing, if a backbone was retired on purpose. Otherwise check the provider settings. |
| `scrub-bad-plan <extent> ...` | The extent's packed plan or its parity addendum cannot be read. Its checks wait `SCRUB_CONFIRM_SECS` with their losses kept; no result is recorded, and the run goes on. Repeats every confirm interval. | The stored plan of that extent is damaged or newer than this Worker. Do not delete it; report it with the extent id. |
| `scrub-unrecoverable <extent> ...` | Lost on every backbone, and neither cache nor safety copy is intact. Checked again every `SCRUB_CONFIRM_SECS`. | The object's bytes in this extent cannot be read. Restore from another copy if one exists outside velmora. |

## Usage counters and metrics

Keep native Cloudflare Workers Logs and Traces disabled for the S3
Worker. Cloudflare can attach URL paths to custom logs even with query
redaction enabled and invocation logs disabled. Trace attributes can
also include fetch URLs and R2 keys. Before enabling either signal,
verify on isolated staging that a synthetic S3 request produces a
retained event with no object key, presigned query, authorization
header or body.

The catalogue keeps running totals so that the status and dashboard
routes read a handful of rows instead of counting tables: extents by
state, outbox rows by stage, bytes not yet released and bytes pinned,
live objects and bytes per bucket, posts, verifies and releases per
hour, and the failed and dead counts. Triggers (migration 0020) change
a total in the same statement as the row it counts, so a batch that
fails leaves both as they were.

The migration creates empty tables and reads nothing. The counters are
off until the first recount has gone over every row, and a Worker from
before the migration runs on the new schema unchanged.

While the counters are off, the management usage and bucket answers
count the tenant's live rows instead, so they stay right but cost a read
of every live object of the tenant.

Switching them on (once, after the migration):

1. `POST /_admin/usage/recount` (admin bearer). It starts a recount and
   does a few bounded steps; no statement reads more than a few
   thousand rows. Optional: `steps` (default 4, at most 16) and `chunk`
   (rows per step, at most 4000).
2. The cron continues it, five steps per run. `GET /_admin/ops-snapshot`
   shows `recount` while it runs and `seeded: true` when it has ended.
   Calling the route again also continues it.
3. From then on the cron recounts once a week and compares. A
   difference is logged as `alert: usage counters differ from the
   tables` and kept in `last_recount`; the counters are replaced only
   by `POST /_admin/usage/recount?adopt=1`. `restart=1` abandons a
   recount that is running and begins again; while a comparison is
   running, `adopt=1` alone only continues it, so send
   `restart=1&adopt=1` to replace the counters.

Rows written: with packed plans, 52 per extent and 23 per object with
the counters on, against 46 and 21 with them off (measured on the local
rig; `rows_written_per_extent` in the slice tests prints both).

Start the first recount only when no Worker older than this one still
serves, and before rolling back to one, send `POST /_admin/usage/off`,
also while a recount is still running (a recount counts changes to the
rows it has passed before the counters are on). It switches the
triggers off and drops a running recount, and the totals are rebuilt
by a recount when the newer Worker returns. The route also files the
hour under way and sets the event totals to zero, so they count from
the next recount on.

The route is refused in maintenance and while a restore is replayed,
which is when a rollback may be needed. This statement does the same
to the triggers, from `wrangler d1 execute`:

```sql
UPDATE usage_global SET all_x = 0, all_o = 0, all_g = 0,
       cur_x = '', cur_o = '', cur_g = '', pass = 0;
```

An older Worker compares the number of rows a statement changed with
one, and a statement that also moved a counter reports two.

Read routes, all `GET` and served without a table scan:

- `/_admin/ops-snapshot[?hours=N]`: the totals, the age of the oldest
  due outbox row per stage, the hourly figures (the last 48 hours that
  had an event unless `hours` says another number, at most 168; each
  names its hour) and the state of the recount.
  Posts, verifies and releases count outbox rows leaving that stage
  in the hour, and dead counts rows given up; failures count errors
  recorded, retries in the same stage included. All are as seen: a
  restore replay that closes a row counts as a verify, and a row
  written late is counted in the hour it was written.
- `/_admin/usage/buckets[?after=&limit=]`: objects and bytes per
  bucket, in pages; `next_after` is the cursor. `seeded: false` says
  that the counters are off and the figures are stale or missing.
- `/_admin/cost`: the JSON at `ops/cost/latest.json` in the cache
  bucket, as the cost job left it (404 when there is none).

`ADMIN_READ_TOKEN` (a secret, at least 32 characters, different from
`ADMIN_TOKEN`) opens these three and `/_admin/status`, with `GET` only;
it opens nothing that changes state. `ADMIN_HOST`, when set, is the
only host name on which `/_admin/` answers at all; on any other host
the routes answer 404. A caller through a service binding is held
to it as well: the host name in the URL it fetches is the one checked. It covers `/_admin/` only: creating and deleting a
bucket with the admin token (`PUT` and `DELETE` of `/<bucket>`) stays
on the S3 host names.

Request metrics go to the Analytics Engine dataset bound as `METRICS`:
one request in `METRICS_SAMPLE` (default 10) and every 5xx the Worker
answers itself. A request the runtime ends (an exception, error 1101,
or a limit) gets no point: those are in the Worker's own invocation
figures, not here. A point has
the method, the status class, `s3` or `admin` (or `sub`: a failed
sub-request of a large GET; or `probe`: the internal probe's own reads,
see "Customer-experience probe"), and the colo as text,
and the status, latency in ms, request bytes, response bytes and the
sampling weight as numbers; sum the weight to estimate request counts.
A run of reads from Usenet (cache misses) is a point of kind `cold`,
never sampled. One GET can have several such runs and a copy reads
too, so these points show how much is read from Usenet over time; they
are not a hit rate and are not to be subtracted from the GET count. No
bucket, key, query, header, ID, IP address or token is written.

### Diagnose HTTP 5xx responses

Each handled S3, admin or fan-out 5xx also emits a `req.error.v1` point
with the actual HTTP status in `double1`. This includes the public entry
wrapper's catch-all 500. The error point is independent of request sampling
and the existing `req` points used for the SLO. Do not combine the two
series when counting requests. The error point uses these fields:

| Field | Value |
|---|---|
| `blob2` | HTTP method |
| `blob3` | `s3`, `admin`, `sub` for an admitted fan-out child, or `unrouted` for the wrapper catch |
| `blob4` | Fixed S3 operation label |
| `blob5` | Edge colo |
| `blob6` | Failure stage, or `other` |
| `blob7` | S3 error class when known, otherwise the observed cause or `unknown` |
| `blob8` | Observed cause, such as `ExtentMissing`, `R2Read`, `ColdFillWrite`, `ColdFillReadback` or `ColdFillTimeout` |
| `blob9` | Redacted provider code, if available |
| `blob10` | `legacy`, `smoke`, one of 16 shared `managed_*` buckets, or `unattributed` |

For 501s, `blob8` can identify a known unsupported S3 subresource, header
feature or listing type. Other handler responses may only carry the
`NotImplemented` class and their operation.

The tenant bucket comes only from the verified S3 principal. Each managed
bucket groups multiple possible tenant IDs and contains no ID or full hash.
Errors without a verified principal, including failures before authentication
and fan-out children, use `unattributed`. These points contain no request ID,
bucket name, object key, query values, headers, provider messages or secrets.
Use Workers Analytics separately for responses generated outside the handlers.

```sql
SELECT double1 AS status, blob3 AS route, blob4 AS operation, blob6 AS stage,
       blob7 AS error_class, blob8 AS cause, blob9 AS provider_code,
       blob10 AS tenant_bucket, SUM(_sample_interval) AS requests
FROM velmora_requests
WHERE timestamp >= NOW() - INTERVAL '1' HOUR
  AND index1 = 'req.error.v1' AND (double1 = 501 OR double1 = 503)
GROUP BY status, route, operation, stage, error_class, cause, provider_code, tenant_bucket
ORDER BY requests DESC
LIMIT 100
```

### R2 operations per downloaded TB

Use the `get.r2.v1` and `get.body.v1` points on `METRICS` over the same
closed UTC window. The Worker emits these independently of
`METRICS_SAMPLE`. Multiply every total by Analytics Engine's
`_sample_interval` to account for provider sampling.

| Point | `blob2` | Numeric fields |
|---|---|---|
| `get.r2.v1` | `front` or `part` | Doubles 1–8 are GET, HEAD, PUT, LIST attempts, each as a CACHE/SAFETY pair. Doubles 9–16 pair fully read ciphertext bytes, requested range bytes, missing GET results and GET errors by tier. Doubles 17–18 count pieces discarded while waiting for the client and repeat provider fetches. |
| `get.body.v1` | `full` or `range` | Doubles 1–3 are streamed plaintext bytes, declared plaintext bytes and fan-out child retries at the external response. Partial and canceled transfers contribute the bytes handed to the stream. |

When a direct GET stream or a fan-out child stream ends with a read error
after the first piece, `get.body_error.v1` records the route (`front` or
`part`) in `blob2`, the failure stage in `blob3`, and the error class in
`blob4`. The point contains no request identifiers or provider messages.
Failures before the first piece are recorded through the HTTP response
metrics, and canceling a body alone emits no body error point.

Add attempts from both R2 sources, including failed child invocations.
For Standard R2, multiply PUTs and LISTs per GB by $0.0045, and GETs
and HEADs per GB by $0.00036 to get dollars per decimal TB. Use streamed
plaintext as the denominator. This estimates marginal cost at list rates
from binding attempts. Compare to provider counts by action and status
to account for provider-side retries or billing differences. R2 bucket
totals also include recovery, ingest and maintenance. Keep those
operations in the overall cost report. The download points carry only
fixed labels and counts. A hard isolate termination can drop a point,
and completion timestamps can place a large transfer's R2 work and
body totals in different days.

### R2 operations per S3 request

For the object GET ratio, divide the weighted sum of doubles 1 and 2
from `get.r2.v1` (parent and children, including misses and retries)
by the weighted count of `get.body.v1` (object bodies served to the
client). The attempt count also includes GETs that failed before sending
a body. The body count includes partial transfers and zero-length objects
that returned 200. Use the same closed UTC window for both. A request
spanning multiple extents can need one GET per R2 extent even when all of
its metadata came from the catalogue. GET-method request counts mix
listings with downloads. R2 bucket metrics include background traffic.
Report those totals separately for the service bill.

`metadata.r2.v1` adds one Analytics Engine write for each routed S3 HEAD
or LIST when `METRICS` is bound, independent of `METRICS_SAMPLE`. That
includes requests that made zero R2 binding calls. It uses the same first
eight counters as `get.r2.v1` and adds CACHE and SAFETY delete attempts
as doubles 9 and 10. Normal catalogue reads are expected to show zero.
The recovery-mode revocation checks can read SAFETY.

```sql
SELECT blob2 AS operation, SUM(_sample_interval) AS requests,
       SUM(_sample_interval * (double1 + double2 + double3 + double4 + double5 +
           double6 + double7 + double8 + double9 + double10)) AS r2_ops
FROM velmora_requests
WHERE index1 = 'metadata.r2.v1' AND timestamp >= NOW() - INTERVAL '1' HOUR
GROUP BY operation
```

A returned row with requests and zero calls establishes coverage for
that operation in the window. An operation with no row has no observed
traffic.

### Cold-read cache admission

`COLD_FILL` decides when a GET that reads a released extent from Usenet
writes it to CACHE. Unset or `reread` caches it only if the extent's
`last_read_at` is under 24 hours old. Release seeds that stamp from the
creation time for eviction order. For extents under 1 MiB, the first
actual read replaces that creation stamp and a subsequent cold read can
promote the extent. When the read skips promotion, the GET serves from
the ciphertext the cold reader holds, authenticates every chunk it
serves, and stamps the read, so a re-read within 24 hours fills.
Such a read skips the fill PUT and its readback GET. Any CACHE probes
the GET made before reading Usenet are charged as for any cold read.

What the cold reader checked depends on what it read:

- **Only the articles that hold the range.** Each matched the SHA-256 of
  its plan row. The extent's SHA-256 was not checked, because the rest
  of the extent was not read. These bytes are never written to CACHE.
- **The whole extent.** Every article and the extent's SHA-256 matched.
  This is the only ciphertext a fill writes. A range read also ends here
  when one of its articles does not arrive intact, or when the extent
  turns out to need a fill.

`always` restores a fill and readback on every cold read. Extents that
are not released, or no longer releasable, always fill, the latter as
their safety copy.

### Hot-cache size proposals

Production sets `HOT_CAP_MODE = "shadow"`. About once an hour the
dispatcher stores a proposed cap between `HOT_CAP_MIN_BYTES` (10 GiB)
and `HOT_CAP_MAX_BYTES` (100 GiB). Eviction uses `HOT_CAP_BYTES`
(100 GiB) and nothing else. The maximum equals the cap, so demand for
more reads `capped_at_max` and never proposes a larger cache.

`GET /_admin/status` shows the latest decision under `hot`:

- `cap_bytes` and `ctl.cap_after` are the cap that eviction uses. In
  shadow both stay `107374182400`.
- `ctl.target`, `ctl.reason`, `ctl.step` and `ctl.at` are the proposal.
  The status keeps only the latest one, and the Worker's log line for
  each decision is not retained. Record the status every hour to keep a
  history.
- A decision with valid inputs and no stored sample reads `hold_err`.
  It stores a baseline sample and proposes nothing.

Each decision turns the counts since the stored sample into daily
rates. Fixed mode pauses counting and makes no decisions, but it leaves
the stored sample and proposal in place. After a return to shadow, the
next decision divides the counts by the whole time since that sample,
the uncounted fixed period included. It can propose a shrink at once,
with reason `idle` or `shrink` and `ctl.reads_day` far below the real
reads. The rates are averages over past decisions, so that low estimate
also weighs on the proposals that follow.

Reads are counted in each isolate and sent in batches. When a batch
fails or its answer is lost, the counter `hotc_unsure` in `meta` goes
up. The next decision then reads `hold_unsure`: it keeps the last
proposal and starts a new sample. Counts held by an isolate that the
runtime evicts are lost without a trace, so a proposal can be too low.

Held copies are not in the measured set. While `SAFETY_MIN_AGE_SECS`
holds new uploads, their bytes are left out but their reads are not,
so proposals made in that time can be far below the size needed.
Proposals can also stay low after the hold ends and the released
copies join the measured set.

Disregard a proposal that a return from fixed or held copies can bias.
Use it only when representative, continuous measurements support it:
hourly status records over normal traffic, with no fixed period and no
`hold_unsure` among them.

To stop proposing, set `HOT_CAP_MODE = "fixed"` in `wrangler.toml` and
deploy. Fixed mode ignores the stored state, so nothing needs cleaning
up. It keeps that state, and a later return to shadow starts from it.

Before `adaptive` is ever deployed, check the stored state:

```sql
SELECT k, v FROM meta WHERE k IN ('hot_cap_target', 'hot_ctl_applied_cap');
```

`hot_ctl_applied_cap` must be absent or `0`, and `hot_cap_target` at
most `HOT_CAP_MAX_BYTES`. Adaptive keeps a stored cap above the maximum
when the two rows match.

### Sampled queue attempts

`JOB_METRICS_SAMPLE` controls `job` points on `METRICS`: `8` when unset.
For local tests set `1` to sample every claimed attempt. `0` or a malformed
value disables points. The managed production deploy does not carry
dashboard-only variable overrides into a new deployment. Early wakes,
duplicate deliveries that claim nothing, and abandoned attempts emit no point. A verify attempt that reaches the repair read is labeled `repost`
instead of emitting a second point. This does not change queue decisions
or permit admission.

- `blob1`–`blob6`: `job.v1`, job kind, outcome, extent size class, queue lane,
  and `-` (queue events do not supply a trusted colo). All are fixed labels.
- `double1`–`double3`: sampling weight, logical extent bytes, total attempt ms.
- `double4`–`double9`: ms to first permit, total sleep ms while polling for a
  slot, R2 load ms, connect ms, wire-phase ms, and catalogue advance ms.
  These phases need not be disjoint. A phase not reached is zero.
- `double10`–`double13`: peak permits held at once, sockets wanted, articles,
  and ms from the first grant to the last observed release.
- `double14`–`double20`: decoded payload bytes in fully written `POST`
  bodies to IDs `p1`–`p7`, including repeats and even if the final reply
  is lost. Refusal before the body or a partial write does not count. No
  provider ID is written as text, and nothing is attributed to other IDs.

To estimate claimed attempts, filter `index1 = 'job'` and sum
`_sample_interval * double1`; for byte totals, also multiply by `double2`.

### S3 failure stages

Workers Analytics (GraphQL) can show HTTP status counts, including
responses from the runtime. Use the [Analytics Engine SQL API][ae-sql]
to break down Worker-answered GET errors (including range GETs) and
5xx responses to HEAD, PUT (including UploadPart), and the POST for
CompleteMultipartUpload. This uses the existing request point, with
colo still in `blob5`:

- `blob6`: `auth` (authentication, including the key and bucket
  lookups), `lookup` (catalogue reads, including write-path restore and
  upload state checks), `commit` (catalogue writes or publication that
  could not complete), `stamp` (rollback-stamp check or update failure
  not attributed to the blob store), `plan` (GET metadata, range or
  extent planning), `grant` (fan-out grant creation,
  admission, scope, or a granted generation that no longer exists),
  `subrange_transport` (binding/stream setup or opening the first
  sub-request), `subrange_length` (first sub-range's declared length),
  `subrange_status` (other non-200 first sub-range response), `r2`
  (blob-store failure or warm copies unavailable without a cold plan),
  `nntp` (provider read failed or was interrupted), `slot_wait` (timed
  out waiting for a provider connection slot), `budget` (byte-budget
  exhaustion), `decrypt` (could not open verified cold bytes), or
  `other` (unclassified, including an HTTP response-conversion fallback).
- `blob7`: `le_1gib` or `gt_1gib` for the full object size when known
  (for PUT, the accepted decoded length; for CompleteMultipartUpload,
  the assembled size once planned); `unknown` if it was not available,
  including UploadPart, which does not know the whole object size. This does not disclose the exact object size or indicate that a
  range fanned out.
- `blob8`: the serving tier of the response's first piece, which sets
  `double2` for a GET: `cache` (R2 cache hit), `safety` (R2 safety copy),
  `cold` (Usenet read, verify, optional cache fill) or `list` (a
  catalogue-only answer: listings and bucket location, CORS and versioning reads). Points of other operations (PUT, HEAD, fan-out
  parents and children) carry no tier and keep five blobs. When a tier is
  present, `blob6` and `blob7` are empty strings unless the request
  failed, so `blob6 != ''` still selects failures only. A cache copy the
  catalogue does not count reads as `cold`, because the cold path is tried
  first. A range GET reports the tier of its first piece.

With `GRANT_REFUSAL_REASONS=on` (off when unset or set to anything else),
child grant refusals set `stage` `grant`, `err` `<Reason>` and `code`
`<detail>` on the request record. `Expired` reports whole seconds past expiry. `EdgeHeader`
reports only allowlisted header labels joined by `+`, with unlisted
matches collapsed to `other`. For the existing GET 403 points, use
`blob4 = 's3'`, `double1 = 403`, and the `grant:` prefix in `blob6`:
refused children never acquire the `sub` route label. The point carries
only `grant:<Reason>`, not the log detail. The child's 403 and the
parent's response and telemetry are unchanged.

Production sets it in the `[vars]` table of `workers/s3-bridge/wrangler.toml`;
a Dashboard-only variable does not survive the next CI deploy.

A failed queue wake-up does not produce an `outbox` response stage. The
write has already committed, and the dispatcher can resend from the
outbox. The response and its count remain those of a successful write.

For example, group public S3 GET 500s over the last hour by stage and
size class (`velmora_requests_dev` for dev):

```sql
SELECT blob6 AS stage, blob7 AS size_class,
       SUM(_sample_interval * double5) AS requests
FROM velmora_requests
WHERE timestamp >= NOW() - INTERVAL '1' HOUR
  AND index1 = 'req' AND blob2 = 'GET' AND blob4 = 's3'
  AND double1 = 500 AND blob6 != ''
GROUP BY stage, size_class
ORDER BY requests DESC
```

For short clusters, group public S3 PUT and HEAD 500s by UTC minute,
method and stage:

```sql
SELECT toStartOfMinute(timestamp) AS minute, blob2 AS method,
       blob6 AS stage, SUM(_sample_interval * double5) AS requests
FROM velmora_requests
WHERE timestamp >= NOW() - INTERVAL '1' HOUR
  AND index1 = 'req' AND blob2 IN ('PUT', 'HEAD') AND blob4 = 's3'
  AND double1 = 500 AND blob6 != ''
GROUP BY minute, method, stage
ORDER BY minute DESC, method, stage
```

To see where small GET latency goes, group by serving tier (public S3
GETs of at most 1 MiB; `double2` is latency in ms, `double4` bytes out):

```sql
SELECT blob8 AS tier, blob5 AS colo,
       SUM(_sample_interval * double5) AS requests,
       quantileExactWeighted(0.95)(double2, _sample_interval * double5) AS p95_ms
FROM velmora_requests
WHERE timestamp >= NOW() - INTERVAL '1' DAY
  AND index1 = 'req' AND blob2 = 'GET' AND blob4 = 's3'
  AND double1 IN (200, 206) AND double4 <= 1048576 AND blob8 != ''
GROUP BY tier, colo
ORDER BY requests DESC
```

The empty-stage filter omits older points. To include 503s (for example,
byte-budget exhaustion), use `blob3 = '5xx'` instead of `double1 = 500`.
To inspect failures inside admitted sub-requests, query `blob4 = 'sub'`
separately; do not add these to public counts. The Worker reports
one response point before streaming the body. Failures after that
point, including later sub-range failures on the front request, do
not change its HTTP status or that point.

[ae-sql]: https://developers.cloudflare.com/analytics/analytics-engine/sql-api/

### Customer-experience probe

`.github/workflows/cx-probe.yml` runs `tools/cx_probe.py` (both land in a
follow-up change to the one that adds the route) every half hour
on a GitHub-hosted runner in the US East, in the protected `production`
environment. Each run signs 30 GETs and 6 HEADs of one 28-byte object
(`velmora-cx-probe/fixture.txt`) with a read-only key on the primary S3
host: about 1,440 GETs a day, so about 144 ENAM points a day at
`METRICS_SAMPLE = 10`. It only reads. It has no state, creates nothing,
and has nothing to clean up.

The Worker writes the route `probe` (`blob4`) for a verified request on the
bucket `velmora-cx-probe` (`PROBE_BUCKET` in `crates/velmora-bridge/src/metrics.rs`).
A request that fails authentication is never marked, and the bucket name
is unique, so tenant traffic cannot take the route. Every verified
method on that bucket is marked. The bucket holds the fixture and
nothing else, and no member data. If the probe only partly runs in a
window (fewer than 100 ENAM GET points a day), the verdict is
`INCONCLUSIVE`; with no probe ENAM point at all in the window the
readback falls back to tenant traffic.

Set up once (operator, admin token on the primary host; the `ro` key is the
only value stored, as the `production` environment secrets
`VELMORA_CX_PROBE_KEY_ID` and `VELMORA_CX_PROBE_SECRET`):

1. `PUT /velmora-cx-probe` with the bearer, then a short-lived `rw` key
   (`POST /_admin/keys`, `{"buckets":["velmora-cx-probe"],"perm":"rw"}`).
2. Put `fixture.txt` (the exact bytes `cx_probe.BODY`) with that key,
   then revoke it (`DELETE /_admin/keys/<id>`).
3. Make the `ro` key the same way and store it as the two secrets.

To stop the probe, disable the workflow first, then revoke the `ro` key
(a revoked key under a running workflow fails the job every half hour).
To roll the whole probe back, also delete the object (with a short-lived
`rw` key), then the bucket, and remove the two secrets.

### CX readback

`ops/cx_readback.py` reads the points above for closed UTC days and
reports against the CX targets: warm GET p95 at most 60 ms from ENAM
colos, non-503 5xx at most 0.01% and 503 at most 0.1%. It only runs
read-only analytics queries: Analytics Engine SQL and one Workers
Analytics query.

```sh
CF_API_TOKEN=... CF_ACCOUNT_ID=... python3 -I ops/cx_readback.py --days 7 --json cx.json
```

- The internal probe (above) has its own route, `probe` in `blob4`, so
  every figure on the `s3` route leaves it out. Its ENAM GET p95 becomes
  the ENAM verdict once the window holds 100 ENAM GET points a day (fewer
  is `INCONCLUSIVE`); with no served ENAM probe GET, the verdict uses
  tenant tiers or the cold-run range below. The probe's object is read again and again, so its
  p95 is a warm p95. Its failures are listed in the report, and its 5xx
  are not in the customer error rates. Its `req.error.v1` points carry
  `blob10 = probe`.
- Latency is `double2` of 200/206 GETs and 200 HEADs on the `s3` route:
  the Worker's time to hand over the response head, without the
  client's round trip to the colo. ENAM is a fixed list of colo codes.
  Points carry no S3 operation, so GET includes bucket listings.
- GET points carry the serving tier in `blob8` (`cache`, `safety`,
  `cold`, `list`). Once tiers cover at least 95% of tenant GET weight,
  tenant warm GET p95 uses only `cache` and `safety` points. Coverage
  excludes untiered zero-byte GETs. Each tier-based verdict needs at
  least 20 points in its own sample. The report adds a per-tier
  table for responses of at most 1 MiB (p50/p95, slow share over 500 ms,
  share of all slow requests) and a verdict `small_get_p95_ms_noncold`:
  p95 of all-colo GETs of at most 1 MiB served by `cache`, `safety` or
  `list`, target at most 500 ms. Fewer tiered points than that make the
  verdict `NO TIER DATA`/`INCONCLUSIVE`, not a pass. Days recorded before
  the tier shipped keep the old method: warm GET p95 is a range, with
  `cold` points counted over the window widened by six hours on both
  sides, as a run is recorded when its read ends, so a day can be read
  only from 06:00 UTC the next day. A GET whose cold read starts more
  than six hours after its response head is not covered. Each cold run
  could sit behind a sampled point, so it drops the heaviest point
  weight: from the slow end for the low figure, from the fast end for
  the high one. Only a high figure within the target passes, only a low
  figure above it fails, and anything else is `INCONCLUSIVE`. A latency
  query that hits the row cap gets `TRUNCATED`, not a verdict.
- 2xx points are sampled (`METRICS_SAMPLE`), so a quiet day has few
  latency points; the report gives the count.
- Error rates leave refused fan-out children out of the denominator,
  and divide by a lower bound of the sampled request count (three
  standard deviations), never below the 5xx count.
  Workers Analytics covers a 500 the JavaScript entry answers after a
  Rust throw. The 5xx of all HTTP invocations (admin and
  sub-requests included) are also divided by the public requests, and
  each verdict uses the worse rate. If that query fails, no rate passes:
  a rate within target is `INCONCLUSIVE`.
- Analytics Engine error diagnostics use coarse tenant buckets. For
  per-tenant averages, pass `--tenant-labels FILE`, a private JSON object
  mapping short report aliases to managed tenant IDs. In addition to the
  analytics credentials, set `VELMORA_CX_ADMIN_ORIGIN` to the HTTPS admin
  origin and `VELMORA_CX_ADMIN_TOKEN` to the operator bearer inside the process.
  The report contains aliases and totals. Days before metering coverage
  or a tenant's first full day are excluded. The average divides recorded
  bytes, including late arrivals, by all covered UTC seconds, including
  idle days.
- The tool uses `GET /_admin/usage/tenant-downloads?tenant=…&first=…&last=…`.
  The range uses inclusive UTC day numbers since 1970-01-01 and allows up
  to 90 closed days. The admin ingress restricts this route to the operator
  bearer. It reads the established coverage date and the tenant's stored
  byte counts using SQLite SELECTs. Billing cutoff publication stays in
  the management usage handler.

## Looking up a request by its ID

Every S3 answer carries `x-amz-request-id` and `x-amz-id-2`, both set to the
request's ray ID without the data center suffix (`a634c543b84792ce`). An XML
error repeats it in `<RequestId>` and `<HostId>`. A request through a service
binding has no ray ID and gets an ID ending in `-local`. A client that quotes
the `cf-ray` header (`a634c543b84792ce-CDG`) gives the same ID with the suffix.
A request whose `cf-ray` header has the suffix gets the ID without it; any other
value than these two forms is no ray ID, and the request gets a `-local` ID.

The fetch handler writes one JSON record per answered request
(`src/request_log.rs`, built by `ingress::record`):

| Field                   | Value                                                                                  |
| ----------------------- | -------------------------------------------------------------------------------------- |
| `msg`                   | `req`                                                                                  |
| `requestId`             | the `x-amz-request-id` the client got                                                  |
| `cfRay`                 | the ray ID with its data center, as the client's `cf-ray` header shows it              |
| `op`                    | the S3 operation (`PutObject`, `CopyObject`, `ListObjectsV2`, `PreflightRequest`, `FanoutSubrange` for a sub-range read, `unrouted`, ...) |
| `method`                | the HTTP method                                                                        |
| `bucketHash`            | the first 8 bytes of SHA-256 of the bucket name, in hex                                |
| `bucket`                | only for the internal routes `_fanout` and `_admin`; any other name is hashed            |
| `status`                | the HTTP status the client received                                                    |
| `durationMs`            | receipt to the answer's headers; a streamed body may continue after it                 |
| `bytesIn`               | the request's `Content-Length`; 0 when unknown                                         |
| `bytesOut`              | the size of a buffered body, or the `Content-Length` of a streamed one (0 when unknown); 0 for HEAD |
| `errorClass`            | `null` below 400; otherwise the S3 error code, the observed failure or `http_<status>` |
| `stage`, `err`, `code`  | for a 5xx or a child grant refusal only: see "S3 failure stages"                       |

The record never holds an object key, a customer bucket name, the query (presigned
credentials), a header or a body. To find the bucket of a record, hash the
member's bucket name the same way and compare.

`entry.mjs` answers a throw from the Rust Worker with an S3 `InternalError`
that carries the same ID, and writes a record with `errorClass` `thrown`,
`op` `unrouted` and `bucketHash` `null`.

To look up an ID a member quotes:

1. If the member quoted a `cf-ray` value, drop its three-letter data center
   suffix (`-CDG`). Keep an ID ending in `-local` as it is.
2. In the Cloudflare dashboard, open the `velmora-s3` Worker, then
   **Observability** and **Events**. Workers Logs must be on for the Worker.
3. Choose a time range that includes the request. Filter on `requestId` equals
   the ID.
4. The `req` record gives the operation, status, duration, bytes and error
   class. Other lines from the same invocation (`cold read:`, budget lines)
   share its ray ID.

## Where a PutObject spends its time

A signed PutObject (not a copy, and not a body above one extent) that
carries the request header `x-kofra-timing: 1` is answered with a
`Server-Timing` header of whole milliseconds. Any other value of the header
asks for nothing. It is sent on success only, after the request was
authenticated, and it holds durations and nothing else. The header need not
be signed. The public entry point adds its own timing to successful
responses even without this header.

| Hop       | What it covers                                                                              |
| --------- | ------------------------------------------------------------------------------------------- |
| `auth`    | the signature, the key, the bucket, its grant and the replay flag (one catalogue read)      |
| `gate`    | the restore gate, and for a conditional PUT the check of its condition (a catalogue read)   |
| `budget`  | the wait for room in the byte budget before the body is read                                |
| `blob`    | reading the body, sealing it and storing it in `SAFETY` (the first R2 write)                |
| `hold`    | a conditional PUT's hold on the key (a catalogue write); 0 for any other PUT                |
| `floor`   | raising the key's floor in the catalogue (a catalogue write)                                |
| `record`  | sealing and storing the generation's recovery record in `SAFETY` (the second R2 write)      |
| `refused` | only after a refused commit: the transaction the key's newer id or condition refused        |
| `retry`   | only after a refused commit: removing the record and minting the next id                    |
| `commit`  | the catalogue transaction that publishes the generation                                     |
| `scheduled` | scheduling the queue notification under `waitUntil` after the outbox commit                 |
| `jobs`    | sending the notification inline when the host has no background runner                      |
| `total`   | the handler, from the first hop to the answer; the edge and the network are outside it      |

The Worker answers after the safety copy, recovery record and catalogue
transaction are durable. `scheduled` measures only the handoff. A failed
send clears the sent mark for the dispatcher, and a lost task is retried
when the mark ages out.

After a refused commit the attempt starts again at `hold`, so `hold`,
`floor` and `record` appear once per attempt. A hop that does no I/O reads as
0 ms: the runtime clock only moves at I/O. Subtract `total` from the client's
wall time to see what the network and the edge cost.

## KEK

The escrow file holds one `VELMORA_KEK_<version>=<base64 of 32 bytes>` line
per version, mode 0600, outside any repository. `ops/kek-restore.sh` sets
each one as a Worker secret through stdin. Nothing else can replace a lost
KEK.

A ListObjectsV2 continuation token is signed with the active version
(`VELMORA_KEK_ACTIVE`). A Worker accepts a token of any version it holds, so
keep the earlier secrets after a rotation: a listing that began before it
then goes on. A Worker cannot check a token of a version above its own
active one. While a rotation, or its rollback, splits traffic between two
Worker versions, a listing can still stop with `400 InvalidArgument`, and
the client has to start it again.

## Naming a wasm frame

The deployed wasm has no `name` section (bundle.sh drops it to keep the
bundle small: about 800 KB, about 8 ms on a request served by a new
isolate), so a panic's message is logged as before but
its trace frames read `wasm-function[N]:0xOFF` instead of Rust function
names. To name a frame:

1. Find the deployed version's message, `ci <run id>.<attempt> <sha>`
   (`wrangler deployments list`, or the dashboard).
2. Download the `s3-bridge-symbols` artifact of that CI run (kept 90
   days): `gh run download <run id> -n s3-bridge-symbols`. It holds
   `index_bg.unstripped.wasm`, the same wasm with the names kept.
3. Function `N` is entry `N` of its `name` section. Any wasm tool reads
   it; `wasm-tools print index_bg.unstripped.wasm` prints it as the line
   `(func $<name> (;N;) ...`. Function indices and code offsets are the
   same in both files.

After 90 days, rebuild at `<sha>` with the same toolchain
(`bash bundle.sh`) and use `symbols/index_bg.unstripped.wasm`; a
different rustc may number the functions differently.

## Catalogue cutover to Postgres

These are opt-in operator tools; they do not deploy a Worker or switch its
backend. Stop writers and arm the D1 restore fence before taking a **full**
export with `catalog-export.sh`. Keep its verified manifest and original SQL;
the wrapper disables Wrangler disk logging and redacts upload/download URLs.
Do not run raw `wrangler d1 export` to obtain this receipt. Keep the frozen D1.
Never use a live export, a subset of tables, or a reverse PG-to-D1 copy to roll back. Run these host tools from a trusted checkout with Python 3.11+, psycopg 3.2+
(`psycopg[binary]`), `sqlite3` with `-safe`, `psql`, and `zstd` for a compressed
export. Keep the inputs, working files and output receipts in a private
operator-owned directory (`umask 077`).

1. Record the freeze start and the exact `restore_state` rows before and after
   the D1 arm. Use `pg-cutover-disarm.py --f1 pre-arm.json --prepare-f1 f1.json`
   to generate a new private receipt from the pre-arm data. The F1 JSON contains
   `f1_started_at_ms` (integer), `d1_uuid`, `worker_name`, `f1_attempt_id`
   (new random 32 lowercase hex digits),
   `restore_state_before` (row object or `null`) and `restore_state_armed`
   (row object). Each row object has `id`, `state`, `since_ms`, `started_at`,
   `finished_at`, `reached_phase`, `reached_after`, and `reached_extent`.
   The arm has `id=1`, `state="replaying"`, `since_ms=-1`, `started_at` equal
   to the pre-arm value plus one (or 0 if no previous row), `reached_after`
   equal to the attempt id, and null finish/phase/extent fields. Use
   `pg-cutover-disarm.py --f1 f1.json --remote --database <D1-UUID>
   --operation arm-f1 --confirm-fence`, and require one changed row before
   draining. Replay ignores `reached_after` while `reached_phase` is null.
2. While the D1 writers are still frozen, collect the independent source
   witness. It checks indexed first/last keys and the table set; PK-less tables
   use capped indexed rowid pages. It never counts or scans an unbounded D1
   table. The load/copy and verify modes do not call D1. Use the manifest
   returned by `catalog-export.sh` and its original SQL or verified, reassembled
   `.zst` file. The export command removes its staging files. In a new private
   working directory, retrieve the exact printed bucket and manifest key via
   the exporter's configured R2 rclone remote. Stop on any missing part or
   size/digest mismatch; do not run `catalog-import.sh` to retrieve the files.

   ```sh
   set -eu
   umask 077
   rclone copyto -- "$EXPORT_REMOTE:$EXPORT_BUCKET/$MANIFEST_KEY" export.manifest.json
   jq -er '.parts[] | [.key, .bytes, .sha256] | @tsv' export.manifest.json > export.parts.tsv
   : > export.sql.zst
   while IFS="$(printf '\t')" read -r key bytes digest; do
     rclone copyto --ignore-times -- "$EXPORT_REMOTE:$EXPORT_BUCKET/$key" export.part
     test "$(wc -c < export.part)" -eq "$bytes"
     printf '%s  export.part\n' "$digest" | sha256sum --check --status
     cat export.part >> export.sql.zst
   done < export.parts.tsv
   test "$(wc -c < export.sql.zst)" -eq "$(jq -er .zst_bytes export.manifest.json)"
   printf '%s  export.sql.zst\n' "$(jq -er .zst_sha256 export.manifest.json)" | sha256sum --check --status
   ```

   Keep the generated SQLite seal beside `frozen.sqlite`.

   ```sh
   python3 ops/pg-copy.py --capture-boundaries --f1 f1.json > boundaries.json
   python3 ops/pg-copy.py --export export.sql.zst --sqlite frozen.sqlite --f1 f1.json \
     --manifest export.manifest.json --source-boundaries boundaries.json > census.json
   ```

   The loader rejects wrong bytes or digest before opening SQLite, and checks
   the independent D1 witness before publishing a local seal. The census
   reports storage classes, held/releasing count and oldest `created_at`
   (`s_held_ms`), extent count and timings. Do not coerce violations, ignore an
   arm mismatch, or repair a source seal. A literal NUL also stops the run.
3. Provision the destination roles and a fresh schema with `kofra_app` schema
   `USAGE` revoked. Use the migrate role and the literal, mode-0600 libpq file
   described in [the Postgres schema guide](../pg/README.md). The script runs
   the pre schema in import mode, creates a persistent claim marker under the
   catalogue write lock, then does FK-ordered binary COPY and applies the post
   schema. Interrupted or invalid copies remain fenced. Do not clear a marker
   to reuse the target; inspect the failure, then rebuild a fresh target.

   ```sh
   python3 ops/pg-copy.py --sqlite frozen.sqlite --f1 f1.json --pg-env pg.env \
     --manifest export.manifest.json --source-boundaries boundaries.json --apply > copy.json
   python3 ops/pg-verify.py --sqlite frozen.sqlite --f1 f1.json --pg-env pg.env \
     --manifest export.manifest.json --source-boundaries boundaries.json --activate > verify.json
   ```

   The imported `outbox.seq` follows the **exported** SQLite rowid order,
   `scan_cursors` omits `revive`, and imported `restore_state` is the recorded
   pre-arm row. Verification checks counts and length-prefixed content on both
   sides; PK tables use keyset chunks and logs give a chunk ordinal and range
   fingerprints, never raw keys. PK-less tables use a multiset hash, including
   duplicates. `pg-verify` without `--activate` is read-only. Explicit
   activation follows successful content and schema checks and atomically drops
   the marker and grants `USAGE`. Keep maintenance on through the PG read canary.
4. Before starting the first deployment that admits writes on PG, persist the
   F7 boundary in D1 with `pg-cutover-disarm.py --f1 f1.json --remote --database
   <D1-UUID> --operation mark-f7 --confirm-fence`. Proceed only on one changed
   row; keep the output receipt with the freeze records. The marker is never
   cleared to attempt R0.

### Rollback

- **R0, only before F7 starts:** use `python3 ops/pg-cutover-disarm.py --f1
  f1.json --remote --confirm-r0 --database <D1-UUID> --worker <name>` with the
  scoped Cloudflare credentials in the process environment. Local tests use
  `--local --database <name> --config <wrangler.toml> [--persist-to <dir>]`.
  The remote tool refuses missing deployment history or any PG version since
  F1 without `MAINTENANCE=restore`, then restores the previous row (or deletes
  the initial arm) only if the exact attempt still matches and no durable F7
  marker exists. A zero-change response distinguishes an already-restored row
  from a different arm, but never authorizes a version rollback on its own.
- **R1b, once F7 starts:** freeze and pause PG writers, apply
  `pg-restore-arm.sql` with the migrate role and `ON_ERROR_STOP`, then drain.
  This SQL takes the same catalogue lock and refuses an incomplete import. It
  uses the public schema's fixed lock by default; tests set `search_path` and
  `velmora.lock_key` for the isolated schema. For R1b, set the session's
  `velmora.cutover_attempt` to the F1 attempt id before arming so the SQL also
  stamps the frozen PG epoch for access reconciliation. Wait at least 15
  minutes from that stamp before producing the access report, applying it, or
  starting replay: an older Worker invocation may still commit a revocation.
  Select D1 with maintenance still on and apply the durable access revocations
  before replay. Use a report taken against that exact frozen PG epoch. Before any
  revocation and before reopening, re-read the access delta in a fresh bounded
  read-only PG snapshot and require it to match the report. A matching epoch
  or WAL position alone does not prove access is unchanged. Compute the exact
  replay start with `python3 ops/pg-cutover-disarm.py --f1 f1.json --r1b-census
  census.json`. Pass the returned `since_ms` and `margin_ms` to `catalog-replay.sh`
  (margin 0; the tool already subtracts ten minutes). If `held_missing_total`
  is nonzero, replay again from zero. Status 4 is the usual end here: go on as
  "Restore", step 4, says, and run `catalog-check.sh` until it ends with 0, or
  until every file under `lost_files` and `unresolved` is settled and none is
  left unnamed. Keep maintenance on through clean replay,
  that check and read verification; do not reopen with unresolved damage or wrong-bucket
  results. Restore the recorded queue/runner states after rollback and verify
  their progress.

Run the local copy tests with `python3 tools/test_pg_copy.py`. For the integration
cases set `WP5_TEST_PG_SOCKET` and `WP5_TEST_PG_PORT` to a disposable local cluster
and `WP5_TEST_WRANGLER` to a local Wrangler executable. Do not point the tests at
an existing shared or production cluster.
`tools/test_pg_rollback.py` takes the same cluster. It kills a migration of
synthetic files at each step, rolls back with R0 and compares every file and key;
`WP5_TEST_EVERY_STEP=1` also cuts at the repeated steps. CI runs both files with all
of these set and `psycopg` from `tools/requirements-pg.txt`, and fails if a test skips.

### Rolling back grouped queue notifications

For a planned downgrade to a Worker that predates grouped wakes, deploy
`POST_BATCH_SIZE = "1"` with the current Worker first. Let existing post
and verify messages, including delayed wakes, drain before downgrading.
An immediate rollback can leave grouped messages unreadable by the old
consumer. The dispatcher will resend their durable outbox rows after the
existing resend window.

### Class C verification of grouped queue notifications

Use a scheduled health observation whose collection started after the
standard and copy canaries finished. A snapshot taken during either upload
can show open rows with no completed jobs even though verification is
progressing. Apply the existing Class C provider, dead-job and outbox progress
checks to the post-canary observation. Keep the Worker error and queue checks
over the full deploy window.

After the Class C gate passes, upload a temporary five-part object using 8 MiB
parts. Wait for all five extents to release, check the read-back checksum,
then delete the object and verify teardown. Include the probe in the production
health watch.

## Tenant billing traffic

The management plane serves `/usage` and `/usage/days` with `usage:read`.
`TENANT_STORAGE_LIMIT_BYTES` is the default allocation reported for every
managed tenant. With `TENANT_QUOTAS=on`, the PostgreSQL catalogue enforces
this allowance for published objects and retained object versions across
the tenant's buckets. Managed customer bucket creation is capped at 100.
If an operator assignment or a pre-existing tenant exceeds 100 buckets,
publications return `403 BucketQuotaExceeded` until the bucket count is
back within the limit. Open multipart parts are outside the published
storage total.
Set `TENANT_QUOTAS=from:<Unix milliseconds>` to enforce both limits for
tenants created at or after the cutoff. Existing tenants created before
the cutoff keep their current policy. The legacy operator path and the
dedicated ops canary tenant are outside both rollout modes.

Regardless of the quota setting, for managed S3 keys an absent bucket and a bucket
outside the key's grants both return `403 AccessDenied`. A signed
request with a grant on its own bucket proceeds normally.

Apply the customer-quota migration before enabling the switch. Rehearse
over-quota PUT, COPY and multipart completion and a successful overwrite
at capacity on staging with `TENANT_QUOTAS=on` and the isolated PostgreSQL
catalogue and allocation configured. Before activating in production,
verify `seeded: true` from `GET /_admin/ops-snapshot` and check existing customer
usage against both limits. Confirm that readiness before every release with
quotas enabled. Unseeded counters temporarily refuse publication with
`503 ServiceUnavailable`. A scoped customer's deletes can still free
space at the limit. Set the protected production variable
`VELMORA_TENANT_QUOTAS=on` only when every managed tenant is within both
limits. If an existing tenant is above its allowance, pick a cutoff before
creating the first tenant in the rollout. Confirm the catalogue creation
times place the existing tenant before the cutoff and the new tenant on
or after it. After the Worker that accepts this mode is live, activate with
`VELMORA_TENANT_QUOTAS=from:<Unix milliseconds>`.
Rollback by setting it to `off` through the same release workflow.

Billing plans and download allowances are owned by the caller. The
`downloads` snapshot shows bytes recorded since the start of the current UTC
calendar month.

The Worker counts authenticated tenant S3 requests and successful object
GET response chunks. A ranged response counts its emitted bytes. Fan-out
counts at the client stream, including chunks accepted before an interrupted
response, and excludes internal range requests. Each isolate batches counts
by tenant and UTC day under `waitUntil`. Separate tenant instances in the
existing SQLite Durable Object namespace hold the totals and deduplicate
batch retries. The S3 response does not wait for a metering write.

Closed days become final 30 seconds after midnight UTC to allow an in-flight
batch to settle. An idle day is filled in at read time. The first cron tick
or usage-days read persists the following UTC day as the start of covered
production traffic. Days between a tenant's creation and that cutoff are
under review. The tenant ledger uses the same clock for reads and writes
and persists each new cutoff it reports. A distinct late batch marks its day under review and leaves the finalized
total intact. The ledger retains the deduplicated late amounts in
`traffic_day.late_downloaded_bytes` and `traffic_day.late_requests` for
manual reconciliation. The daily upload and peak storage fields are reserved
and return zero. Current storage still comes from the catalogue.

A `tenant_usage_flush_failed` log means the Worker exhausted its retries
and some usage could be missing. If metering is interrupted or the Worker is
rolled back across this change, hold billing for the affected interval
until it has been reconciled.

## S3 release and preview staging

When a production health check reports a Worker exception with HTTP 200
or 206, check Workers Analytics for `scriptThrewException` by Worker
version and UTC minute. A GET can send its status before the response
body fails. Compare the failure signature before and after deployment,
and compare the shipped-file digests and version settings with the
rollback target before attributing the exception to the release.

The preview staging script (`tools/staging_smoke.py`, run by
`preview.yml`) uses the empty D1 database `velmora-release-stage`,
the R2 buckets `velmora-release-stage-safety` and
`velmora-release-stage-cache`, and the producer queues
`velmora-release-stage-post` and `velmora-release-stage-verify`. Keep
these dedicated to staging. The database is bound read-only in the Worker.
The queues have no consumers. The Worker has no cron, production service
bindings or Usenet credentials.

Run compatibility checks that deliberately elicit a 5xx on an isolated
staging Worker with synthetic data. This includes capability probes that
expect `501 NotImplemented` for disabled bucket versioning, Object Lock,
or unsupported checksum options. For signed probes, use a disposable
staging catalogue and scoped test key.

Use production smoke to verify supported operations and expected access
controls. A deliberate 501 on the public endpoint counts against the
customer error target even when it comes from a disposable test bucket.

### Empty recovery site

Use `ops/recovery_stage.py` when the recovery test needs an empty PostgreSQL
catalogue and live queue consumers. It renders configuration and checks
shutdown receipts offline. The preview database, shared preview buckets
and production backup drill are unsuitable for this case. Run from
`workers/s3-bridge` with matching source settings and an independently
verified two-module release digest.

```bash
umask 077
work=$(mktemp -d)
stamp=$(date -u +%Y%m%d)$(openssl rand -hex 6)
python3 -I ops/recovery_stage.py plan "$stamp" > "$work/site.json"
```

Keep one inventory throughout the run. Before allocating anything, confirm
an isolated account, spare capacity, test-only backbones, expiry and a
cleanup owner. Verify every planned name is unused. Use the private staging
runner to provision only these resources. Fill in the account ID, Workers
subdomain, tenant byte allowance and pool IDs from the verified inventory.
Names and ID syntax alone cannot prove ownership or capacity.

1. Prepare empty private SAFETY and CACHE buckets, four queues without
   consumers, and a fresh PostgreSQL instance with its own roles. Follow
   `pg/README.md` for fresh schema setup, verification and app access.
   Use uncached writer and reader pools on that database. Leave both restore
   IDs null until restoring. Keep the source pool IDs for rollback.
2. Render the fenced config first. Run the pinned Wrangler dry run in a
   clean environment with an empty env file. Verify the outgoing module
   digest again, excluding Wrangler's README. Do this for every phase.

```bash
python3 -I ops/recovery_stage.py render "$work/site.json" "$release" "$digest" > "$work/fenced.json"
touch "$work/empty.env"
node_modules/.bin/wrangler deploy --dry-run --env-file "$work/empty.env" \
  -c "$work/fenced.json" --outdir "$work/out"
rm "$work/out/README.md"
test "$(python3 -I tools/release_digest.py "$work/out")" = "$digest"
```

3. Use only a verified staging deployment path. Inject fresh `ADMIN_TOKEN`,
   `VELMORA_KEK_1`, both management token hashes and `NNTP_PROVIDERS` as
   secrets. Keep them stable through restore. Require TLS, two independent
   test backbones and a private group matching the generated `NEWSGROUPS`.
   Confirm the actual version, traffic, signed host and bindings after
   each change. The Worker uses strict validation and catalogue permits.
   There is no cron. Confirm zero consumers while fenced. When serving,
   [recover a refused notification](#recover-a-refused-notification-without-cron)
   with one private dispatch.
4. Only on the empty source, render with `--phase seed`. No keys may exist.
   Run the first [usage recount](#usage-counters-and-metrics) manually
   until the snapshot shows seeded counters and zero live objects. Stop
   on no progress. Then `--phase serve` enables quotas, management and
   three consumers. Check the private provisioner's binding to `MgmtEntry`
   with `GET /v1/readiness` before provisioning. Record the three new
   consumer IDs against their queue IDs. Verify one attachment per lane to
   this Worker, none on the DLQ. Keep admission closed until these checks
   pass. Never add consumers separately after Wrangler has attached them.
   Start each serve from verified zero attachments. If attachment fails
   partway, detach and drain the recorded subset as below before trying
   serve again.

#### Check storage without billing traffic

This site uses PostgreSQL permits and storage quotas. It deliberately has
no `PERMIT_GATE` Durable Object for [tenant traffic](#tenant-billing-traffic).
Readiness can pass while authorized `GET /v1/tenants/{t}/usage` and
`/usage/days` for that tenant return 503 `service_unavailable` on a traffic
read. The aggregate needs download totals even to return storage. Traffic
flush and coverage errors can appear in logs. Do not retry those reports,
infer zero traffic or use this site for billing. Stop if the caller needs
traffic reporting. Never substitute a shared binding.

Through the private management entry, check the tenant's
`limits.storage_bytes` and page through `GET /v1/tenants/{t}/usage/buckets`
with `usage:read`. Compare each bucket's `stored_bytes` and `object_count`
with the ledger and reconcile site totals with seeded
`GET /_admin/ops-snapshot` counters. Repeat after restore, rollback and
deletion. For a quota check, fill a disposable allocation exactly and try
another key. Require 403 `StorageQuotaExceeded`, absence of that key and
unchanged counts. A 503 on a required operation stops the drill.

#### Recover a refused notification without cron

A successful PUT can leave a committed extent when the POST queue refuses
its notification. Keep the acknowledged write. Do not repeat the upload.

1. Pause new client work. Stay in **serve** with replay complete, healthy
   consumers and no concurrent shutdown or dispatcher. Record the expected
   generation and extent from `GET /_admin/objects/{bucket}/{key}`, the
   outbox and `last_dispatch_at` from `GET /_admin/status`, and the four
   queue inventories including delayed and in-flight work. On the isolated
   catalogue check the matching `outbox` row by `extent_id` and
   `generation_id`. For a refused send require `stage = 'post'`, due
   `next_at` in Unix ms, no lease and null `sent_at`. A fresh sent mark
   suppresses immediate resend for one hour, extended by backlog up to
   24 hours. Never clear it or advance the clock.
2. After queue recovery, allow **one** invocation for the single expected
   stalled extent. Stop on unrelated work, missing evidence or insufficient
   capacity. Dispatch is site-wide. It can select 20 batches of 100 due
   rows and also runs maintenance. Use a single-use private runner bound
   as `SITE` to this site's verified default Worker entry. Confirm the
   runtime supports scheduled delivery through that binding first.
   `MgmtEntry` cannot dispatch. Without that private capability, stop.
   Record the attempt before calling and disable automatic retries.

   ```js
   await env.SITE.scheduled({ scheduledTime: Date.now(), cron: "*/5 * * * *" });
   ```

   The cron string is event metadata. Install no schedule or HTTP trigger.
   Remove the private caller after the attempt, including on failure.
3. Check for an advancing dispatch timestamp and durable stage change.
   Allow at most 180 seconds total for this one-extent check, including
   the 120-second verification delay. Check after dispatch and after the
   recorded due time. A handler return, queue ack or timestamp alone
   cannot prove completion. On no progress, timeout, ambiguity, retry
   exhaustion or dead letters, stop with clients held. Preserve the row,
   queues and safety copy for reconciliation. Never loop the dispatch.
4. Require the original generation exactly once, every expected extent
   `done`, no lease, and matching GET bytes even after repeated delivery.
   Require `dead` zero and no `post`, `verify` or `release` counts in the
   status outbox (zero stages are omitted). Confirm zero POST, VERIFY,
   AUX and DLQ backlog, including delayed messages and in-flight work.
   A delayed verification can be invisible in queue depth. Check these
   conditions before deleting samples. Then follow the shutdown sequence.

#### Stop a serving site before maintenance

Use this sequence on **either** branch, including rollback and teardown.
Wrangler 4.161.0 skips an empty consumer list. Deploying a fenced config
leaves existing consumers attached, and maintenance can acknowledge a
delivery without doing the work.

1. Serialize changes to the site. Stop clients, retries, dispatch and
   management writes. Hold admission closed independently of the Worker.
   Record the acknowledged object and access ledger, pending outbox work,
   backlog including delayed messages, dead letters and delivery leases.
   Preserve queued work. Do not purge queues or infer completion from an ack.
2. Have the private runner compare its saved creation and serving receipts
   with fresh, complete observations. Both JSON files below contain
   `account_id`, `worker` and `queues` keyed by all four planned names.
   Use the following fields per queue (IDs are the recorded hex IDs).

   | File | Each queue | Additional top-level fields |
   | --- | --- | --- |
   | `owned.json` | `queue_id`, `consumer_id` (null for no owned consumer, including DLQ) | None |
   | `observed.json` | `queue_id`, `backlog`, `in_flight`, `consumers` | `clients_stopped` (boolean), `active_writes` |

   Supply nonnegative counts, including the DLQ backlog. Normalize each
   verified default Worker attachment to `{"type":"worker","script":"<worker>","consumer_id":"<id>"}`.
   Use `[]` only for confirmed absence. Never omit other attachments, assume
   zero for unknown activity or reconstruct ownership from names.

   ```bash
   python3 -I ops/recovery_stage.py shutdown "$work/site.json" "$work/owned.json" "$work/observed.json"
   ```

3. Exit 3 means **stop the transition**. With the serving version still
   active, have the runner recheck ownership and explicitly detach each
   listed pair using `DELETE /accounts/{account_id}/queues/{queue_id}/consumers/{consumer_id}`.
   Journal each result. Wait for in-flight deliveries, background tasks,
   write transactions and leases to finish. Re-list and rerun the check.
   On interruption or ambiguous failure keep admission closed and start
   again from fresh observations. Only remaining matching IDs are listed.
   Invalid input or an unexpected attachment gives exit 2 and no plan.
   Stop on timeout, missing evidence or a change of ownership.
4. Require exit 0 and `drained: true` **before** deploying maintenance on
   the current pools. This checks supplied observations only. Pending and
   dead-letter counts may remain. Reconcile them against the ledger and
   retention window. Verify zero attachments again, no writers or jobs in
   flight, and a refused signed test write (503, unchanged catalogue)
   before changing either binding. During final teardown after revocation,
   expect 403 for the retired signer and verify the maintenance fence
   separately with a refused admin recount (503). Keep admission closed
   throughout.

#### Restore, return or dismantle

1. Restore only this site's backup to a separate database. Follow the
   PostgreSQL restore procedure above on that database. Apply any pending
   migrations, require `ops/pg-migrate.sh <file> --verify` to pass and
   `--pending` to be empty, then run `ops/pg-restore-arm.sql` as the
   migration role. Confirm `restore_state` is `replaying` on the target
   alone **before** pointing either binding at it. Verify the two new
   uncached pool origins and roles.
2. Add the restore pair to the inventory. Switch both bindings together
   under `--restored` with the default fence. Keep the same catalogue ID,
   buckets, queues, keys and KEK. Verify the pair, write fence and zero
   attachments. Replay from the backup start under maintenance. Require
   clean completion and `restore_state` of `complete`. Never seed a restore.
   Only then use `--restored --phase serve` once. Record and verify the
   attachments as for source serve. Keep clients stopped while checking
   acknowledged object counts, bytes, duplicates, expected denials and
   pending work. Stop and reconcile any discrepancy before cleanup.
3. For rollback, repeat the full stop sequence on the restored site.
   Return only if the original holds every acknowledged change and there
   are no divergent writes. Otherwise stay fenced. Switch both bindings
   back under the source fence, verify, then use source serve once and
   repeat the attachment, content and denial checks.
4. Only after recovery checks pass, finish owned multipart cleanup,
   delete test objects, verify absence, revoke test keys and verify denial.
   Repeat the stop sequence. Resolve remaining work before dismantling.
   Disconnect the private caller, remove the Worker, then owned queues,
   pools, disposable databases, test backups and buckets. Preserve the
   independent backup. Verify absence by ID, record retained copies and
   retry only unresolved owned resources. The scheduled sweep covers
   Workers only.

## Deferred part stamps

`DEFER_PART_STAMPS` (`off` | `on`; absent or blank is `off`) decides
when an UploadPart above one extent raises the rollback stamp.

- **Off (shipped):** each such part raises the stamp before its `200`.
  A raise is one list and one put in `SAFETY`, so two Class A
  operations per part. That is about $0.09/TB with 96 MiB parts and
  $0.27/TB with 32 MiB parts.
- **On:** the part answers without a raise. CompleteMultipartUpload
  still raises before it writes the recovery record, so a published
  object is covered as before. A part of one extent has never raised
  one. It needs `GC_MODE = "off"` and `INTENT_SWEEP = "off"`, and the
  Worker refuses to start otherwise. Either could delete slices before
  a raise covers what named them: `GC_MODE` a replaced part, and the
  sweep the slices of a part that a completion recorded just before a
  restore.

What changes is how much a restore can hide. No recovery record names a
part, and a restore does not bring open uploads back (clients restart
them). So a catalogue restored to a point inside an open upload has no
row of the part, and the completion that names it fails with
`InvalidPart`. The stamp finds a rollback only to a point before a
later raise. The cron tick raises it every five minutes, as does every
sliced PutObject and every completion of an upload that holds a sliced
part. With fewer raises, a restore can also
land after the last raise and hide other writes made since, such as a
single-extent PutObject. The restore procedure therefore always ends
with the replay from the recovery records, whatever the stamp says.
Dropped part copies stay for 31 days (`GC_ORPHANS`), far past the next
raise.

To turn it on, add `DEFER_PART_STAMPS = "on"` to the production vars
and deploy. To turn it off, remove it and deploy.

**Once it has been on, `INTENT_SWEEP` stays off** until every
`write_intents` row of a part from that time has been checked against
the recovery records. A restore during a CompleteMultipartUpload can
leave a record that names a deferred part's slices while the restored
intent rows carry no generation id. The sweep's record check looks the
record up by that id, so it would not see it and would delete the only
copy of the slices. Rows with a record are kept, not swept: mark them
`kept` before the switch goes on.

## Recovery drill

`ops/dr_drill.py` times a whole catalogue recovery end to end: a
PlanetScale backup restored into a new branch, both Hyperdrive pools
(`CATALOG_PG_W` and `CATALOG_PG_R`) pointed at that branch, writes
fenced, the recovery records replayed, and every acknowledged write
checked. It runs on an isolated drill Worker (`velmora-drill-<stamp>`)
built from the **pre-merge** release modules: the CI artifact
`s3-bridge-release-<attempt>` of the production deploy run before the
change under test (`gh run download <run> -n s3-bridge-release-<attempt>`;
check its digest with `tools/release_digest.py`). The production Worker,
its two Hyperdrive configs and the `main` branch are never changed, so
a drill costs customers nothing and has no fail-back step.

The two modes treat the records differently. A rehearsal owns its buckets
and runs the restore itself: it settles held records, ends the replay and
opens the catalogue. A production drill shares `SAFETY` with the running
production Worker, so it only reads it (`SAFETY_READ_ONLY`, below).

Every run keeps `state.json` in its private `--work` directory and
records each branch, backup, Hyperdrive config, bucket, queue, Worker
and credential file the moment it exists. The run deletes them at its
end, except what it cannot show to be its own (below), and reads back
that each is gone; after an interrupted run,
`dr_drill.py teardown --work <dir> --planetscale-env <file>` finishes the
job. Use `--keep` only while debugging, and tear down the same day.

A Hyperdrive config or queue is the run's only when Cloudflare answered
its create with one clear success and an id (`answered` in `state.json`).
Teardown deletes by that id alone, then checks that the same id is gone.
It never searches for such a resource by name, and neither touches nor
reports another one of the same name.

After any other answer, or none, the resource may still exist, also
while no listing shows it. The drill does not send that create again,
because a second one could make a duplicate: the run stops and tears
down the rest. An answer with a repeated field is not clear.

One kind of answer can close the record without a person: the API's own
well-formed report of a failure with status 400, 401, 403 or 422
(`refused` in `state.json`). Teardown then looks once for the name. If a whole listing lacks it and no page showed an id, the record is
closed as `never created`. If an id is listed on any page, the record
stays open like any other below. If the lookup fails, for example because
the token may not read the listing, the record stays open until a later
teardown can read it, keeping any readable id seen on a page it read. One gap
remains: a resource that was made despite the refusal and is listed only
after that lookup stays behind, and teardown does not report it. Whether
Cloudflare ever does this was not checked.

Nothing in a listing shows who made a resource. Another owner's can have
the same name, settings and time, and can be listed when the run's own
is not. So after a create without a clear answer the run uses nothing of
the name and teardown deletes nothing of it. Each time, teardown looks
once for the name, reports the ids, exits with an error and leaves the
record open, whatever it finds; only a refusal can be closed (above). In `state.json`, `kept` holds every id seen under the name so far, saved
as each page is read (even if that page fails pagination checks), and
`listed` holds those of the last lookup saved
there, or null when that lookup failed or was interrupted after saving a
new id. An interrupted lookup that saw no new id is not saved, so
`listed` can still show an earlier one. They are
leads for a person: an id in `kept` may be gone, and neither shows whose
it is. A lookup reads every page (40 at most) but shows one moment, so a
missing name does not show that nothing was made or that it is gone. A
listing that cannot be read to its end counts as a failed lookup.

A record of an older version (no `answered`) is treated the same, and
the id it holds is in `kept` too: that version could take over another
owner's resource.

A run can therefore leave one Hyperdrive config or one queue behind, the
one whose create ended it. A run of an older version can have several
open records, up to every config and queue it made. A person reconciles
each one: look for its name and its `kept` ids in the Cloudflare
account, find out from everyone who uses the account whose they are, and
delete what is the drill's. Teardown does not learn of this and keeps
failing.

Keep the `--work` directory until both are true: every open record is
reconciled and nothing else is left to tear down, and the replay's
findings (below) are resolved. `state.json` and `replay-evidence.jsonl`
hold the only record of them.

The replay's findings stay in `replay-evidence.jsonl`: each id an answer
lists, once, synced before the call counts as progress. The file is mode
0600 in the 0700 `--work` directory, and the drill refuses to read or
extend one that group or others can read. It holds extent and
generation ids, recovery blob names and bucket owners, never a bucket
name or an object key. Teardown deletes the branch, the Worker and the
run's secrets but keeps this file and `state.json`, so the findings
outlive the run; no link can be added once the branch is gone. A pass
with no `exit` line was cut off and proves nothing, and `state.json`
shows no `replay_exit` until a pass ends.
`unlisted` counts the ids a total had beyond the 100 a call lists, per
pass (one piece can count in both passes); they stay unresolved.
`held_missing` names extents, not versions, so after the last pass the
drill links each one to every version that uses it on the restored
branch (`generation_extents`, with the version's state and its bucket's
owner) and appends that to the same file, synced per batch. It links
only on the branch keyed to this run's catalogue once the replay has
ended (a production drill's branch is still `replaying` then), and
links made before a later pass do not count. Anything else stays
unresolved with its reason; `state.json` holds the counts
(`replay_links`). Linking is optional: if it fails, `replay_links` says
why (`stopped`), every piece not linked stays unresolved, and the
replay's own exit status alone decides the run. Delete the directory
only once the findings are resolved and every open record in
`state.json` is reconciled (above).

Inputs (all files mode 0600, parsed, never sourced): the PlanetScale
service token file, the production connection files of `kofra_app` and
`kofra_migrate` (used only to log in once on the new branch with the
inherited password and set a fresh one there: production passwords
never change), the Cloudflare account and token in the environment, and
for a production drill also `kofra_ro`'s file and the KEK escrow file.

Before reserving a drill bucket or taking a release lock, run the local
preflight from the same checkout that will run the drill. Copy the
`S3 release modules SHA-256` value from the matching production build
summary. The artifact ZIP has a different digest.

```
python3 ops/dr_drill.py preflight --release <pre-merge release dir> \
  --expect-digest <release module digest>
```

The command reports the repo-local Wrangler version and the module digest.
It needs `psql` on `PATH` and the lockfile dependencies installed with
`npm ci` in the Worker directory. It takes no credentials and creates no
cloud resources. Both `rehearse` and `drill` repeat the local checks before
creating a run directory. `drill` requires `--expect-digest` and checks the
archive again just before using it with the production escrow. Pass the
same digest to `rehearse` to verify its archive as well.

### Staging rehearsal

```
python3 ops/dr_drill.py rehearse --work <dir> --planetscale-env <file> \
  --release <pre-merge release dir> --pg-app <file> --pg-migrate <file> \
  --safety-bucket velmora-release-stage-safety \
  --cache-bucket velmora-release-stage-cache
```

1. Restores the newest production backup into `drill-<stamp>-src`,
   applies the migrations it lacks (the newest automatic backup is
   often older than the last migration, and the Worker's writes fail
   on a schema behind it) and empties it of every data row before
   anything reads it (`DATA_TABLES`; `tools/test_dr_drill.py` fails
   when a migration adds a table that is not classified). No member
   data is read, written out or kept.
2. Deploys the drill Worker on the staging buckets
   (`--safety-bucket velmora-release-stage-safety --cache-bucket
   velmora-release-stage-cache`; production bucket names are refused,
   and the deploy token can bind a bucket but cannot create one), with
   queues of its own without consumers, a fresh KEK and admin token, no
   cron, production's placement, an unreachable Usenet provider and a
   catalogue id of its own (`CATALOGUE_ID=drill-<stamp>`, also set in
   the copy's `rollback_stamp` row), so its rollback stamps never mix
   with production's. Writes N objects through S3.
3. Backs the source branch up; the backup's start is the restore point.
   Writes N more objects, overwrites one and deletes one. That is the
   window a restore loses and the replay brings back.
4. **t0:** fences (`MAINTENANCE = "restore"`, checked with a PUT that
   must answer 503), restores the backup into `drill-<stamp>-rst`, sets
   fresh credentials there, creates two Hyperdrive configs for it,
   lists and applies pending migrations, runs `pg-restore-arm.sql`,
   redeploys with both pools on the restored branch, checks the fence
   again and replays from the restore point: the same calls, sums and
   exit status as `catalog-replay.sh`, except that it never ends with 4.
   The drill reaches no Usenet provider, so it proves the catalogue only:
   `replay_unchecked` in `state.json` is the number of extents it says
   nothing about. The log and `state.json` hold
   counts only; the ids an answer lists (never a bucket or object name)
   go to `replay-evidence.jsonl` (see above). The
   restored branch has the source branch's (rotated) passwords, so the
   fresh ones are set with those. A replay whose only finding is
   `held_missing` runs again from 0, as step 4 of the Restore asks;
   any other damage, or exit status 3, fails the run. The replay's margin reaches back to
   the run's start only: the staging SAFETY bucket keeps the sealed
   records of earlier runs, which no key of this run opens.
5. GETs every object: each acknowledged write must read back with its
   SHA-256, the deleted one must answer 404 `NoSuchKey`. Any miss stops
   the run with the fence on. Then lifts the fence and writes and reads
   one more object. **t1.** The objects never post (no consumer), so
   their only copies and their recovery records stay in the staging
   SAFETY bucket, sealed under the run's KEK, which goes with the
   Worker. The deploy token has no R2 API to delete them.

RTO is t1 - t0. RPO is the number of acknowledged writes missing after
the replay (it must be 0); the backup's age at the incident is reported
next to it, as the window the replay had to close. Rehearsals with the pre-merge
release of #415 (20 + 20 objects, one overwrite, one delete) measured
RTO 175-204 s (three runs), of which the branch restore took 66-76 s and
the replay 32-35 s, with 0 acknowledged writes lost.

### Production drill

Only on the lead's go, after any production deploy it depends on has
settled. It needs `VELMORA_DRILL_PRODUCTION=yes`.

```
VELMORA_DRILL_PRODUCTION=yes python3 ops/dr_drill.py drill --work <dir> \
  --planetscale-env <file> --release <pre-merge release dir> \
  --expect-digest <release module digest> \
  --pg-app <file> --pg-migrate <file> --pg-ro <file> \
  --kek-file <escrow file> --safety-bucket <production SAFETY bucket> \
  --cache-bucket velmora-release-stage-cache
```

1. **t0:** the incident is declared. The newest successful automatic
   backup of `main` (one with a backup policy; manual backups taken
   for a release are skipped) is what a real recovery starts from; its start is
   the restore point. It is the one that completed last on any page of the
   listing. If the listing cannot be read to its end (40 pages at most), the
   drill stops before it restores anything and says the newest backup is not
   known. The 50 newest generation ids are read from `main`
   with `kofra_ro` (primary-key order, read only).
2. Restores that backup into `drill-<stamp>-rst`, fresh credentials,
   two Hyperdrive configs, counts how many of the 50 generations the
   backup already holds, keys the copy to `CATALOGUE_ID=drill-<stamp>`
   (production's cron raises its stamps under `main` every few minutes,
   and a replay that sees a stamp raised after its start refuses to
   end), deletes the copy's access keys and grants (it serves reads
   under maintenance with the escrowed KEKs: without key rows no
   production key opens it; the replay never needs one), applies the
   migrations since the backup and runs `pg-restore-arm.sql`.
3. Deploys the pre-merge drill Worker with both pools on the branch,
   production's SAFETY bucket for the records and the escrowed KEK
   versions, and `MAINTENANCE = "restore"` with
   `SAFETY_READ_ONLY = "on"` from its first deploy to its deletion. Every
   request that writes answers 503 (checked before and after the replay),
   and the Worker's store refuses every put and delete in SAFETY, also
   those of a replay and of admin routes that maintenance lets through.
4. Replays as the Restore's step 4 does (again from 0 on
   `held_missing` only), but with `read_only` in each call. A Worker that
   may write records refuses that before it reads any, and a call that
   does not confirm the mode fails the drill. The replay ends no held
   record. A delete that is not decided stays as the backup has it, and
   the run reports how many there are (`undecided_deletes`). It is no
   damage: production's own requests decide them. Then the drill counts
   the 50 generations on the branch again (point lookups) and checks the
   fence once more. **t1**, only when every one is there.

`restore_state` stays `replaying`, and the drill fails if it does not: no
Worker takes writes on the branch, so it can never be put in service with
deletes undecided. The last step of a restore (`complete`, writes open
again) is what the rehearsal proves, not this drill. To use such a branch
after all, run a whole restore on it, from the first call (`since_ms`): the
catalogue refuses a Worker that goes on from the drill's cursor.

The release has to know `SAFETY_READ_ONLY`. The drill looks for the name in
the archived module and stops before it creates anything when it is not
there. So the first release that can be drilled on production is the one
that brings the mode. For an older one there is only the rehearsal.

RTO is t1 - t0. RPO is the number of those generations missing (it
must be 0); the run also reports how many the backup held and how many
came back through the replay. With no key rows on the copy, the one admin
route served under maintenance that writes to SAFETY (`DELETE
/_admin/keys/<id>`, which stores a revocation record) answers 404
before it writes, and the store would refuse that write as well; the
drill's admin token stays in the run directory and goes at teardown.

The tool passes libpq only the connection fields it routes
(`PG_FIELDS`, `verify-full` TLS) and gives Wrangler only the account
and token, so a `PGSERVICE` or a Wrangler name override in the
operator's shell cannot point it at production. The log and `state.json`
hold counts only. The replay's answers can name buckets and objects:
no bucket name or object key is written anywhere, and the ids they list
go only to the private `replay-evidence.jsonl` described above, which
outlives teardown.

Cost: one PS-10 branch per restore for about an hour, two for a
rehearsal (plus the probe below). The drill copy is temporary under the
same rules as a release restore proof: fresh credentials, counts and
ids only, deleted and read back the same day.

### Comparing a catalogue with the ledger and the records

`pg_inventory.py` compares one catalogue snapshot with the writes a
ledger confirmed and with the recovery records, offline. It names no
bucket, key, account or access key.

```
python3 ops/pg_inventory.py --pg-env <kofra_ro.env> --ledger <ledger.jsonl> \
  --records <records.jsonl> [--offsite <offsite.jsonl>]
```

A native engine makes this faster and is optional. Build it once per
checkout with `cargo build --locked --release -p velmora-inventory`;
`pg_inventory.py` then finds it in `target/release`, or at
`VELMORA_INVENTORY_BIN`. Set `VELMORA_INVENTORY_ENGINE=python` to leave
it out. Its report counts only if it answers with the digest of this
checkout's sources and ends its report with a digest of this run. That
catches a wrong, old or broken program, not one written to forge the
answer, so use only a binary you built yourself. Python does the
comparison in every other case:

- An engine that is present but cannot run, is another program or an old
  build, or does not finish its report: one note on stderr says so.
- An engine that runs and refuses (exit 1): nothing says so. Stdout,
  stderr and exit are what Python alone gives; the run only takes
  longer. It refuses the inputs Python refuses, and also:
  - rare forms in the input files, such as a negative number or a
    carriage return without a newline, and byte totals past 64 bits;
  - a catalogue integer past 2^53 − 1 in a column whose values Python
    never sees, such as `articles.idx`;
  - what it leaves to psql: a login it cannot finish, verify-full TLS
    without `PGSSLROOTCERT` or with `~/.postgresql/root.crl`,
    `PGSSLMODE=require` or `verify-ca` on localhost,
    `PGSSLROOTCERT=system`, and a `PGCONNECT_TIMEOUT` of 0.

The engine gives each login, from name lookup to the server's first
ready message, half of `PGCONNECT_TIMEOUT` and at most 2 s. psql then
gets its own full `PGCONNECT_TIMEOUT`. So a server that accepts and never
answers costs about 2 s more than without the engine. Large inputs open
further connections after the first; if only those hang, it is about 4 s
and the time already spent. Queries have no limit, as in psql.

Rebuild the engine after a change to any of these, or it is left out
with a note:

- the root `Cargo.toml` or `Cargo.lock`, so any change of a dependency
  or a workspace setting, even for another crate;
- `Cargo.toml`, `build.rs` or `src/` of `crates/velmora-inventory`;
- `Cargo.toml` or `src/` of `vendor/tokio-postgres-0.7.18`.

After a change to `pg_inventory.py` or `pg_catalog.py` a rebuild is not
enough: check the port, set `PORTED_RULES` in
`crates/velmora-inventory/src/attest.rs`, then rebuild.

Inputs, all private to the operator, cut in this order:

1. `--ledger`: what confirmed the writes recorded, up to the moment T.
   Never read it from the catalogue.
2. `--pg-env`: a `kofra_ro` connection to a catalogue that no longer
   changes, such as a branch restored to T. Never point it at the live
   database. The tool reads everything (facts, key floors, write
   intents, revocation rows, article plans) in one
   read-only `REPEATABLE READ` transaction, so all of it comes from one
   snapshot.
3. `--records`: the complete, opened listing of the safety bucket,
   listed after T. See the listing formats below.
4. `--offsite` (optional): the names the off-site copy holds, of the
   same families. A name in both copies verifies no contents.

A recovery listing is one pass over the safety bucket, with its rows in
the order the bucket lists names. Its header names the format, and its
closing row counts exactly the kinds that format holds:

| Format | Holds | Best result |
| --- | --- | --- |
| `velmora-recovery-listing/2` | Generation records, tombstones, segments, article plans (`art/`) and key revocations (`rk/`). | `confirmed` |
| `velmora-recovery-listing/1` | Generation records, tombstones and segments. | `unknown` |

`pg_inventory.py` and `link_ledger.py` refuse a listing, and compare
nothing, when:

- it has no closing row, or the closing row counts other kinds than its
  format holds, or another number of rows than were read;
- it lists a name twice, lists names out of order, or names one
  generation or tombstone id under two names;
- an object in it names one field twice;
- it holds a kind its format does not, such as a plan record in a `/1`
  listing;
- a recovery integer is outside the JSON safe range or its bridge
  field's range (times are signed, sizes and offsets unsigned, counts
  and sequence numbers unsigned 32-bit, key mode unsigned 8-bit), or
  a head's total extent count overflows 32 bits;
- a segment in it is sealed and not opened.

A `/1` listing is read but never passes. It cannot show plan or
revocation records, so the report has `listing_lacks.plan` and
`listing_lacks.revocation`, and `collect_again` names what is missing.
Collect the whole listing again as `/2`, in one pass. Rows from a
second pass cannot be added to an old listing, because the closing row
counts one pass.

Each input's `cutoff_ms` is the operator's clock when it was cut, and a
listing cut before the ledger is refused. Ids and recorded times come
from Worker clocks that can be 30 days off either way, so no timestamp
includes or excludes a record. A record's time is only compared with
the rows the same request stored at the same clock reading.

| Result | Exit | Meaning |
| --- | --- | --- |
| `confirmed` | 0 | The snapshot agrees with the confirmed facts. All comparisons passed. Settled records can lack a matching row (see below). |
| `unknown` | 2 | The snapshot cannot settle a fact. Nothing is shown wrong, and nothing is confirmed. |
| `wrong` | 3 | Intact evidence contradicts the snapshot: a confirmed write it lacks, a missing or mismatched record, a record whose content is not the snapshot's, a revoked key that still has access, a piece of another account, an open upload that names a piece of another bucket. |
| `damaged` | 4 | A record cannot be read, such as a format-2 record whose segments fail. That object's recovery is not judged. |
| refused | 1 | An input is unreadable, cut short, or out of order. Nothing is compared. |

`wrong` outranks `damaged`, which outranks `unknown`. The report counts
each item once per finding, with its bytes. `bytes_unknown` counts the
items whose size nothing records; they are never counted as zero.
`settled` counts records that other evidence explained, such as a
record under a newer version of its key in a bucket without
versioning, which can never commit, and pieces the bridge took out of
their upload (`discarded_piece`, below).

**Verifying a generation's content requires a matching version row.** An older retry
without a row can be settled under a newer unversioned write.
`records_under_a_newer_version` explains why it cannot commit. It
does not verify that retry's content. Its generation id must still
match its path. A mismatch is `recovery_wrong_version`, even then.

A generation record's bucket must be the snapshot's bucket of its version,
whoever owns it: the same id, wrapped bucket key (compared by SHA-256,
never shown), key version, `disposable` and creation time. The bridge
sets them only when it creates the bucket. A difference is
`recovery_wrong_bucket`, with the fields that differ: the record is
not the evidence of that version. Replay does not refuse it for this.
It checks only the bucket's id, skips a record whose bucket name
another id holds, and keeps a bucket row that already exists, so a
record that differs in creation time alone restores into that bucket.
The record's headers, user metadata and checksum must be the snapshot's
(`recovery_stale` names them). Each extent
a generation record holds (format 1, or the opened segments of format 2)
must match the snapshot's piece: its plaintext and ciphertext digests,
media header, wrapped file key and sizes. A difference is
`recovery_wrong_content`, with the fields that differ. A plan record's
articles must expand to the snapshot's plan. They are compared by the
check digest a packed plan carries (`plan.rs` `check_of`), computed from
the snapshot's article rows when the plan is not packed. A seeded plan's
packed form and parity addendum must equal the snapshot's, and the
record's articles must match its own packed form. Each failed check is
counted under `recovery_wrong_plan`. An explicit packed form is never in
the record: the replay packs the rows again. The tool trusts the check
digest a packed form claims; the bridge checks it again when it expands
the plan.

**Record times.** A tombstone is stored at its delete's clock reading,
and its id is minted at or above it. The delete marker it is, or the
generation its delete retired (`deleted_by`), holds the same reading.
Any other time is `recovery_wrong_tombstone`, and its deletion is also
`recovery_missing.tombstone` when a replay needs the record (below). A
tombstone whose marker or retired generation is on another bucket or
key, or whose id is a version that is no delete marker, is
`recovery_wrong_tombstone` too: a matching time on another key proves
nothing. A revocation record and the key's
`mgmt_keys` row hold one reading when one request revoked it, and a
retry rewrites both at its own. Two revokes that race can leave either
reading in either place, so a difference is `revocation_time_unproven`.

**Tombstones a replay needs.** In a bucket without versioning, a
replay deletes the key for any newer tombstone, so a later delete
covers an earlier one. With versioning, the tool replays the key's
records as a replay into the bucket set `Enabled` does
([Restores](#bucket-versioning)): every version, then each tombstone
whose id is above all it listed. Deleting a key's entries by their ids,
newest first, shows each entry below in turn, so the tool compares the
replay with every version and marker the snapshot lists, markers under
a newer version too. A replay drops such a marker: once the versions
above it are deleted, the replayed key reads the version under it
where the source answered `NoSuchKey`. A missing tombstone is
`recovery_missing.tombstone` when the snapshot lists its marker, or
when it changes a replay that already differs from the snapshot. A
removed marker is `marker_removal_unrecorded` even under a later write:
a restore from a branch saved before the removal keeps it, and the same
rows fit a history where the branch was saved after it. Its tombstone
puts back only what the snapshot no longer lists, so its loss is not
`wrong`. A difference no record can hold is `unknown`, never
`confirmed`.

**Owner mapping.** A version's owner is the snapshot's: the account of
its bucket. A generation record names the owner its bucket had when the
record was written, and a reassignment moves the bucket afterwards with
an `m/oc/` record that this listing does not hold. So a record that
names another owner of the same bucket (same bucket id) is
`owner_unconfirmed`. A record of another bucket, or whose layout path
and contents name two owners, is `wrong`. The bridge stores every
account's records under one layout (`RECORD_LAYOUT`): `m/` when flat, or
`m/x/t_0000000000000000/` when `tenant`. Neither path names an owner, so
only another `m/x/<tenant>/` directory can disagree with a record's
contents. The synthetic owners in the
tests prove how the tool reads a mapping, never who owns anything in
production.

**Keys and revoked access.** The ledger confirms each access key with
the account it acts for, its status, its key version and whether its
secret is held wrapped (`key`). A key the snapshot holds for another
account, or without its wrapped secret, is `wrong`. The tool reads the
wrap's form only, never whether it opens: that needs the KEK. A wrap is
the version byte 0x01, a 24-byte nonce, the secret and a 16-byte tag
(`crypto.rs` `wrap_secret`). The secret of a key the admin or management
plane minted (`AKVL`, `AIVL`, `APVL`) is 40 bytes, so its wrap is 81. A
scoped key (`ASVL`) also holds its limits, so its wrap is longer, up to
1065. A key of any other id holds a secret of 1 to 1024 bytes. A key
with path limits holds 0x02, the limits and 0x00 before its wrap. A wrap
of another form is `missing_wrapped_key`. The report does not compare
the limits themselves: read them back through the management plane
(`GET /v1/tenants/<t>/keys/<k>`). One the ledger
never confirmed is `missing_from_ledger.key`. A revocation is
confirmed only by the key's `mgmt_keys` row with the key absent. A
missing key proves absence, not revocation. A key revoked by its row
but present, or with a grant, is `wrong`.

**Open uploads.** No version places the parts of an open multipart
upload until Complete, so the upload alone holds them. The bridge stages
every piece of a part in the upload's own bucket (`uploads.rs`
`part_statements`), and only such a piece is held: it is not
`orphaned_piece`. The tool checks a part's first piece (`upload_parts`)
and each further piece (`upload_part_extents`) on its own. A piece in
any other bucket, of another account or the same one, is
`foreign_upload_piece`, `wrong`: the upload cannot complete with it,
and such a reference holds nothing. That piece is also `orphaned_piece`
unless a version, or an open upload of its own bucket, holds it. An
aborted or completed upload holds nothing: a completed upload's pieces
are its version's. A held piece the ledger never confirmed is
`missing_from_ledger.piece`.

**Parts taken out of an upload.** A part sent again under its number,
an abort, and a Complete that leaves a part out each take pieces out of
their upload. The batch that does so queues a `delete_safety` and a
`shred_key` row (`gc`) for each piece (`uploads.rs`
`gc_staged_parts`), and the safety copy stays until garbage collection
deletes it, no sooner than `ORPHAN_GRACE_MS` later. A staged piece that no version
or open upload holds, with an open `delete_safety` row and a shred
still queued (an open `shred_key` row) or run (a closed one, and no
wrapped file key), is `discarded_piece`: counted under `settled`, apart
from the findings. A closed `shred_key` row does not show that the key
went. Garbage collection closes it in the batch that removes the key,
and a replay closes the open rows of each piece it publishes again
without running them (`replay.rs`), so a version places that piece. A
closed row beside a key still held, on a piece no version places, is
a history no writer leaves. Nothing else proves a discard: not a piece's
age, its staged state, a `delete_safety` row alone, one marked done
while the safety copy is still held, a closed `shred_key` row beside a
key still held, or another kind of cleanup row. Such a piece stays
`orphaned_piece`. A discarded piece whose shred ran has no key, so it is
also `missing_wrapped_key` until garbage collection deletes its safety
copy. A piece that a version the ledger confirms
places is never discarded: its version was lost. Garbage collection
keeps a discarded part while the key of its upload carries an
unpublished mark (`gc.rs` `dropped_parts`, point 7). For a part sent
again or a further piece, whose upload no row still names, any key of
the bucket that had an upload counts. Such a piece is
`discard_unproven`.

Each unknown, the histories it cannot tell apart, and the evidence that
settles it:

| Finding | Cannot tell apart | Settled by |
| --- | --- | --- |
| `unpublished_record` | A save still committing, or one lost or refused (`unpublished_floor`, `open_intent`, `no_trace`). With `floor_above`, a later write raised the floor, so this save can no longer commit. Nothing shows that the later write succeeded. With versioning `Enabled`, replay can add it below later versions unless the saved catalogue already blocks it. | The ledger confirms the save: `wrong`, it was lost. A newer version of the key in a bucket without versioning: settled. |
| `floor_without_record` | A raised floor whose record was never stored, or one the listing lacks. | The write committed in the snapshot, or a fresh listing. |
| `open_write` | Stored slices whose request still runs, or died. `no_generation`: no generation id yet. | Nothing in this snapshot. Rerun later. |
| `tombstone_unconfirmed` | A delete whose batch failed, or one that commits after T (`live_version_below`). A tombstone stored after T, or a lost floor (`above_floor`). A bucket made after T, or one the snapshot lost (`bucket_absent`). | The ledger confirms the delete: `wrong`. The delete committed in the snapshot. For `bucket_absent`, the ledger confirms the bucket: `wrong`, the snapshot lost it. |
| `owner_unconfirmed` | The record's owner had the bucket when the record was written and it moved since, or the record is wrong (`record_names_another_owner`). | The owner change record that moved the bucket to the snapshot's owner. Without one, the record is wrong. |
| `revocation_unconfirmed` | The key is present: its revocation failed, is pending, or came after T. Its grants are counted and not confirmed. | A revocation row beside the present key: `wrong`. The key absent with its row: confirmed. |
| `revocation_unproven` | The key is absent and no row records its revocation: revoked before T, or created and revoked after. A missing key proves only absence. | The key's `mgmt_keys` revocation row, or the ledger's revocation. A key from before the management plane has neither. |
| `revocation_time_unproven` | Two revokes of the key that raced, or a wrong record or row. | Nothing: a revoked key is never revoked again, so neither is rewritten. |
| `tombstone_time_unproven` | A tombstone minted above its clock reading whose delete retired nothing, such as a delete that found nothing left, or a wrong record. A delete from before `deleted_by` (migration 0017) names no tombstone, so its tombstone lands here too when minted above its reading. | Nothing offline: no row holds its time. |
| `plan_unconfirmed` | A plan record at another revision than the snapshot's (a repost after T, or a rewrite pending or lost), one of a piece the snapshot lacks, or an unposted plan without its record. | The snapshot's plan at the record's revision. The same articles confirm it, others are `wrong`. |
| `segment_without_head` | Segments of a failed Complete, or of a head stored after the listing. | A fresh listing that holds the head. |
| `offsite_only` | A record only the off-site copy holds: removed when its publication was refused, or lost. | Its version in the snapshot: `wrong`, the safety copy lost it. |
| `listing_lacks.*` | A `/1` listing: whether the snapshot's plans and revocations have their records. It counts the snapshot's plans or revocations. | A `/2` listing of the same bucket. |
| `missing_from_ledger.*` | A row committed after the ledger was cut, or never confirmed. | A ledger cut after that commit. |
| `floor_above_ledger` | A floor raised over the one the ledger confirmed: a write or delete in flight at T, refused, or a delete another delete beat to the key (`record_listed`), or one that stopped before its record (`no_record`). A delete that finds nothing stores nothing. | A ledger cut after that write or delete. A floor below the ledger's stays `wrong`. |
| `marker_removal_unrecorded` | A delete marker removed by a `versionId` delete or replaced while `Suspended` (the row stays, without its flag). No record holds a removal, as [Known limit of record replay](#bucket-versioning) says: a replay of the records puts the marker back unless a newer entry hides it, and a restore from a branch saved before the removal keeps it under any later write. Its bytes are the versions listed below it. | Nothing offline: no input tells when the branch was saved. After a restore, compare the key's versions with the source and delete by `versionId` each marker the source no longer lists. |
| `replay_differs` | A version deleted for good or replaced while `Suspended`, which a replay publishes again (`version_removed`); a null version or marker, which a replay into the bucket set `Enabled` lists under its own id (`null_version`); a marker under a newer version, which a replay drops (`marker_dropped`); a stored tombstone that replay adds as a marker without a snapshot row (`marker_added`, zero bytes, no proof the delete committed); or a difference none of these names (`other`, bytes unknown). Its bytes are that entry's, or for `marker_dropped` the versions listed below the marker. | Nothing offline. Restore the bucket from a branch, or check its versions after a replay. |
| `discard_unproven` | A part taken out of its upload, or one a Complete still in flight names in a record a replay would publish. | An acknowledged write or delete of the key, which takes the mark away. The record in a fresh listing, and the ledger's answer for its version. |

### Judging the links against the ledger

The drill's own link summary can look clean while the restored
catalogue lost a version, so after a drill compare its evidence with
an independent ledger, offline:

```
python3 tools/link_ledger.py --work <drill dir> --ledger <ledger.jsonl> \
  --records <records.jsonl>
```

Inputs, all private to the operator:

- `--work`: the drill's run directory, after the replay ended and the
  links were written. It needs `state.json` and `replay-evidence.jsonl`.
- `--ledger`: the confirmation ledger in `pg_inventory.py`'s format,
  written by whatever confirmed the writes, never read from the
  catalogue.
- `--records`: the opened recovery listing in `pg_inventory.py`'s
  format, complete and cut after the ledger. A generation absent from
  the ledger is `pending`. It may have committed after the cutoff,
  still be in flight or have failed. Check a later independent ledger
  for confirmation.
  A `/1` listing gives at most `unknown`, with `listing_lacks` and
  `collect_again`, as above.

It prints one JSON line of counts and names nothing:

| Result | Exit | Meaning |
| --- | --- | --- |
| `confirmed` | 0 | Every missing piece links to exactly the versions the ledger confirms. |
| `unknown` | 2 | The evidence cannot settle it yet: a drill or replay that did not finish (`drill_unfinished`, `replay_unfinished`), unlinked pieces, writes the ledger does not confirm (`pending`), a piece two accounts claim (`ambiguous_owner`), or a linked version's record of another owner of the same bucket (`owner_unconfirmed`). |
| `wrong` | 3 | Intact evidence shows a wrong link: a lost or extra version, a stale state, a version of an account that no evidence names as the piece's owner (`foreign_account`), a piece no record explains (`unknown_piece`), a linked version without its record (`record_missing`) or with a record that omits the linked piece or names another bucket, key or id, or any record whose path and contents name two accounts or two ids (`record_mismatch`). Recovery is wrong. |
| `damaged` | 4 | The records listing is damaged evidence. Recovery is not judged. |
| `refused` | 1 | An input is missing or cannot be read or decoded (see below), the ledger or listing is truncated, repeated, out of order, ambiguous, or older than the ledger, or the ledger places a piece without saying whose it is. |

A replay passes only when both of its own records say it ended clean.
`drill_unfinished`: `state.json` does not hold `replay_exit` 0, so the
drill stopped, failed or still runs, or the run has no `state.json`.
The latest pass in `replay-evidence.jsonl` must start for the catalogue
in `state.json` and end with exit 0 under the same positive integer pass
number. If either number is missing or `null`, an earlier success cannot
confirm the latest pass. As with an exit alone or another catalogue's
pass, the report shows `replay_unfinished` and `null` totals, even when
the saved piece count is zero.
If interrupted, finish the replay before running `link_ledger.py` again.

A clean last pass can follow one that found missing pieces. The tool
checks the piece count across passes against `replay_links` in
`state.json`. If the counts disagree or the summary is missing, the
report stays unconfirmed (`incomplete_evidence` or `unlinked`). Check
that the state and the full evidence file came from the same run.

An incomplete piece list makes `pieces` and the link totals JSON `null`.
If the list is complete but some links are missing, `pieces` still
counts the list. The totals `linked_versions`, `affected.versions` and
`affected.bytes` stay `null` until the links are known. A verified empty
list reports zero.

An input that cannot be read is refused, with exit 1 and the line
`{"result": "refused", "reason": "an input cannot be read or decoded"}`:
a ledger or listing that is missing, a directory, or not UTF-8, a
`state.json` that is not JSON, or a `replay-evidence.jsonl` readable by
group or others. The line names no path and quotes no input, so find
the input by checking each one.

A piece's possible owners come from the ledger and intact pending
records that name it. A record whose generation id or named account
disagrees with its path supplies no owner or pending link.
A piece belongs to one account, so two candidates mean one source
is wrong, and the tool cannot say which: `ambiguous_owner`,
whichever record is listed first. The ledger's piece facts, or a fresh
listing without the stray record, settle it. A record's path names no
account under the bridge's layouts (see Owner mapping above).

`damaged` means a format-2 record's segment is missing, truncated,
from another record, or fails its head's digest. `damaged_record`
counts such records. A damaged pending record leaves its pieces
unknown. A piece only it could explain is `unattributed_piece`,
not `unknown_piece`. That piece may be that
record's own, so it says nothing against recovery. A wrong link stays
`wrong` even beside damage, because it comes from intact evidence:
the ledger, or an intact record. When `damaged_record` is in the
findings, recovery has not been judged, whatever else the result says.
List the records again from the safety bucket, open every segment, and
rerun `link_ledger.py` before calling recovery right or wrong.
`pg_inventory.py` run against the restored branch names the failing
check, under `recovery_unreadable`. A segment that is still damaged in a
fresh listing means a recovery record cannot restore its object: treat
it as a durability fault, not as a drill result.

### Checks CI omits

CI runs `python3 -I tools/run_tests.py` on `tools` and `ops/canary`
(worker build) and on `ops` (bridge native tests) with no PostgreSQL
and no boundary records. It skips every class that needs them: `Catalogue` and `Histories` in
`test_pg_inventory.py`, all of `test_pg_inventory_integrity.py`,
`LedgerLinkTest` in `test_dr_drill.py`, and `test_pg_inventory_boundary.py`.
It never runs `segment_boundary.sh`. Run them before a change to
`pg_inventory.py`, `link_ledger.py` or their tests, on a disposable
local cluster that serves nothing else:

```
export VELMORA_TEST_PG_MIGRATE=1 PGHOST=<socket dir> PGPORT=<port> PGUSER=postgres PGDATABASE=postgres
(cd ops && python3 -m unittest test_pg_inventory test_pg_inventory_integrity)
(cd tools && python3 -m unittest test_dr_drill)
bash ops/segment_boundary.sh
```

`segment_boundary.sh` writes records across the segment split with the
bridge's writer, runs the boundary tests on them, then removes each
check in a copy and requires the tests to fail. A mutant counts as
caught when every test ran, none errored or was skipped, and at least
one failed an assertion. A crash or a skipped test is reported, and the
script exits nonzero.

### New branches answer on their own host

A new branch (point-in-time or backup restore) can be served behind a
different PlanetScale host than `main`. A connection file copied from
production keeps `main`'s host, and that host's router answers
`FATAL: branch <id> does not exist` to every login on the new branch,
for as long as one cares to retry (the router does not learn it
later). Point-in-time branches showed it first, so it read as a
point-in-time defect; it is the host. The branch's host is the
`access_host_url` of a role the API creates on that branch;
`dr_drill.py` makes such a role, reads the host and drops the role
before it routes anything there. `dr_drill.py probe` shows both sides
(`--branch` for an existing drill branch, which the probe never
deletes; without it the probe makes and deletes its own point-in-time
branch): each role through production's host and through the branch's
host, once a minute.

Restored branches also carry PlanetScale's `production` flag, so the
tool tells production apart by the name and id of the branch it is
given, never by that flag. A recovery may still restore a backup
rather than a point in time: the backup's start is the restore point
and the replay brings the records forward from there.
