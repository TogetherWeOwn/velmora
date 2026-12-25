# Interrupted recovery, 2026-12-22

These results come from made-up files, invented keys and a synthetic Usenet
server, for [#494](https://github.com/TogetherWeOwn/velmora/issues/494). No live
service, member data or real key was used.

Every file that finished posting came back with the right bytes, given the right
keys. No interrupted download left a short file that looked complete. One gap
remains open: #547. Two others, #546 and #548, were fixed afterwards.

## Repeat it

```sh
cargo test -p velmora-recover --features recovery-cli --test interruption_494
```

19 tests pass and 1 is ignored. The ignored one asserts the right result for the
open gap, and fails today:

```sh
cargo test -p velmora-recover --features recovery-cli --test interruption_494 -- --ignored
```

The tests compare everything a client can see with a written expectation: the
bytes, content type and metadata of each file, its listed versions, and what an
owner key, a read-only key and a revoked key may do in each bucket.

## Results

| Case | What was interrupted | Result |
| --- | --- | --- |
| 1. Source fails before archiving finishes | Posting stops after two articles, then the catalogue is lost | All current files return. Posting resumes and posts no article twice. |
| 1 | Protected copies lost before any post | Reads answer 503. The replay names every current file. The kit lists each as not recoverable. |
| 1 | Protected copy lost partway through posting | Reads stop with an error after the first whole extent. The replay ends with unchecked extents, and the check after it names the file. It reported no damage until #546 was fixed. |
| 1 | Protected copy of an overwrite lost, older file archived | The older file is served after the replay, and the replay names the lost write. |
| 2. Protected copy lost | Every copy lost after posting, before verification | Nothing changes for clients. Files also return from the records alone, and from the kit alone. |
| 3. Download stops partway | Service read: connection dropped once | The retry returns the exact file. |
| 3 | Service read: an article is missing | The read stops with an error. The next one, with the article back, is exact. |
| 3 | Recovery tool killed, then its source fails, then it runs again | Only whole files appear. The last run finishes without fetching the extent it already had. |
| 3 | One downloaded article is cut short | That file fails and the other is restored. A rerun with the whole article finishes. |
| 3 | Files change before the restore is resumed from a newer kit | Versions are not mixed. See "Left behind" below. |
| 4. Catalogue and keys apart | Records first, with the wrong encryption key | Nothing returns, and all 9 records are listed as unreadable. A replay with the right key returns the files. |
| 4 | Encryption keys from before the last rotation | Files return as of the rotation, so an overwritten file is old and a deleted file is back. The replay counts 2 unreadable records. A replay with both keys corrects this. |
| 4 | Recovery tool without the older key version | Nothing is written. **The error does not name the missing key (#547).** |
| 4 | Older catalogue copy, then the records and the right key | Everything returns, including older versions and the empty bucket. |
| 4 | The same, with maintenance ended before the replay | The revoked key stays refused. It could read again until #548 was fixed. |

Every other test that checks access found the revoked key refused.

## What the records alone do not bring back

The runbook describes these limits. Starting from an older catalogue copy avoids
them for what that copy held, and keeps versions stored since then.

- Older versions and delete markers of a bucket with versioning
- Buckets that never had a write
- Access keys and grants, which must be issued again

## What the recovery tool does not restore

- Content type and user metadata, although the kit holds them
- Older versions. The kit's index holds only the newest version of each file.
- Permissions. The kit holds no keys or grants.

## Left behind

After a resume from a newer kit, two things need attention although the tool
exits 0:

- A file that was already restored keeps its older bytes. The newer version goes
  under `_unmapped/`, as the tool's README says.
- The unfinished part of a replaced file stays in `.velmora-recover-parts/`. It
  holds decrypted data that only the current user can read.

## Not covered

- The catalogue ran on SQLite. No test here uses PostgreSQL.
- The protected copies and the queue were in-memory stand-ins, so no real R2 or
  Usenet timing was tested.
- `verify-kit` was not run, because the test kits hold the index and no record
  packs.
