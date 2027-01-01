# Erase FileKey wraps from recovery records

The catalogue `shred_key` action clears `extents.wrapped_file_key`. Complete
recovery-record erasure by removing the authenticated generation records
that still hold the wraps, including historical versions in the off-site
store. This also covers CopyObject references and segmented manifests.
Tombstones stay available to replay.

The procedure accepts whole-object erasures in buckets that have never
enabled S3 versioning. The catalogue must show every reference retired
at least 31 days ago, no open upload using the extent, a cleared catalogue
wrap, and a settled key floor for each object. The planner also requires
each store to have a current tombstone sealed for the same bucket and
object name, aged at least 31 days. Its ID must be above the retired
generation's and at or below the key floor. A wrap in an unpublished or
otherwise unproved generation or segment stops the operation.

1. Establish the restore and recovery-store fence for the erasure window. Confirm
   the catalogue stamp matches SAFETY, with the last restore at least
   31 days old. Exclude catalogue recovery and direct recovery-store
   mutations through readback. Stop the off-site copier and drain its
   in-flight jobs before taking the inventories. Use the protected deploy
   with `RECOVERY_COPY=off` and verify consumer drain before starting.
   Ordinary S3 writes can add new recovery record names during the run.
   Their publication paths use live extents or open uploads. Both are
   excluded for the retired extents by the catalogue scope.
   Keep any credentials
   that can delete off-site versions confined to the operator host.
2. Produce `scope.json` with the read-only catalogue query below. Check
   the indexed lookup plan for the requested extent IDs before running
   against production. An empty file is a refusal.
3. Give the tool a private JSON configuration with objects named
   `safety` and `offsite`. Each has `endpoint`, `region`, `bucket`,
   `profile`, `prefix`, and `control`. Use the empty prefix for SAFETY
   and the configured logical prefix for the versioned off-site store.
   Choose a known current kept generation record as each store's
   control, using its recovery name without the store prefix. The Python
   S3 client must support conditional DeleteObject. Rehearse that
   precondition and exact version deletion on a disposable fixture.
4. Run the planner in private scratch storage and record its journal
   SHA-256. It lists all generation, segment and tombstone versions from
   both stores and removes the staged sealed bodies on exit. Check the
   scratch directory is gone before certifying erasure. Only the private
   journal of exact record identities and the counts survive the plan.
5. Regenerate the catalogue scope under the fence. Apply the same journal
   by its reviewed SHA-256. The tool verifies both inventories before
   deleting and confirms every selected version is absent and every
   kept record in the plan is unchanged.
   Authenticate a fresh inventory with a second plan and expect
   `file_key_wraps` of 0. For a partial run, repeat apply with the
   original journal after rechecking the fence and catalogue scope.

```sh
psql -qAt -v 'extent_ids=["x_example"]' -f recovery_shred_scope.sql > scope.json

python recovery_shred.py --config stores.json --scope scope.json \
  --journal purge.json --kek "$keyring_file" --active-kek 1

python recovery_shred.py --config stores.json --scope scope.json \
  --journal purge.json --apply "$journal_sha256"
```

The count covers the requested extents in the two inventories. Check the
legacy D1 catalogue and its Time Travel separately. Also check each
recovery kit, PostgreSQL snapshot, older export and retained branch before
certifying erasure across those copies. Track provider retention
separately from version-delete readback.
