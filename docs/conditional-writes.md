# Conditional writes

A write can be held to the state of the key it writes. The condition is
judged inside the database batch that publishes the write, so no write
is published on a condition that another write has made false in the
meantime.

## What is understood

| Header | PutObject, CopyObject (destination), CompleteMultipartUpload | DeleteObject |
| --- | --- | --- |
| `If-None-Match: *` | written only if the key has no object; else `412 PreconditionFailed` | `501 NotImplemented` |
| `If-Match: <etag>` | written only if the object of the key has this ETag; another ETag is `412 PreconditionFailed`, no object is `404 NoSuchKey` | deleted only if the object has this ETag; else `412`, no object `404 NoSuchKey` |
| `If-Match: *` | as above, for any object of the key | as above, for any object |

The ETag is the one a GET or HEAD of the object gives, with or without
its quotes.

Everything else is `501 NotImplemented`. A condition is never ignored:

- `If-Modified-Since` and `If-Unmodified-Since` on any write;
- `If-None-Match` with an ETag, a list of ETags, a weak ETag (`W/"…"`),
  `If-Match` together with `If-None-Match`;
- any of these headers on CreateMultipartUpload, UploadPart,
  AbortMultipartUpload and DeleteObjects;
- `LastModifiedTime` or `Size` on a key of a DeleteObjects document. Its
  `ETag` is understood, see [DeleteObjects](#deleteobjects), and so is
  its `Generation`, see
  [Deleting one generation](#deleting-one-generation).

The conditions of a copy on its source (`x-amz-copy-source-if-*`) are
separate headers and not part of this.

## What a refused write leaves

- A PutObject whose condition does not hold when the request arrives is
  answered before its body is read.
- A write that is refused leaves no published generation, no object
  row and no recovery record: a replay of the recovery records does not
  bring it back. A refused DeleteObject leaves no tombstone that deletes
  anything. A refused delete of a `Generation` leaves nothing, or, after a
  race, a held record, which no replay applies.
- A write whose condition does not hold when it is first looked at
  leaves nothing at all. One that loses its key during the request
  (a race) can leave the internal marker of the newest id of the key
  (its floor), as any write that is not published can. A bucket with
  such a marker counts as in use for DeleteBucket until the key is
  written again.
- A PutObject that loses the key after its body was stored leaves the
  stored bytes behind unreferenced, like any PUT that is not published,
  and they are handled the same way.
- Of two writes that race for one key under a condition the first one
  makes false (`If-None-Match: *`, or `If-Match` on an ETag the write
  replaces by another), one is published. The other is answered `412`
  (or `404`, when the object it named was deleted). After several lost
  rounds in a row a request is answered `503 SlowDown` instead and can
  be sent again.
- A condition that still holds after another write is not a lock: two
  `If-Match: *` writes on a live key both succeed, one after the other,
  and so do two `If-Match` writes that leave the ETag as it was.

## CompleteMultipartUpload

A Complete that is refused with `412` or `404` changes nothing about the
upload: it stays open with all its parts. The client can send Complete
again (with or without a condition), or abort the upload.

A Complete that is sent again after it succeeded is answered `200` from
the result of the first one, whatever the key holds by then: it is the
same request, not a second write.

## DeleteObject beside a write

A DeleteObject, with or without a condition, is answered `204` only as
the newest thing that happened to its key. When a write on the key began
or was published after the delete chose its place in the order, the
delete changes nothing and starts again after that write:

- a write that was answered before the delete is deleted by it;
- a conditional write that is still under way when the delete is done
  finds the key empty (`404`, or `412` for another object by then), and
  its recovery record, should it stay behind, sorts below the delete: a
  replay of the records does not publish it over the delete.

A delete that meets a newer write several times in a row is answered
`503 SlowDown` (in DeleteObjects: for that key) and can be sent again.

## DeleteObjects

A DeleteObjects request deletes each key it names the way a DeleteObject
does, and leaves what one DeleteObject per key leaves: the same
tombstone record for each key, stored before the catalogue changes, and
the same catalogue rows. What differs is the number of calls. The keys
are taken in chunks of up to 50 (less for long keys: 32 KiB of key text
a chunk), four chunks at a time, and each step of a chunk is one
catalogue call for all its keys: one read of their ids, one batch that
raises their floors, one that settles them, one that deletes. The
tombstones are stored one record a key, six at a time within a chunk.

- A key with an `ETag` is deleted as a DeleteObject with that value in
  `If-Match`: only while the object has this ETag, judged in the batch
  that deletes it. Otherwise the key is reported with
  `PreconditionFailed`, or with `NoSuchKey` when it has no object. Other
  keys are not affected. These keys go one by one, six at a time, after
  the keys without an `ETag`.
- An `ETag` that `If-Match` would not take, two different conditions on
  one key, or an `ETag` in a request that names a `VersionId` or on a
  bucket with versioning configured is `501 NotImplemented` for the whole
  request, and no key is deleted. When versioning is configured while the
  request runs, the key is reported with `NotImplemented`.
- A key named more than once is deleted once; every mention gets the
  answer of the first.
- A key whose tombstone cannot be stored is reported with
  `InternalError`; the other keys are not affected. A catalogue call
  before the deleting batch that fails does so for every key of its
  chunk: they are reported with `InternalError`, the keys of the other
  chunks are not affected.
- When the deleting batch of a chunk is refused (a write or another
  delete moved one of its keys meanwhile), nothing of it is applied and
  each of its keys goes on alone, on the path of a DeleteObject, with
  the tombstone it already has on record.
- When the deleting batch of a chunk is not answered, it failed or it
  was applied. Each of its keys is tried once more alone, under the
  tombstone it has, and never under a new one: a key is reported
  deleted when it is gone, and with `InternalError` when a write has
  taken it meanwhile or the outcome cannot be told.

A request of 1,000 live keys without an `ETag` and with nothing else at
work on them makes about 100 catalogue calls and 1,000 store calls (before: about 7,000 and
1,000). When every chunk is refused once it is about 6 calls a key; a
key that keeps meeting newer writes ends as `SlowDown` after four
tries, as before.

### Deleting one generation

An ETag says what an object holds, not which object it is: the same bytes
stored again, with other headers, have the same ETag. A client that moves
a file (copies it, then deletes the source) with an ETag alone can
delete such a new source, or delete the last copy after the destination
was replaced or deleted. `Generation` and `WhileCopied` close both.
They are extensions of Velmora, not of S3.

GET and HEAD of an object answer `x-kofra-generation`: the id of the
object that was read, new for every write. A browser reads it only when
the CORS rule of the bucket lists it in `ExposeHeaders`. It goes back in
DeleteObjects:

```xml
<Object>
  <Key>old/name.txt</Key>
  <Generation>g_…</Generation>
  <WhileCopied>
    <Bucket>photos</Bucket>
    <Key>new/name.txt</Key>
    <UploadId>…</UploadId>
  </WhileCopied>
</Object>
```

`Object` accepts its child elements in any order, each at most once:
`Key`, `Generation`, `WhileCopied`, `ETag`, and `VersionId`. Inside
`WhileCopied`, the child elements must appear in the exact order
`Bucket`, `Key`, `UploadId`, each once and none empty.

`WhileCopied` names the multipart upload that made the copy. The key is
deleted only while that upload's own object is the current one at that
bucket and key. Both sides are judged in the one database batch that
deletes the source, so no write can come between. An empty object can
be moved too: its upload has one empty part.

Answers per key, the first that applies:

| Code | Meaning |
| --- | --- |
| `AccessDenied` | the access key may not use the destination bucket, or there is no such bucket; the two are not told apart |
| `DestinationChanged` | the object of that upload is not the current one at that bucket and key: it was replaced or deleted, or the upload is unknown, open, or of another bucket or key. It is judged before the source, so it does not say whether the source is there; see below for a request sent again |
| `NoSuchKey` | the source has no object |
| `PreconditionFailed` | the source is another object by now |
| `SlowDown`, `ServiceUnavailable`, `InternalError` | the outcome is not known: send the same request again, see below |

**To ask without deleting**, name the generation `g_` and 29 zeros. No
object is stored under it, and a delete held to it never deletes: also if
a restored record brought an object with that id, the answer is
`PreconditionFailed`. So with `WhileCopied` it only asks whether the
upload's own object is in its place: `DestinationChanged` says no (or not
known, after a rebuild), `NoSuchKey` and `PreconditionFailed` say yes. A
Worker from before this rule treats the id as any other.

For the whole request, with no key deleted:

- `400` when a `Generation`, `UploadId`, or copy `Key` is malformed. The
  same `400` applies when `WhileCopied` stands without `Generation`,
  when `WhileCopied` names the source bucket and key as the copy, when a
  required element is missing, empty, duplicate, nested, or unknown, or
  when the children of `WhileCopied` are not in the exact order
  `Bucket`, `Key`, `UploadId`. Empty `ETag`, `LastModifiedTime`, and
  `Size` on `Object` return `501` instead. A document over 2 MiB is
  refused as well. 1,000 keys with a copy fit while each key has up to
  about 800 bytes, and 800 keys fit at the longest key length.
- `501 NotImplemented` when a `Generation` stands beside an `ETag` or a
  `VersionId`, one key has two different conditions, versioning is
  configured on the source or the destination bucket, or the catalogue
  is D1. A catalogue that cannot do this sends no
  `x-kofra-generation` either, so a client can tell beforehand.

Reordering child elements of `Object` does not fail the request. The
parser accepts `Key`, `Generation`, `WhileCopied`, `ETag`, and
`VersionId` inside `Object` in any order. A request such as
`<Object><Generation>…</Generation><Key>a</Key></Object><Object><Key>b</Key></Object>`
returns `200` and can still delete both keys when `a` matches that
generation. Only `WhileCopied` enforces child order, and its children
must be `Bucket`, `Key`, `UploadId` in that exact order.

**Its recovery record.** Every other delete stores its tombstone first,
and a rebuild applies that tombstone whatever became of the request. This
one stores a *held* record first, under the name of the tombstone
(`m/del/<id>`). It deletes nothing. Then:

1. the batch deletes the object, marks the key (`key_floors.unpublished`)
   and keeps the id of the tombstone it owes (`generations.deleted_by`);
2. the held record is replaced by the tombstone, on the condition that it
   is still the held one (a compare-and-swap of the store). R2 allows
   one put a second of one name, so a swap it refuses is tried again
   after 1.1 s, three times at most;
3. the mark is taken away, and the key is answered `Deleted`.

The replay of a restore ends each held record it meets before it goes on,
by the same kind of swap: as a tombstone if the catalogue it fills holds
that very delete, otherwise as *void*. Only one of two swaps can succeed, and a
record that is a tombstone or void never changes again. So a voided held
record never deletes what a rebuild brought back, and a `WhileCopied` move
cannot delete the restored source even when its batch runs after the rebuild
(the catalogue no longer knows the upload, so it answers
`DestinationChanged`). A generation-only delete without `WhileCopied` is
different. It cannot store a tombstone through a voided record if it was
already past its batch, but if its batch runs after the rebuild while that
generation is still live, it deletes the restored generation and stores a
fresh tombstone in place of the voided record. Deletes that ended before
their batch, or were refused by it, leave a held record that never applies.

Only the catalogue that will be in service may end a held record. A
recovery drill replays production's records into a catalogue of its own
while production runs, so its Worker cannot write them
(`SAFETY_READ_ONLY`): it counts the held records, leaves them to the
requests they belong to, and never opens its catalogue for writes.

**When the outcome is not known** (one of the three codes above, or no
answer), the source is in one of these states:

- *Not deleted.* The same request sent again is judged anew.
- *Deleted, and only the answer was lost.* The same request sent again
  is answered `NoSuchKey` while the copy is there, and
  `DestinationChanged` when the destination was changed or the catalogue
  rebuilt since.
- *Deleted, without a tombstone yet.* The same request sent again
  completes the record and is answered in the same way. Until then, a
  rebuild brings the source back, and it can be read: no collector takes
  its bytes while the key is marked, whatever `GC_MODE` says and however
  long it takes. A Worker from before held records does not keep that
  promise: see "Rollback floor" in `workers/s3-bridge/ops/README.md`.
- *Back, after such a rebuild.* A rebuild does not know the uploads of
  before it. A move sent again is answered `DestinationChanged` and
  the source stays, although the copy may be there as well. A
  generation-only delete sent again finds the restored generation live and
  deletes it.

**`DestinationChanged` on a request sent again proves nothing about the
delete sent before it.** It says that this request deleted nothing, and
that the upload's copy is not what is at the destination (or that the
catalogue does not know the upload any more). The earlier delete can have
succeeded, its answer be lost, and the destination be replaced or deleted
before the retry: then the source is gone. So never report the source as
kept on this answer. Read both keys first, and compare the
`x-kofra-generation` of the source with the one the request named. The
answer is final for this upload: what is right to do next, copy again or
keep both, depends on what is there. Never delete the source by its key
alone instead.

`Deleted`, and `NoSuchKey` or `DestinationChanged` for a generation this
delete had removed, are given only once the tombstone is stored: no later
rebuild brings that generation back.

### The answer of a long DeleteObjects

The tombstone puts take time: a request of 1,000 keys can take longer
than a client waits for an answer (aws-cli: 60 s with nothing read).
So DeleteObjects answers the way S3 does for long operations:

- Everything that can fail the request comes first: authentication,
  the gates, the integrity check and the reading of the document. A
  failure there is answered with its status code, as before.
- After that the answer is `200`. When all keys are settled within
  2 s, the `DeleteResult` is sent as one buffered body with its
  length, byte for byte as before.
- Otherwise the headers go out at 2 s, with
  `<?xml version="1.0" encoding="UTF-8"?>` at once, then one newline
  every 5 s while the keys are deleted, then the `DeleteResult`. White
  space between the declaration and the root element is allowed by the
  XML grammar; aws-cli and the JS SDK v3 read it. The streamed body
  carries `cache-control: no-transform` and no length.
- A failure once the headers are out is the answer of the keys it hits
  (`InternalError`, `ServiceUnavailable` or `SlowDown`, as above). The
  body always ends with a whole `DeleteResult`. If the work ends without
  its answer, or has not answered after 10 minutes, every key is
  reported `InternalError`, and the request can be sent again.
- The deletes run apart from the body, so a client that stops reading
  does not stop them at once. But the runtime gives them at most 30 s
  more once the client is gone. Keys not done by then stay as they are
  (each key is deleted whole or not at all, its tombstone first), and
  the client sends the request again to finish them.

## Limits

- The answer `412`/`404` is given only when the recovery record of the
  refused write is gone. If the record cannot be removed, or a replay
  has already read it, the answer is `500` and the outcome is not known
  to the client. A retained record sorts below the write that took
  the key. With versioning `Enabled`, replay can publish the refused
  write as an older version. If listed, it can become current when
  the versions above it are removed by `versionId`. A GET then
  targets it, but can still fail if its content is unavailable.
- A DeleteObject stores its tombstone before it changes the catalogue.
  One that is then answered `500` or `503` (in DeleteObjects: a key
  reported with `InternalError`, `ServiceUnavailable` or `SlowDown`), or
  not answered at all, may
  have deleted nothing now and still take effect when the catalogue is
  rebuilt from the recovery records: the outcome of such a delete is not
  known until it is sent again and answered. A delete of a `Generation`
  is the exception: a rebuild applies it only if the catalogue had
  deleted the object and the tombstone was stored in time, and otherwise
  brings the object back. Sent again, it is judged by the catalogue as
  it then is.
