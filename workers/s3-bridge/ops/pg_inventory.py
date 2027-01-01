#!/usr/bin/env python3
"""Compare a PostgreSQL catalogue with a confirmation ledger and the recovery records.

  pg_inventory.py --pg-env FILE --ledger FILE --records FILE [--offsite FILE]

Equal byte totals can hide a missing version, a swapped current version or
a restored grant, so this compares every fact by identity: buckets, grants,
key revocations, versions (current, retained and deletion records), their
placements, and pieces (protection, article plan, key coverage). It reads
the catalogue as `kofra_ro` in one read-only snapshot and the ledger as
JSON lines written by whatever confirmed the writes, never from the
catalogue.

A catalogue row is not proof that its recovery record exists: the record
is written separately, before the commit. `--records` lists the opened
records of the safety bucket (generation records, tombstones, segments,
article plans and key revocations, as recovery.rs defines them). A
generation record is format 1 (`GenerationManifest`) or format 2
(`GenerationHead`); a format-2 record is readable only when every segment
its head names is listed, hashes to the head's digest of its sealed bytes
and holds the run of extents the head says, as `GenerationHead::open_segment`
checks. Every version needs a generation record that names it, is readable,
matches it and carries its wrapped keys; every deletion needs a tombstone;
every revocation a revocation record; every posted plan its plan record.

Each opened record is checked by its content, never by its name: its
bucket against the snapshot's bucket of its version (id, the SHA-256 of the
wrapped bucket key, key version, disposable, creation time), its headers,
user metadata and checksum, every extent it holds against the snapshot's
piece (the SHA-256 of each digest, media header and wrapped key, and its
sizes), and every plan's articles against the snapshot's plan by the check
digest plan.rs keeps in a packed plan. A tombstone's time must be its
delete's: the delete marker it is, or the generation whose delete names it
(`deleted_by`). A record names the owner its bucket had when it was
written; one that names another owner of the same bucket (a move, or a
wrong record) is `unknown` until an owner change record settles it. The
bridge stores every account's records under one layout (RECORD_LAYOUT:
flat, or the default tenant's directory), so neither names an owner.

Records are listed after the snapshot, so they can hold writes the snapshot
does not. Ids and recorded times are not clock readings anyone can bound,
so no timestamp includes or excludes anything; a record's time is only
compared with the rows the same request stored at the same reading. What the snapshot itself
holds decides: a newer version on the key, the key's floor, an open write
intent, the key's presence, a revocation row. What they cannot settle is
`unknown`, with its count and bytes, never dropped and never a match.

The report is JSON: expected and actual counts and bytes per category, the
evidence that settled records, and per outcome (`wrong`, `damaged`,
`unknown`) the counts and bytes of each finding; `bytes_unknown` counts
the items whose size nothing records. It names no bucket, key, account,
access key or other identifier. Exit 0 when everything is confirmed, 2 when
something is unknown, 3 when something is wrong, 4 when evidence is damaged
(wrong outranks damaged, which outranks unknown), and 1 on input that is
incomplete or invalid (nothing is compared then).

Ledger lines: a header `{"format": "velmora-inventory-ledger/1",
"cutoff_ms": N}`, then one `{"kind", "id", "attrs"}` object per fact as
KINDS below declares, then `{"end": {kind: count, ...}}` for every kind.
Records lines: `{"format": "velmora-recovery-listing/2", "cutoff_ms": N}`,
one `{"name", "record"}` per generation record, tombstone, plan or
revocation, one `{"name", "sealed", "record"}` per segment (its stored bytes
in base64 and its opened record, or null), then `{"end": {"generation": n,
"tombstone": n, "segment": n, "plan": n, "revocation": n}}`. A
`velmora-recovery-listing/1` listing has no plan or revocation records and
counts only the other three kinds: it is read, and those two kinds are
`listing_lacks` (unknown) with what to collect again, never zero. Off-site
lines: `{"format": "velmora-offsite-names/1", "cutoff_ms": N}`, one
`{"name"}` per record of those families, then `{"end": {"name": n}}`.
Listing rows come in ascending name order, as the bucket lists them, and no
object repeats a field. Every cutoff_ms is the operator's clock when that
input was cut: the ledger first, then the snapshot, then the listings.
"""

import sys

if __name__ == "__main__":
    # Before the other imports, which take longer than a small native run.
    try:
        import native_inventory
    except ImportError:
        pass
    else:
        if native := native_inventory.verdict(sys.argv[1:]):
            print(native[1], end="")
            sys.exit(native[0])

import argparse
import base64
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from pg_catalog import Failure, diagnostic_main, pg_settings, require, safe_int

FORMAT = "velmora-inventory-ledger/1"
RECORDS_FORMAT = "velmora-recovery-listing/2"
OFFSITE_FORMAT = "velmora-offsite-names/1"
GENERATION_ID = re.compile(r"g_[0-9a-f]{29}\Z")
# m/<id> (flat layout) or m/x/<tenant>/<id> (tenant layout); del/ for a
# tombstone, seg/<set>/<index> for a segment, art/<extent> for a plan.
RECORD_NAME = re.compile(r"(m/(?:x/([A-Za-z0-9_-]{1,64})/)?)"
                         r"(?:(del/)?(g_[0-9a-f]{13}[0-9a-f]{16})|seg/(s_[0-9a-z]{1,64})/([0-9]{5})"
                         r"|art/(x_[A-Za-z0-9_]{1,64}))\Z")
REVOCATION_NAME = re.compile(r"m/rk/([A-Za-z0-9]{1,128})\Z")
RECORD_KINDS = ("generation", "tombstone", "segment", "plan", "revocation")
# The record kinds each listing format holds; the closing row counts exactly these.
LISTINGS = {"velmora-recovery-listing/1": ("generation", "tombstone", "segment"), RECORDS_FORMAT: RECORD_KINDS}
# What a listing without a kind must be collected again with.
COLLECT_AGAIN = {
    "plan": "article plan records (art/) and the closing row's plan count",
    "revocation": "key revocation records (rk/) and the closing row's revocation count",
}
MAX_SEGMENTS = 192
WRAPPED = 73
OPTIONAL_STR = (str, type(None))
OPTIONAL_INT = (int, type(None))
# The fields of an extent record that hold its bytes, its key and its layout.
CONTENT_FIELDS = ("media_header", "wrapped_file_key", "plain_md5", "plain_sha256", "cipher_sha256")
# The fields of a generation record a GET returns beside its bytes.
META_FIELDS = ("content_json", "user_meta_json", "checksum_json")
# kind: (identity fields, {attribute: accepted types}, attribute that is its bytes)
KINDS = {
    "bucket": (("account", "bucket"), {"versioning": OPTIONAL_STR, "wrapped_key": bool, "kek_version": int,
                                       "disposable": bool, "at": int}, None),
    # An access key and the account it acts for; `wrapped_secret`: the row holds a wrap of the form
    # the bridge writes for that kind of key. Only the KEK shows that it opens.
    "key": (("access_key", "account"), {"status": str, "wrapped_secret": bool, "kek_version": int, "at": int}, None),
    "grant": (("access_key", "account", "bucket"), {"perm": str, "key_status": str}, None),
    "revocation": (("access_key",), {"at": int}, None),
    "version": (("account", "bucket", "key", "version"),
                {"state": str, "versioned": int, "delete_marker": bool, "current": bool,
                 "size": int, "etag": str, "pieces": int, "at": int}, "size"),
    "placement": (("version", "seq"), {"piece": str, "offset": int, "size": int}, "size"),
    "piece": (("account", "bucket", "piece"),
              {"state": str, "protection": str, "plain_size": int, "cipher_size": int,
               "articles": int, "wrapped_key": bool, "at": int}, "plain_size"),
    # The key's replay cutoff: no record at or below `floor` may become
    # current again. `unpublished`: a record under it is covered by no tombstone.
    "floor": (("account", "bucket", "key"), {"floor": str, "unpublished": bool}, None),
}
# Read from the catalogue only: evidence of what it held at the snapshot.
SNAPSHOT = {
    # A bucket as a record of it must hold it: `key` is the SHA-256 of its wrapped key.
    "bucket_ref": (("bucket_id",), {"account": str, "bucket": str, "key": str, "kek_version": int,
                                    "disposable": bool, "at": int}, None),
    # What a version's record must hold beside its pieces: the SHA-256 of its headers, user
    # metadata and checksum, and when and by which tombstone it was retired.
    "generation_meta": (("version",), {"content_json": str, "user_meta_json": str, "checksum_json": OPTIONAL_STR,
                                       "retired_at": OPTIONAL_INT, "deleted_by": OPTIONAL_STR}, None),
    # One slice of a write in flight; `generation` is null until its record is about to be written.
    "write_intent": (("piece",), {"write": str, "account": str, "generation": OPTIONAL_STR, "state": str}, None),
    # A piece's article plan: its revision, the check digest of its articles
    # (plan.rs check_of), the digests of the seeded packed form and parity a
    # record carries, and whether any of it was posted.
    "plan": (("piece",), {"rev": int, "check": OPTIONAL_STR, "packed": OPTIONAL_STR, "parity": OPTIONAL_STR,
                          "posted": bool}, None),
    # What a piece's record must hold for its bytes: the SHA-256 of each field, and its sizes.
    "content": (("piece",), {**{f: str for f in CONTENT_FIELDS}, "wrapped_file_key": OPTIONAL_STR,
                             "cipher_size": int, "key_mode": int}, None),
    # A piece an open multipart upload holds (a part, or a further slice of one): no version
    # places it until Complete. `own`: the piece is in the upload's bucket, as the bridge stages it.
    "open_upload": (("piece",), {"own": bool}, None),
    # A staged piece with cleanup rows (gc), read as gc.rs dropped_parts reads them: an open
    # delete_safety row, an open shred_key row, a shred_key row closed with the key gone, and whether
    # a key of its upload carries an unpublished mark.
    "cleanup": (("piece",), {"safety_queued": bool, "shred_queued": bool, "shredded": bool, "marked": bool},
                None),
}
PROTECTED = {"held", "releasing"}
# Findings no snapshot can settle, and those of evidence that cannot be read;
# every other finding is wrong.
UNKNOWN = frozenset({"missing_from_ledger", "floor_above_ledger", "owner_unconfirmed", "unpublished_record",
                     "floor_without_record", "marker_removal_unrecorded", "replay_differs",
                     "discard_unproven", "open_write", "tombstone_unconfirmed", "tombstone_time_unproven",
                     "revocation_unconfirmed", "revocation_unproven", "revocation_time_unproven", "plan_unconfirmed",
                     "segment_without_head", "offsite_only", "listing_lacks"})
# recovery.rs DEFAULT_TENANT: the directory RECORD_LAYOUT tenant stores every account's records in.
DEFAULT_TENANT = "t_0000000000000000"
DAMAGED = frozenset({"recovery_unreadable"})

# One row per fact, read in one REPEATABLE READ snapshot. The closing row
# counts each kind in that snapshot, so a truncated read is refused.
EXTRACT = """
SELECT json_build_object('kind', 'bucket', 'id', json_build_array(b.owner, b.name), 'attrs', json_build_object(
    'versioning', v.status, 'wrapped_key', octet_length(b.bdk_wrapped) = 73, 'kek_version', b.kek_version,
    'disposable', b.disposable <> 0, 'at', b.created_at))
FROM buckets b LEFT JOIN bucket_versioning v ON v.bucket_id = b.id;
SELECT json_build_object('kind', 'key', 'id', json_build_array(access_key_id, principal), 'attrs', json_build_object(
    -- crypto.rs wrap_secret: 0x01, a 24-byte nonce, the secret, a 16-byte tag. A minted key's secret is
    -- 40 bytes (admin.rs mint_key); a scoped key's also holds its limits; any other is 1 to 1024 bytes.
    'status', status, 'wrapped_secret', coalesce(substring(wrap FOR 1) = '\\x01' AND CASE
        WHEN access_key_id LIKE 'ASVL%' THEN octet_length(wrap) BETWEEN 82 AND 1065
        WHEN access_key_id LIKE 'AKVL%' OR access_key_id LIKE 'AIVL%' OR access_key_id LIKE 'APVL%'
            THEN octet_length(wrap) = 81
        ELSE octet_length(wrap) BETWEEN 42 AND 1065 END, false),
    'kek_version', kek_version, 'at', created_at))
-- crypto.rs bind_prefixes: a key with path limits holds 0x02, their JSON map and 0x00 before that wrap.
FROM access_keys, LATERAL (SELECT CASE WHEN substring(secret_wrapped FOR 3) = '\\x027b22'
    THEN substring(secret_wrapped FROM position('\\x00'::bytea IN secret_wrapped) + 1)
    ELSE secret_wrapped END AS wrap) w;
SELECT json_build_object('kind', 'grant', 'id', json_build_array(g.access_key_id, b.owner, b.name),
    'attrs', json_build_object('perm', g.perm, 'key_status', a.status))
FROM grants g JOIN access_keys a ON a.access_key_id = g.access_key_id JOIN buckets b ON b.id = g.bucket_id;
SELECT json_build_object('kind', 'revocation', 'id', json_build_array(access_key_id),
    'attrs', json_build_object('at', revoked_at_ms))
FROM mgmt_keys WHERE revoked_at_ms IS NOT NULL;
SELECT json_build_object('kind', 'version', 'id', json_build_array(b.owner, b.name, g.key, g.id), 'attrs', json_build_object(
    'state', g.state, 'versioned', g.versioned, 'delete_marker', g.delete_marker = 1,
    'current', o.generation_id IS NOT NULL, 'size', g.size, 'etag', g.etag, 'pieces', g.extent_count,
    'at', g.created_at))
FROM generations g JOIN buckets b ON b.id = g.bucket_id
LEFT JOIN objects o ON o.bucket_id = g.bucket_id AND o.key = g.key AND o.generation_id = g.id;
SELECT json_build_object('kind', 'placement', 'id', json_build_array(ge.generation_id, ge.seq),
    'attrs', json_build_object('piece', ge.extent_id, 'offset', ge.plain_offset, 'size', e.plain_size))
FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id;
SELECT json_build_object('kind', 'piece', 'id', json_build_array(b.owner, b.name, e.id), 'attrs', json_build_object(
    'state', e.state, 'protection', e.safety_state, 'plain_size', e.plain_size, 'cipher_size', e.cipher_size,
    -- A packed plan is the plan (0016_packed_plan.sql): its count, not rows left in articles.
    'articles', CASE WHEN e.plan IS NOT NULL THEN coalesce(e.article_count, 0) ELSE coalesce(a.n, 0) END,
    'wrapped_key', coalesce(octet_length(e.wrapped_file_key) = 73, false),
    'at', e.created_at))
FROM extents e JOIN buckets b ON b.id = e.bucket_id
LEFT JOIN (SELECT extent_id, count(*) AS n FROM articles GROUP BY extent_id) a ON a.extent_id = e.id;
SELECT json_build_object('kind', 'floor', 'id', json_build_array(b.owner, b.name, f.key),
    'attrs', json_build_object('floor', f.floor_id, 'unpublished', f.unpublished <> 0))
FROM key_floors f JOIN buckets b ON b.id = f.bucket_id;
SELECT json_build_object('kind', 'bucket_ref', 'id', json_build_array(id), 'attrs', json_build_object(
    'account', owner, 'bucket', name, 'key', encode(sha256(bdk_wrapped), 'hex'), 'kek_version', kek_version,
    'disposable', disposable <> 0, 'at', created_at))
FROM buckets;
SELECT json_build_object('kind', 'generation_meta', 'id', json_build_array(id), 'attrs', json_build_object(
    'content_json', encode(sha256(convert_to(content_json, 'UTF8')), 'hex'),
    'user_meta_json', encode(sha256(convert_to(user_meta_json, 'UTF8')), 'hex'),
    'checksum_json', encode(sha256(convert_to(checksum_json, 'UTF8')), 'hex'),
    'retired_at', retired_at, 'deleted_by', deleted_by))
FROM generations;
SELECT json_build_object('kind', 'write_intent', 'id', json_build_array(extent_id), 'attrs', json_build_object(
    'write', write_id, 'account', tenant_id, 'generation', generation_id, 'state', state))
FROM write_intents;
SELECT json_build_object('kind', 'plan', 'id', json_build_array(e.id), 'attrs', json_build_object(
    'rev', e.plan_rev, 'check', CASE
        WHEN e.plan IS NULL THEN encode(substring(sha256(convert_to('velmora article plan v1 check', 'UTF8')
            || int8send(octet_length(e.id)::bigint) || convert_to(e.id, 'UTF8') || a.body) FOR 16), 'hex')
        WHEN substring(e.plan FOR 1) = '\\x01' THEN encode(substring(e.plan FROM 26 FOR 16), 'hex')
        WHEN substring(e.plan FOR 1) = '\\x02' THEN encode(substring(e.plan FROM 2 FOR 16), 'hex') END,
    'packed', CASE WHEN substring(e.plan FOR 1) = '\\x01' THEN encode(sha256(e.plan), 'hex') END,
    'parity', CASE WHEN substring(e.plan FOR 1) = '\\x01' THEN encode(sha256(e.parity), 'hex') END,
    -- A packed plan is posted as a whole, when posted_at is set: one only stored is not yet posted.
    'posted', CASE WHEN e.plan IS NOT NULL THEN e.posted_at IS NOT NULL ELSE coalesce(a.posted, false) END))
FROM extents e LEFT JOIN (SELECT extent_id, bool_or(state = 'posted') AS posted, string_agg(
    int8send(octet_length(message_id)::bigint) || convert_to(message_id, 'UTF8')
    || int8send(octet_length(newsgroup)::bigint) || convert_to(newsgroup, 'UTF8')
    || int8send(octet_length(headers)::bigint) || headers
    || int8send(octet_length(coalesce(yenc_name, ''))::bigint) || convert_to(coalesce(yenc_name, ''), 'UTF8')
    || int8send(octet_length(payload_sha256)::bigint) || payload_sha256
    || int8send(8) || int8send(cipher_offset) || int8send(8) || int8send(cipher_len), ''::bytea ORDER BY idx) AS body
    FROM articles GROUP BY extent_id) a ON a.extent_id = e.id
WHERE a.extent_id IS NOT NULL OR e.plan IS NOT NULL;
SELECT json_build_object('kind', 'content', 'id', json_build_array(id), 'attrs', json_build_object(
    'media_header', encode(sha256(media_header), 'hex'), 'wrapped_file_key', encode(sha256(wrapped_file_key), 'hex'),
    'plain_md5', encode(sha256(plain_md5), 'hex'), 'plain_sha256', encode(sha256(plain_sha256), 'hex'),
    'cipher_sha256', encode(sha256(cipher_sha256), 'hex'), 'cipher_size', cipher_size, 'key_mode', key_mode))
FROM extents;
SELECT json_build_object('kind', 'open_upload', 'id', json_build_array(p.extent_id),
    'attrs', json_build_object('own', e.bucket_id = u.bucket_id))
FROM (SELECT upload_id, extent_id FROM upload_parts UNION ALL SELECT upload_id, extent_id FROM upload_part_extents) p
JOIN uploads u ON u.id = p.upload_id JOIN extents e ON e.id = p.extent_id WHERE u.state = 'open';
SELECT json_build_object('kind', 'cleanup', 'id', json_build_array(e.id), 'attrs', json_build_object(
    'safety_queued', EXISTS (SELECT 1 FROM gc g WHERE g.extent_id = e.id AND g.action = 'delete_safety'
                             AND g.done_at IS NULL),
    'shred_queued', EXISTS (SELECT 1 FROM gc g WHERE g.extent_id = e.id AND g.action = 'shred_key'
                            AND g.done_at IS NULL),
    -- gc.rs closes a shred_key row in the batch that nulls the key; replay.rs closes it unrun.
    'shredded', e.wrapped_file_key IS NULL AND EXISTS (SELECT 1 FROM gc g WHERE g.extent_id = e.id
                                                       AND g.action = 'shred_key' AND g.done_at IS NOT NULL),
    -- The part's own upload names it, or (sent again, or a further piece) any upload of its bucket.
    'marked', CASE WHEN EXISTS (SELECT 1 FROM upload_parts sp WHERE sp.extent_id = e.id)
        THEN EXISTS (SELECT 1 FROM upload_parts sp JOIN uploads su ON su.id = sp.upload_id
                     JOIN key_floors sf ON sf.bucket_id = su.bucket_id AND sf.key = su.key
                     WHERE sp.extent_id = e.id AND sf.unpublished <> 0)
        ELSE EXISTS (SELECT 1 FROM uploads du JOIN key_floors df ON df.bucket_id = du.bucket_id AND df.key = du.key
                     WHERE du.bucket_id = e.bucket_id AND df.unpublished <> 0) END))
FROM extents e WHERE e.state = 'staged' AND e.generation_id IS NULL
    AND EXISTS (SELECT 1 FROM gc g WHERE g.extent_id = e.id);
SELECT json_build_object('end', json_build_object(
    'bucket_ref', (SELECT count(*) FROM buckets),
    'bucket', (SELECT count(*) FROM buckets),
    'key', (SELECT count(*) FROM access_keys),
    'grant', (SELECT count(*) FROM grants),
    'revocation', (SELECT count(*) FROM mgmt_keys WHERE revoked_at_ms IS NOT NULL),
    'version', (SELECT count(*) FROM generations),
    'generation_meta', (SELECT count(*) FROM generations),
    'placement', (SELECT count(*) FROM generation_extents),
    'piece', (SELECT count(*) FROM extents),
    'floor', (SELECT count(*) FROM key_floors),
    'write_intent', (SELECT count(*) FROM write_intents),
    'plan', (SELECT count(*) FROM extents e WHERE e.plan IS NOT NULL
             OR EXISTS (SELECT 1 FROM articles a WHERE a.extent_id = e.id)),
    'content', (SELECT count(*) FROM extents),
    'open_upload', (SELECT count(*) FROM (SELECT upload_id, extent_id FROM upload_parts UNION ALL
                                          SELECT upload_id, extent_id FROM upload_part_extents) p
                    JOIN uploads u ON u.id = p.upload_id JOIN extents e ON e.id = p.extent_id
                    WHERE u.state = 'open'),
    'cleanup', (SELECT count(*) FROM extents e WHERE e.state = 'staged' AND e.generation_id IS NULL
                AND EXISTS (SELECT 1 FROM gc g WHERE g.extent_id = e.id))));
"""


def unique_fields(pairs):
    names = [name for name, _ in pairs]
    require(len(set(names)) == len(names), "an object names one field twice: it is ambiguous")
    return dict(pairs)


def loads(line):
    return json.loads(line, object_pairs_hook=unique_fields)


def parse_fact(row, kinds):
    require(isinstance(row, dict) and set(row) == {"kind", "id", "attrs"} and isinstance(row["kind"], str)
            and row["kind"] in kinds,
            "fact must have exactly kind, id and attrs of a known kind")
    names, schema, _ = kinds[row["kind"]]
    ident, attrs = row["id"], row["attrs"]
    require(isinstance(ident, list) and len(ident) == len(names), f"{row['kind']} id has the wrong length")
    for name, part in zip(names, ident):
        require(safe_int(part) if name == "seq" else isinstance(part, str), f"{row['kind']} id {name} is invalid")
    require(isinstance(attrs, dict) and set(attrs) == set(schema), f"{row['kind']} attrs are incomplete or unknown")
    for name, value in attrs.items():
        # bool is an int in Python; an int attribute must not accept true.
        ok = isinstance(value, schema[name]) and (schema[name] is bool or type(value) is not bool)
        require(ok and (type(value) is not int or safe_int(value)), f"{row['kind']} attr {name} is invalid")
    return row["kind"], tuple(ident), attrs


def read_facts(lines, header, kinds=KINDS):
    """Parse a header (or none), facts and a closing count row; refuse anything else."""
    facts = {kind: [] for kind in kinds}
    meta, end = None, None
    for number, line in enumerate(lines, 1):
        require(end is None, "data after the closing count row")
        try:
            row = loads(line)
        except ValueError:
            raise Failure(f"line {number} is not JSON") from None
        if header and number == 1:
            require(isinstance(row, dict) and row.get("format") == FORMAT and set(row) == {"format", "cutoff_ms"}
                    and safe_int(row["cutoff_ms"]), f"ledger header must be {FORMAT} with cutoff_ms")
            meta = row
        elif isinstance(row, dict) and set(row) == {"end"}:
            # None means no closing row yet: a decoded null must not read as that.
            require(isinstance(row["end"], dict), "closing count row must be an object of counts")
            end = row["end"]
        else:
            kind, ident, attrs = parse_fact(row, kinds)
            facts[kind].append((ident, attrs))
    require(not header or meta is not None, "ledger is empty")
    require(isinstance(end, dict), "input has no closing count row (truncated?)")
    require(set(end) == set(kinds) and all(safe_int(n) for n in end.values()), "closing row must count every kind")
    for kind, rows in facts.items():
        require(len(rows) == end[kind], f"{kind}: {len(rows)} facts read, closing row says {end[kind]}")
    return facts, meta


def read_ledger(path):
    with Path(path).open(encoding="utf-8") as inp:
        facts, meta = read_facts((line for line in inp if line.strip()), header=True)
    gids = [ident[3] for ident, _ in facts["version"]]
    # A generation id names one write: a second row for it contradicts the first.
    require(len(set(gids)) == len(gids), "ledger confirms one generation id twice")
    return facts, meta["cutoff_ms"]


def read_catalogue(pg_env):
    config, schema, _ = pg_settings(pg_env, "kofra_ro")
    names = {"host": "PGHOST", "port": "PGPORT", "dbname": "PGDATABASE", "user": "PGUSER",
             "password": "PGPASSWORD", "sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT",
             "connect_timeout": "PGCONNECT_TIMEOUT"}
    # No ambient PG* variable may choose another server or credential.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env.update({names[k]: v for k, v in config.items()})
    sql = (f'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSET LOCAL search_path TO "{schema}";\n'
           f"{EXTRACT}COMMIT;\n")
    result = subprocess.run(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1"], input=sql, env=env,
                            capture_output=True, text=True, check=False)
    # psql's message can quote catalogue values: report only that it failed.
    require(result.returncode == 0, f"catalogue read failed (psql exit {result.returncode})")
    facts, _ = read_facts((line for line in result.stdout.split("\n") if line), header=False,
                          kinds=KINDS | SNAPSHOT)
    return facts


# Unsigned fields in recovery.rs. Clock readings are signed.
RECORD_UINT_BITS = {
    "v": 32, "kek_version": 32, "size": 64, "seq": 32, "plain_offset": 64, "plain_size": 64,
    "cipher_size": 64, "key_mode": 8, "count": 32, "index": 32, "plan_rev": 32, "idx": 32,
    "cipher_offset": 64, "cipher_len": 64,
}


def fields(obj, spec, what):
    """Exactly the fields of spec, each of its type; binary fields are standard padded base64."""
    require(isinstance(obj, dict) and set(obj) == set(spec), f"{what} fields are incomplete or unknown")
    out = {}
    for name, typ in spec.items():
        value = obj[name]
        if typ is bytes:
            require(isinstance(value, str), f"{what} {name} is invalid")
            try:
                value = base64.b64decode(value, validate=True)
            except ValueError:
                raise Failure(f"{what} {name} is not base64") from None
        else:
            ok = isinstance(value, typ) and (typ is bool or type(value) is not bool)
            require(ok and (type(value) is not int or safe_int(value)), f"{what} {name} is invalid")
            if name in RECORD_UINT_BITS:
                require(0 <= value < 1 << RECORD_UINT_BITS[name], f"{what} {name} is invalid")
        out[name] = value
    return out


BUCKET_RECORD = {"id": str, "name": str, "owner": str, "bdk_wrapped": bytes, "kek_version": int,
                 "disposable": bool, "created_at": int}
GENERATION_RECORD = {"id": str, "key": str, "size": int, "etag": str, "checksum_json": OPTIONAL_STR,
                     "content_json": str, "user_meta_json": str, "created_at": int}
EXTENT_RECORD = {"id": str, "seq": int, "plain_offset": int, "plain_size": int, "cipher_size": int,
                 "media_header": bytes, "key_mode": int, "wrapped_file_key": bytes, "plain_md5": bytes,
                 "plain_sha256": bytes, "cipher_sha256": bytes, "created_at": int}
TOMBSTONE_RECORD = {"v": int, "id": str, "bucket_id": str, "key": str, "deleted_at": int}
# recovery.rs HeldTombstone, version 2: its delete was refused, or is not settled. It deletes nothing.
HELD_TOMBSTONE_RECORD = {**TOMBSTONE_RECORD, "generation": str, "void": bool}
HEAD_RECORD = {"v": int, "bucket": dict, "generation": dict, "set": str, "segments": list}
SEGMENT_ENTRY = {"seq": int, "count": int, "plain_offset": int, "plain_size": int, "sha256": bytes}
SEGMENT_RECORD = {"v": int, "set": str, "index": int, "extents": list}
REVOCATION_RECORD = {"v": int, "access_key_id": str, "revoked_at": int}
PLAN_RECORD = {"v": int, "extent_id": str, "plan_rev": int, "articles": list}
ARTICLE_RECORD = {"idx": int, "message_id": str, "newsgroup": str, "headers": bytes, "cipher_offset": int,
                  "cipher_len": int, "payload_sha256": bytes, "yenc_name": OPTIONAL_STR}


def plan_check(extent_id, articles):
    """plan.rs check_of: the digest a packed plan carries of the articles it expands to."""
    h = hashlib.sha256(b"velmora article plan v1 check")
    for value in (extent_id.encode(), *(field for a in articles for field in (
            a["message_id"].encode(), a["newsgroup"].encode(), a["headers"], (a["yenc_name"] or "").encode(),
            a["payload_sha256"], a["cipher_offset"].to_bytes(8, "big"), a["cipher_len"].to_bytes(8, "big")))):
        h.update(len(value).to_bytes(8, "big") + value)
    return h.hexdigest()[:32]


def packed_check(packed):
    """plan.rs check_digest: the check a packed plan claims, by its form's tag (seeded 1, explicit 2)."""
    at = {1: 25, 2: 1}.get(packed[0]) if packed else None
    return packed[at:at + 16].hex() if at and len(packed) >= at + 16 else None


def parse_plan(record, tenant, piece):
    """An ArticleManifest as the digests the catalogue's plan is compared by."""
    require(isinstance(record, dict), "plan record is invalid")
    optional = {name: bytes for name in ("packed", "parity") if name in record}
    plan = fields({k: v for k, v in record.items() if k not in optional}, PLAN_RECORD, "plan")
    forms = fields({k: record[k] for k in optional}, optional, "plan")
    packed, parity = forms.get("packed"), forms.get("parity")
    articles = [fields({"yenc_name": None, **a} if isinstance(a, dict) else a, ARTICLE_RECORD, "plan article")
                for a in plan["articles"]]
    require(plan["v"] == 1 and [a["idx"] for a in articles] == list(range(len(articles))),
            "plan record is not version 1 with its articles in order")
    require(all(a["cipher_offset"] >= 0 and a["cipher_len"] >= 0 for a in articles), "plan article span is invalid")
    return dict(tenant=tenant, piece=piece, extent_id=plan["extent_id"], rev=plan["plan_rev"],
                check=plan_check(plan["extent_id"], articles), own=packed and packed_check(packed),
                packed=packed and hashlib.sha256(packed).hexdigest(),
                parity=parity and hashlib.sha256(parity).hexdigest())


def parse_record(row):
    """One listed record as (kind, listing key, contents); its contents are checked, never echoed."""
    name = row.get("name") if isinstance(row, dict) else None
    revoked = REVOCATION_NAME.fullmatch(name) if isinstance(name, str) else None
    match = RECORD_NAME.fullmatch(name) if isinstance(name, str) else None
    require(match or revoked, "record name is not a generation, tombstone, segment, plan or revocation record")
    if revoked:
        require(set(row) == {"name", "record"}, "records entry must be name and record")
        r = fields(row["record"], REVOCATION_RECORD, "revocation")
        require(r["v"] == 1, "unsupported revocation version")
        return "revocation", name, dict(access_key=revoked.group(1), recorded=r["access_key_id"], at=r["revoked_at"])
    root, tenant, tombstone, name_id, segment_set, _, plan = match.groups()
    if segment_set:
        require(set(row) == {"name", "sealed", "record"}, "segment entry must be name, sealed and record")
        sealed = fields({"sealed": row["sealed"]}, {"sealed": bytes}, "segment")["sealed"]
        # Without the key nothing shows that these bytes hold the extents a head counts on.
        require(row["record"] is not None, "segment is sealed and not opened: its contents cannot be checked")
        segment = fields(row["record"], SEGMENT_RECORD, "segment")
        segment["extents"] = [fields(e, EXTENT_RECORD, "segment extent") for e in segment["extents"]]
        return "segment", name, dict(sha256=hashlib.sha256(sealed).digest(), **segment)
    require(set(row) == {"name", "record"}, "records entry must be name and record")
    record = row["record"]
    if plan:
        return "plan", name, parse_plan(record, tenant, plan)
    if tombstone:
        held = isinstance(record, dict) and record.get("v") == 2
        t = fields(record, HELD_TOMBSTONE_RECORD if held else TOMBSTONE_RECORD, "tombstone")
        require(held or t["v"] == 1, "unsupported tombstone version")
        if held:
            # recovery.rs TombstoneRecord::parse: GenerationId::parse runs even when void is true.
            require(GENERATION_ID.fullmatch(t["generation"]), "held tombstone generation is invalid")
        return "tombstone", name_id, dict(tenant=tenant, id=t["id"], bucket_id=t["bucket_id"], key=t["key"],
                                          at=t["deleted_at"], held=held)
    version = record.get("v") if isinstance(record, dict) else None
    if version == 2:
        head = fields(record, HEAD_RECORD, "record head")
        entries = [fields(e, SEGMENT_ENTRY, "record segment") for e in head["segments"]]
        # GenerationHead::parse: a head whose counts do not add up is unreadable before any segment.
        seq = offset = 0
        for e in entries:
            require(e["seq"] == seq and e["plain_offset"] == offset and e["count"] > 0 and len(e["sha256"]) == 32,
                    "format 2 head segments do not follow on")
            seq, offset = seq + e["count"], offset + e["plain_size"]
            require(seq < 1 << 32, "format 2 head extent count overflows u32")
        gen = fields(head["generation"], GENERATION_RECORD, "record generation")
        require(re.fullmatch(r"s_[0-9a-z]{1,64}", head["set"]) and 0 < len(entries) <= MAX_SEGMENTS
                and offset == gen["size"], "format 2 head is malformed")
        # Its extents are in the segments, read once the whole listing is.
        extents, head = None, dict(entries=entries, set=head["set"], root=root)
    else:
        require(safe_int(version) and version == 1 and set(record) == {"v", "bucket", "generation", "extents"},
                "generation record is not format 1 (GenerationManifest) or 2 (GenerationHead)")
        gen = fields(record["generation"], GENERATION_RECORD, "record generation")
        require(isinstance(record["extents"], list), "record extents must be a list")
        extents, head = [fields(e, EXTENT_RECORD, "record extent") for e in record["extents"]], None
    bucket = fields(record["bucket"], BUCKET_RECORD, "record bucket")
    return "generation", name_id, dict(
        tenant=tenant, ident=(bucket["owner"], bucket["name"], gen["key"], gen["id"]),
        bucket=bucket, size=gen["size"], etag=gen["etag"], at=gen["created_at"], extents=extents, head=head,
        meta={f: None if gen[f] is None else digest(gen[f].encode()) for f in META_FIELDS})


def segment_name(head, index):
    return f"{head['root']}seg/{head['set']}/{index:05}"


def open_head(head, segments):
    """The extents of a format-2 record, and every check a segment it names fails (open_segment)."""
    extents, failed = [], Counter()
    for index, entry in enumerate(head["entries"]):
        segment = segments.get(segment_name(head, index))
        if segment is None:
            failed["missing"] += 1
            continue
        seq, offset, run = entry["seq"], entry["plain_offset"], True
        for e in segment["extents"]:
            run &= e["seq"] == seq and e["plain_offset"] == offset
            seq, offset = seq + 1, offset + e["plain_size"]
        failed.update(check for check, ok in (
            ("digest", segment["sha256"] == entry["sha256"]),
            ("version", segment["v"] == 2),
            ("set", segment["set"] == head["set"]),
            ("index", segment["index"] == index),
            ("count", len(segment["extents"]) == entry["count"]),
            ("run", run),
            ("digests", all(len(e["plain_md5"]) == 16 and len(e["plain_sha256"]) == len(e["cipher_sha256"]) == 32
                            for e in segment["extents"])),
            ("size", offset - entry["plain_offset"] == entry["plain_size"]),
        ) if not ok)
        extents += segment["extents"]
    return extents, failed


def summarize(record, segments):
    """A generation record as the comparison reads it; a format-2 one whose segments fail is unreadable."""
    extents, head, unreadable = record.pop("extents"), record.pop("head"), Counter()
    if head:
        extents, unreadable = open_head(head, segments)
    bucket = record.pop("bucket")
    covered = not unreadable and len(bucket["bdk_wrapped"]) == WRAPPED and bucket["kek_version"] >= 1 and all(
        e["key_mode"] == 1 and len(e["wrapped_file_key"]) == WRAPPED for e in extents)
    summary = dict(size=record.pop("size"), etag=record.pop("etag"), at=record.pop("at"),
                   extents=sorted((e["seq"], e["id"], e["plain_offset"], e["plain_size"]) for e in extents),
                   **record.pop("meta"))
    # The bucket as the snapshot's bucket_ref holds it; its wrapped key by digest only.
    held = dict(id=bucket["id"], key=digest(bucket["bdk_wrapped"]), kek_version=bucket["kek_version"],
                disposable=bucket["disposable"], at=bucket["created_at"])
    return dict(record, summary=summary, key_covered=covered, unreadable=unreadable, bucket=held,
                content={e["id"]: content_of(e) for e in extents})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def named_owner(tenant):
    """The account a record's name says it is of: none for the layouts the bridge writes."""
    return None if tenant in (None, DEFAULT_TENANT) else tenant


def minted_ms(gid):
    """recovery.rs minted_ms: the clock reading an id was minted at, or above (id_after)."""
    return int(gid[2:15], 16)


def content_of(extent):
    """An extent record as the snapshot's `content` row of its piece."""
    return {**{f: digest(extent[f]) for f in CONTENT_FIELDS},
            "cipher_size": extent["cipher_size"], "key_mode": extent["key_mode"]}


def read_listing(path, formats, what, parse):
    """Header, (kind, key, value) rows in name order and a closing row counting exactly the
    kinds of the header's format; refuse a cut, repeated, reordered or ambiguous listing."""
    rows, kinds, end, last = defaultdict(dict), None, None, None
    with Path(path).open(encoding="utf-8") as inp:
        for number, line in enumerate((line for line in inp if line.strip()), 1):
            require(end is None, f"{what}: data after the closing count row")
            try:
                row = loads(line)
            except ValueError:
                raise Failure(f"{what} line {number} is not JSON") from None
            if number == 1:
                require(isinstance(row, dict) and isinstance(row.get("format"), str) and row["format"] in formats
                        and set(row) == {"format", "cutoff_ms"} and safe_int(row["cutoff_ms"]),
                        f"{what} header must be one of {', '.join(formats)} with cutoff_ms")
                header, kinds = row, formats[row["format"]]
            elif isinstance(row, dict) and set(row) == {"end"}:
                require(isinstance(row["end"], dict), f"{what}: closing count row must be an object of counts")
                end = row["end"]
            else:
                kind, key, value = parse(row)
                require(kind in kinds, f"{what}: a {header['format']} listing holds no {kind} records")
                # Bucket listing order: a repeat or a splice of two passes breaks it.
                require(last is None or row["name"] > last,
                        f"{what} list a record name twice" if row["name"] == last
                        else f"{what}: record names are out of listing order")
                require(key not in rows[kind], f"{what} name one {kind} record under two names")
                rows[kind][key], last = value, row["name"]
    require(kinds is not None, f"{what} listing is empty")
    require(isinstance(end, dict) and all(safe_int(n) for n in end.values()),
            f"{what} listing has no closing count row (truncated?)")
    require(set(end) == set(kinds), f"{what}: a {header['format']} closing row counts exactly {', '.join(kinds)}")
    for kind, n in end.items():
        require(len(rows[kind]) == n, f"{what}: {len(rows[kind])} {kind} records read, closing row says {n}")
    return {kind: rows[kind] for kind in kinds}, header["cutoff_ms"]


def read_records(path):
    """The recovery listing, or a refusal: no complete listing means recovery state is unknown."""
    records, cutoff = read_listing(path, LISTINGS, "records", parse_record)
    # Kinds an older format cannot show: unknown, never an empty list.
    records["lacks"] = [kind for kind in RECORD_KINDS if kind not in records]
    segments = records.pop("segment")
    records["segment_names"] = set(segments)
    heads = [r["head"] for r in records["generation"].values() if r["head"]]
    named = {segment_name(head, i) for head in heads for i in range(len(head["entries"]))}
    # Left by a Complete that failed, or by a head stored after the listing: unknown either way.
    records["headless_segments"] = [sum(e["plain_size"] for e in s["extents"])
                                    for name, s in segments.items() if name not in named]
    records["generation"] = {gid: summarize(r, segments) for gid, r in records["generation"].items()}
    return records, cutoff


def offsite_name(row):
    name = row.get("name") if isinstance(row, dict) else None
    require(isinstance(row, dict) and set(row) == {"name"} and isinstance(name, str)
            and (RECORD_NAME.fullmatch(name) or REVOCATION_NAME.fullmatch(name)),
            "off-site entry must be one record name of a listed family")
    return "name", name, None


def read_offsite(path):
    """Names the off-site copy holds: names only, which verify no contents."""
    names, cutoff = read_listing(path, {OFFSITE_FORMAT: ("name",)}, "off-site", offsite_name)
    return set(names["name"]), cutoff


def listed_names(records):
    """Every name in the recovery listing that an off-site copy can hold."""
    out = set()
    for gid, r in records["generation"].items():
        out.add(f"m/x/{r['tenant']}/{gid}" if r["tenant"] else f"m/{gid}")
    for tid, t in records["tombstone"].items():
        out.add(f"m/x/{t['tenant']}/del/{tid}" if t["tenant"] else f"m/del/{tid}")
    # A name of a kind the listing lacks is never listed here: it stays offsite_only, unknown.
    for kind in ("plan", "revocation"):
        out |= set(records.get(kind, ()))
    return out | records["segment_names"]


def recovery(actual, records, revoked):
    """Findings of the recovery records against the snapshot, each a list of byte sizes
    (None when nothing records the size), their notes, and the evidence that settled records."""
    found, notes, settled = defaultdict(list), defaultdict(lambda: defaultdict(Counter)), defaultdict(list)
    versions = {i[3]: (i, a) for i, a in actual["version"]}
    placed, rows_on, current = defaultdict(list), defaultdict(list), defaultdict(list)
    for (version, seq), a in actual["placement"]:
        placed[version].append((seq, a["piece"], a["offset"], a["size"]))
    for gid, (ident, a) in versions.items():
        rows_on[ident[:3]].append(gid)
        if a["current"] and not is_deletion(a):
            current[ident[:3]].append((gid, a["size"]))
    floors = {i: a for i, a in actual["floor"]}
    places = {i[0]: (a["account"], a["bucket"]) for i, a in actual["bucket_ref"]}
    buckets = {(a["account"], a["bucket"]): {"id": i[0], **a} for i, a in actual["bucket_ref"]}
    meta = {i[0]: a for i, a in actual["generation_meta"]}
    retired_by = defaultdict(list)
    for gid, a in meta.items():
        if a["deleted_by"]:
            retired_by[a["deleted_by"]].append((gid in versions and versions[gid][0][:3], a["retired_at"]))
    content = {i[0]: a for i, a in actual["content"]}
    generations = records["generation"]
    for gid, (ident, a) in versions.items():
        if was_marker(a, meta[gid]["deleted_by"]):
            continue
        record = generations.get(gid)
        if record is None:
            found["recovery_missing.generation"].append(a["size"])
            continue
        owner = record["ident"][0]
        if record["ident"][1:] != ident[1:] or named_owner(record["tenant"]) not in (None, owner):
            found["recovery_wrong_version"].append(a["size"])
            continue
        # The bucket a restore puts it in, whoever owned it then: the snapshot's bucket of the version.
        bucket = buckets.get(ident[:2], {})
        wrong = [f for f, value in record["bucket"].items() if bucket.get(f) != value]
        if wrong:
            found["recovery_wrong_bucket"].append(a["size"])
            notes["recovery_wrong_bucket"]["fields"].update(wrong)
            continue
        if owner != ident[0]:
            # The owner the bucket had when the record was written: moved since, or wrong.
            found["owner_unconfirmed"].append(a["size"])
            notes["owner_unconfirmed"]["evidence"]["record_names_another_owner"] += 1
        if record["unreadable"]:
            found["recovery_unreadable"].append(a["size"])
            notes["recovery_unreadable"]["checks"].update(record["unreadable"])
            continue
        want = dict(size=a["size"], etag=a["etag"], at=a["at"], extents=sorted(placed[gid]),
                    **{f: meta[gid][f] for f in META_FIELDS})
        diff = [f for f in want if want[f] != record["summary"][f]]
        if diff:
            found["recovery_stale"].append(a["size"])
            notes["recovery_stale"]["fields"].update(diff)
        if not record["key_covered"]:
            found["recovery_key_uncovered"].append(a["size"])
        wrong = content_faults(record["content"], content)
        if wrong:
            found["recovery_wrong_content"].append(a["size"])
            notes["recovery_wrong_content"]["fields"].update(wrong)

    # A record with no version: written before a commit that is pending, lost,
    # refused or after the snapshot. Only rows the snapshot holds tell them apart.
    writes = defaultdict(set)
    for _, a in actual["write_intent"]:
        writes[a["write"]].add(a["generation"])
    intended = {g for gids in writes.values() for g in gids if g}
    versioning = {i: a["versioning"] for i, a in actual["bucket"]}
    for gid, record in generations.items():
        if gid in versions:
            continue
        key, size = record["ident"][:3], record["summary"]["size"]
        if gid != record["ident"][3]:
            found["recovery_wrong_version"].append(size)
            continue
        if record["unreadable"]:
            found["recovery_unreadable"].append(size)
            notes["recovery_unreadable"]["checks"].update(record["unreadable"])
        if any(g > gid for g in rows_on[key]) and versioning.get(key[:2]) is None:
            # Ids on a key only grow and a publication must be above every row: it can never commit,
            # and a replay retires it under the newer version. With versioning a replay can list it.
            settled["records_under_a_newer_version"].append(size)
            continue
        floor = floors.get(key)
        # A floor above it stops its commit too, but proves no write replaced it.
        why = ("floor_above" if floor and floor["floor"] > gid else "open_intent" if gid in intended
               else "unpublished_floor" if floor and floor["unpublished"] and floor["floor"] == gid else "no_trace")
        found["unpublished_record"].append(size)
        notes["unpublished_record"]["evidence"][why] += 1
    # Each write raises the floor to its own id before it stores that record (a tombstone
    # keeps the flag): a record below the floor is another write's.
    stored = stored_under(places, records)
    for key, floor in floors.items():
        # Raised before its record is stored: the record failed, or the listing lacks it.
        if floor["unpublished"] and (key, floor["floor"]) not in stored:
            found["floor_without_record"].append(None)
    for gids in writes.values():
        gids.discard(None)
        if gids & versions.keys():
            # The batch that publishes a write deletes its intents.
            found["open_write_published"].append(None)
        elif gids & generations.keys():
            settled["open_writes_with_a_record"].append(None)
        else:
            found["open_write"].append(None)
            notes["open_write"]["evidence"]["record_absent" if gids else "no_generation"] += 1

    covering = defaultdict(list)
    for name_id, t in records["tombstone"].items():
        home = places.get(t["bucket_id"])
        ident = home and (*home, t["key"])
        if name_id != t["id"] or home and named_owner(t["tenant"]) not in (None, home[0]):
            found["recovery_wrong_version"].append(0)
            continue
        if t["held"]:
            continue
        if home is None:
            # A bucket made after the snapshot, or one the snapshot lost.
            found["tombstone_unconfirmed"].append(0)
            notes["tombstone_unconfirmed"]["evidence"]["bucket_absent"] += 1
            continue
        # Stored at its delete's clock reading, which its id is minted at or above; the delete
        # marker it is, or the generation its delete retired (objects.rs RETIRE_GENERATION_DELETED_PG),
        # holds the same reading.
        marker = versions.get(t["id"])
        made = retired_by[t["id"]]
        if marker and not was_marker(marker[1], meta[t["id"]]["deleted_by"]):
            # Ids are minted once: a tombstone with another version's id is no record of a delete.
            found["recovery_wrong_tombstone"].append(0)
            notes["recovery_wrong_tombstone"]["fields"]["marker"] += 1
            continue
        if any(home != ident for home, _ in made) or marker and marker[0][:3] != ident:
            # Its marker, or the generation its delete retired, is on another key.
            found["recovery_wrong_tombstone"].append(0)
            notes["recovery_wrong_tombstone"]["fields"]["key"] += 1
            continue
        if t["at"] > minted_ms(t["id"]) or any(at != t["at"] for _, at in made) or marker and marker[1]["at"] != t["at"]:
            found["recovery_wrong_tombstone"].append(0)
            notes["recovery_wrong_tombstone"]["fields"]["deleted_at"] += 1
            continue
        timed = marker or made or minted_ms(t["id"]) == t["at"]
        # Its marker was removed, or replaced by a Suspended write: what is live below it was meant to be.
        removed = marker and not marker[1]["delete_marker"]
        below = [size for gid, size in current[ident] if gid < t["id"]]
        live = [] if removed else below
        floor = floors.get(ident)
        # The floor is raised to a tombstone before it is stored, and a publication clears
        # only the floor below it: anything else was stored after the snapshot, or the floor is lost.
        fenced = (floor and floor["floor"] >= t["id"]) or any(g > t["id"] for g in rows_on[ident])
        if live or not fenced:
            # The delete failed, or commits after the snapshot.
            found["tombstone_unconfirmed"].append(sum(live))
            notes["tombstone_unconfirmed"]["evidence"]["live_version_below" if live else "above_floor"] += 1
            # Even an unconfirmed delete can add a marker on replay.
            if marker or versioning.get(ident[:2]) is None:
                continue
        elif not timed:
            # Minted above its clock, and its delete retired nothing: no row holds its time.
            found["tombstone_time_unproven"].append(0)
        covering[ident].append(t["id"])
    for ident in rows_on.keys() | covering.keys():
        gids = rows_on[ident]
        if versioning.get(ident[:2]) is None:
            # A replay deletes the key for any newer tombstone (no versions to keep).
            for gid in gids:
                if is_deletion(versions[gid][1]) and not any(t >= gid for t in covering[ident]):
                    found["recovery_missing.tombstone"].append(versions[gid][1]["size"])
        else:
            replay_versions([(gid, versions[gid][1], meta[gid]["deleted_by"]) for gid in gids],
                            covering[ident], found, notes)

    if "revocation" in records:
        check_revocations(actual, records, revoked, found, notes)
    if "plan" in records:
        check_plans(actual, records, found, notes)
    found["segment_without_head"] += records["headless_segments"]
    return found, notes, settled


def check_revocations(actual, records, revoked, found, notes):
    keys = {i[0] for i, _ in actual["key"]}
    grants = Counter(i[0] for i, _ in actual["grant"])
    times = {i[0]: a["at"] for i, a in actual["revocation"]}
    for r in records["revocation"].values():
        akid = r["access_key"]
        if r["recorded"] != akid:
            found["recovery_wrong_revocation"].append(0)
        elif akid in times and r["at"] != times[akid]:
            # A retry stores both at its own reading; two revokes that race can leave either reading in either.
            found["revocation_time_unproven"].append(0)
        elif akid in keys and akid not in revoked:
            # Failed, pending, or revoked after the snapshot: its grants are not confirmed.
            found["revocation_unconfirmed"].append(0)
            notes["revocation_unconfirmed"]["grants"]["count"] += grants[akid]
        elif akid not in keys and akid not in revoked:
            # A missing key proves it was absent, not that it was revoked by then.
            found["revocation_unproven"].append(0)
    recorded = {r["access_key"] for r in records["revocation"].values()}
    # Without its record a restore from an older export brings the key back.
    found["recovery_missing.revocation"] += [0 for i, _ in actual["revocation"] if i[0] not in recorded]


def check_plans(actual, records, found, notes):
    pieces = {i[2]: (i[0], a["plain_size"]) for i, a in actual["piece"]}
    plans = {i[0]: a for i, a in actual["plan"]}
    with_record = set()
    for r in records["plan"].values():
        piece, plan = r["piece"], plans.get(r["piece"])
        owner, size = pieces.get(piece, (None, None))
        with_record.add(piece)
        if r["extent_id"] != piece or named_owner(r["tenant"]) not in (None, owner or r["tenant"]):
            found["recovery_wrong_plan"].append(size)
        elif plan is None or plan["rev"] != r["rev"]:
            # Rewritten by a repost after the snapshot, or its rewrite is pending or lost.
            found["plan_unconfirmed"].append(size)
            notes["plan_unconfirmed"]["evidence"]["no_plan" if plan is None else "revision_differs"] += 1
        elif failed := plan_faults(plan, r):
            found["recovery_wrong_plan"].append(size)
            notes["recovery_wrong_plan"]["checks"].update(failed)
    for piece, plan in plans.items():
        if piece not in with_record:
            # Stored before any article is posted: until then it can still be pending.
            size = pieces.get(piece, (None, None))[1]
            if plan["posted"]:
                found["recovery_missing.plan"].append(size)
            else:
                found["plan_unconfirmed"].append(size)
                notes["plan_unconfirmed"]["evidence"]["record_pending"] += 1


def content_faults(extents, content):
    """The fields in which a record's extents differ from the snapshot's pieces; a piece
    the snapshot lacks is the placements' finding."""
    return [f for piece, want in extents.items() if piece in content
            for f, value in want.items() if content[piece][f] != value]


def plan_faults(plan, record):
    """The checks a plan record fails against the snapshot's plan of its piece: its articles,
    the seeded packed form and parity it carries, and its articles against that packed form."""
    return [name for name, ok in (
        ("articles", record["check"] == plan["check"]),
        ("packed", record["packed"] == plan["packed"]),
        ("parity", record["parity"] == plan["parity"]),
        ("own_packed", record["own"] in (None, record["check"])),
    ) if not ok]


def fact_bytes(kind, attrs):
    field = KINDS[kind][2]
    return attrs[field] if field else 0


def tally(sizes):
    known = [s for s in sizes if s is not None]
    out = {"count": len(sizes), "bytes": sum(known)}
    if len(known) < len(sizes):
        out["bytes_unknown"] = len(sizes) - len(known)
    return out


def is_deletion(version):
    return version["delete_marker"] or version["state"] == "deleted"


def was_marker(version, deleted_by=None):
    """A delete marker, or one whose flag its removal or a Suspended write cleared (versioning.rs
    DROP_NAMED_MARKER, DROP_NULL_MARKER, RETIRE_REPLACED_GENERATION). No other writer leaves a
    deleted row with a version stamp, nothing stored and no delete that retired it."""
    return version["delete_marker"] or (version["state"] == "deleted" and version["versioned"] != 0
                                        and version["size"] == version["pieces"] == 0 and not deleted_by)


def replayed(contents, tombstones):
    """(id, marker, null) a replay lists for a key, newest first, into the bucket set `Enabled`
    (README "Restores"): every generation record, then each tombstone above all it listed."""
    entries = [(gid, False, False) for gid in sorted(contents)]
    for t in sorted(tombstones):
        if not entries or t > entries[-1][0]:
            entries.append((t, True, False))
    return entries[::-1]


def replay_versions(rows, recorded, found, notes):
    """A key of a bucket with versioning against a replay of its stored records.
    `rows`: (id, version, deleted_by) of each generation of the key; `recorded`: its tombstones to replay."""
    contents = [gid for gid, a, by in rows if not was_marker(a, by)]
    sizes = {gid: a["size"] for gid, a, _ in rows}
    # Every entry the snapshot lists, newest first: removing each by its id in turn shows the next.
    listed = [(gid, a["delete_marker"], a["versioned"] != 1)
              for gid, a, _ in sorted(rows, key=lambda r: r[0], reverse=True) if a["state"] == "live" or a["delete_marker"]]

    replay = replayed(contents, recorded)
    before = sum(map(len, found.values()))
    deletes = defaultdict(list)
    removed = [gid for gid, a, by in rows if was_marker(a, by) and not a["delete_marker"]]
    for gid, a, by in rows:
        if is_deletion(a) and gid not in removed:
            # A removed marker's tombstone puts back only what the snapshot no longer lists.
            deletes[gid if was_marker(a, by) else by].append((gid, a))
    markers = {gid for gid, marker, _ in listed if marker}
    for t, rows_deleted in deletes.items():
        if t is None:
            missing = not any(r >= gid for r in recorded for gid, _ in rows_deleted)
        else:
            # Needed for a marker the snapshot lists, or when it changes a replay that already differs.
            missing = t not in recorded and (t in markers or replay != listed
                                             and replayed(contents, {*recorded, t}) != replay)
        if missing:
            found["recovery_missing.tombstone"] += [a["size"] for _, a in rows_deleted]
    shown = {gid for gid, _, _ in replay}
    for gid, marker, null in listed:
        if gid not in shown and marker and gid in recorded:
            # A replay applies no tombstone below a newer entry: removing that entry by its id
            # then reads what the marker hid, where the snapshot answers NoSuchKey.
            found["replay_differs"].append(sum(sizes[g] for g, m, _ in listed if g < gid and not m))
            notes["replay_differs"]["evidence"]["marker_dropped"] += 1
        elif gid in shown and null:
            # A null version or marker the replay lists under its own id.
            found["replay_differs"].append(sizes[gid])
            notes["replay_differs"]["evidence"]["null_version"] += 1
    entries = {gid for gid, _, _ in listed}
    for gid in removed:
        # No record holds a marker's removal. A replay of every record puts it back unless a newer
        # entry hides it, and a restore from a branch saved before the removal keeps it under any
        # later write: the same rows fit both histories.
        found["marker_removal_unrecorded"].append(sum(sizes[g] for g, m, _ in listed if g < gid and not m))
    for gid, marker, _ in replay:
        if marker and gid not in sizes:
            # The floor can cover a stored tombstone whose delete never committed.
            found["replay_differs"].append(0)
            notes["replay_differs"]["evidence"]["marker_added"] += 1
        elif gid not in entries and not marker:
            # Deleted for good, or replaced while `Suspended`: no record holds that either.
            found["replay_differs"].append(sizes[gid])
            notes["replay_differs"]["evidence"]["version_removed"] += 1
    if replay != listed and before == sum(map(len, found.values())):
        # A difference none of the above names: never confirmed.
        found["replay_differs"].append(None)
        notes["replay_differs"]["evidence"]["other"] += 1


def stored_under(places, records):
    """(key, id) of each listed generation record and tombstone whose bucket the snapshot holds."""
    stored = {((*places[r["bucket"]["id"]], r["ident"][2]), gid) for gid, r in records["generation"].items()
              if r["bucket"]["id"] in places}
    return stored | {((*places[t["bucket_id"]], t["key"]), t["id"]) for t in records["tombstone"].values()
                     if t["bucket_id"] in places and not t["held"]}


def inventory(facts):
    """Categories of one side, each as a list of byte sizes."""
    versions = [a for _, a in facts["version"]]
    pieces = [a for _, a in facts["piece"]]
    with_versions = {i[:2] for i, _ in facts["version"]}
    return {
        "accounts": [0] * len({i[0] for i, _ in facts["bucket"]}),
        "buckets": [0 for _ in facts["bucket"]],
        "empty_buckets": [0 for i, _ in facts["bucket"] if i not in with_versions],
        "buckets_with_wrapped_key": [0 for _, a in facts["bucket"] if a["wrapped_key"]],
        "access_keys": [0 for _ in facts["key"]],
        "grants": [0 for _ in facts["grant"]],
        "revoked_keys": [0 for _ in facts["revocation"]],
        "current_versions": [a["size"] for a in versions if a["current"] and not is_deletion(a)],
        "retained_versions": [a["size"] for a in versions if not a["current"] and a["state"] == "live"],
        "retired_versions": [a["size"] for a in versions if a["state"] == "superseded" and not is_deletion(a)],
        "deletion_records": [a["size"] for a in versions if is_deletion(a)],
        "placements": [a["size"] for _, a in facts["placement"]],
        "protected_pieces": [a["plain_size"] for a in pieces if a["protection"] in PROTECTED],
        "unprotected_pieces": [a["plain_size"] for a in pieces if a["protection"] == "released"],
        "deleted_pieces": [a["plain_size"] for a in pieces if a["protection"] == "deleted"],
        "pieces_with_article_plan": [a["plain_size"] for a in pieces if a["articles"] > 0],
        "pieces_with_wrapped_key": [a["plain_size"] for a in pieces if a["wrapped_key"]],
        "key_floors": [0 for _ in facts["floor"]],
        "unpublished_floors": [0 for _, a in facts["floor"] if a["unpublished"]],
    }


def integrity(facts, revoked, uploading, dropped):
    """Findings within one side: each is a list of byte sizes. `uploading`: the pieces the
    snapshot's open uploads hold; `dropped`: the finding of each part taken out of its upload."""
    found = defaultdict(list)
    pieces = {i[2]: a for i, a in facts["piece"]}
    homes = {i[2]: i[:2] for i, _ in facts["piece"]}
    versions = {i[3]: a for i, a in facts["version"]}
    version_homes = {i[3]: i[:2] for i, _ in facts["version"]}
    placed = defaultdict(list)
    for (version, _), a in facts["placement"]:
        if version not in versions or a["piece"] not in pieces:
            found["dangling_placement"].append(a["size"])
        elif homes[a["piece"]] != version_homes[version]:
            # A file key is bound to its bucket: such a version cannot be read.
            found["foreign_placement"].append(a["size"])
        placed[version].append(a)
    referenced = {p["piece"] for ps in placed.values() for p in ps} | uploading
    for piece, a in pieces.items():
        if piece not in referenced and a["protection"] != "deleted":
            found[dropped.get(piece, "orphaned_piece")].append(a["plain_size"])
    for version, a in versions.items():
        ps = placed[version]
        for piece, n in Counter(p["piece"] for p in ps).items():
            found["duplicate_placement"] += [pieces.get(piece, {}).get("plain_size", 0)] * (n - 1)
        if not is_deletion(a) and (
                len(ps) != a["pieces"] or sum(p["size"] for p in ps) != a["size"]):
            found["placement_mismatch"].append(a["size"])
    found["missing_wrapped_key"] += [0 for _, a in facts["bucket"] if not a["wrapped_key"]]
    found["missing_wrapped_key"] += [0 for _, a in facts["key"] if not a["wrapped_secret"]]
    found["missing_wrapped_key"] += [a["plain_size"] for a in pieces.values()
                                     if not a["wrapped_key"] and a["protection"] != "deleted"]
    found["revoked_access_restored"] += [0 for i, _ in facts["grant"] if i[0] in revoked]
    found["revoked_key_present"] += [0 for i, _ in facts["key"] if i[0] in revoked]
    return found


def outcome(name):
    base = name.split(".")[0]
    return "unknown" if base in UNKNOWN else "damaged" if base in DAMAGED else "wrong"


def compare(expected, actual, records, offsite=None):
    findings = {}

    def add(name, sizes, **extra):
        if sizes or extra:
            findings[name] = {**tally(sizes), **extra}

    for kind in KINDS:
        sides = []
        for facts, label in ((expected, "ledger"), (actual, "catalogue")):
            by_id = defaultdict(list)
            for ident, attrs in facts[kind]:
                by_id[ident].append(attrs)
            add(f"duplicate_in_{label}.{kind}",
                [fact_bytes(kind, a) for rows in by_id.values() for a in rows[1:]])
            sides.append(by_id)
        want, got = sides
        add(f"missing_from_catalogue.{kind}", [fact_bytes(kind, want[i][0]) for i in want.keys() - got.keys()])
        # Committed after the ledger was cut, or never confirmed: the snapshot cannot say which.
        add(f"missing_from_ledger.{kind}", [fact_bytes(kind, got[i][0]) for i in got.keys() - want.keys()])
        changed = {i: (want[i][0], got[i][0]) for i in want.keys() & got.keys() if want[i][0] != got[i][0]}
        if kind == "floor":
            # A floor only rises, to the id of a record about to be stored: one above the ledger's
            # is a write or delete the ledger has not confirmed, as a floor the ledger lacks is.
            raised = [i for i, (w, g) in changed.items() if g["floor"] > w["floor"]]
            if raised:
                places = {i[0]: (a["account"], a["bucket"]) for i, a in actual["bucket_ref"]}
                stored = stored_under(places, records)
                add("floor_above_ledger", [0 for _ in raised], evidence=dict(sorted(Counter(
                    "record_listed" if (i, changed[i][1]["floor"]) in stored else "no_record"
                    for i in raised).items())))
            changed = {i: c for i, c in changed.items() if i not in raised}
        changed = list(changed.values())
        if changed:
            fields = Counter(f for w, g in changed for f in w if w[f] != g[f])
            findings[f"changed.{kind}"] = {
                "count": len(changed), "expected_bytes": sum(fact_bytes(kind, w) for w, _ in changed),
                "actual_bytes": sum(fact_bytes(kind, g) for _, g in changed), "fields": dict(sorted(fields.items()))}
        if kind == "floor":
            # A floor below the confirmed one would let a deleted or replaced
            # record become current again on replay.
            add("stale_cutoff.floor", [0 for i in want if i not in got or got[i][0]["floor"] < want[i][0]["floor"]])
    revoked = {i[0] for i, _ in expected["revocation"]} | {i[0] for i, _ in actual["revocation"]}
    # Only an upload in the piece's own bucket holds it: one of another bucket cannot complete
    # with it, and such a reference is wrong whether or not anything else holds the piece.
    uploading = {i[0] for i, a in actual["open_upload"] if a["own"]}
    piece_sizes = {i[2]: a["plain_size"] for i, a in actual["piece"]}
    add("foreign_upload_piece.catalogue", [piece_sizes[i[0]] for i, a in actual["open_upload"] if not a["own"]])
    # uploads.rs gc_staged_parts: taking a part out of its upload (sent again, aborted, left out of
    # Complete) queues both rows. Its shred is queued, or ran and took the key: a closed row beside a
    # held key ran nothing. A marked key may still publish a record naming the part, and a piece a
    # version the ledger confirms places is a lost version, not a discarded part.
    confirmed = {a["piece"] for _, a in expected["placement"]}
    dropped = {piece: "discard_unproven" if a["marked"] else "discarded_piece"
               for (piece,), a in actual["cleanup"]
               if a["safety_queued"] and (a["shred_queued"] or a["shredded"]) and piece not in confirmed}
    checked = {label: integrity(facts, revoked, uploading, dropped)
               for facts, label in ((expected, "ledger"), (actual, "catalogue"))}
    for label, side in checked.items():
        for name, sizes in side.items():
            if name != "discarded_piece":
                add(f"{name}.{label}", sizes)
    found, notes, settled = recovery(actual, records, revoked)
    for label, side in checked.items():
        if side["discarded_piece"]:
            settled[f"discarded_piece.{label}"] += side["discarded_piece"]
    if offsite is not None:
        listed = listed_names(records)
        found["offsite_only"] += [None for _ in offsite - listed]
        # A name in both copies says nothing about either's contents.
        settled["offsite_names_also_listed"] += [None for _ in offsite & listed]
    for name, sizes in found.items():
        add(name, sizes, **{label: dict(sorted(c.items())) for label, c in notes[name].items()})
    # What the snapshot holds that needs a record of a kind the listing cannot show.
    needs = {"plan": [piece_sizes.get(i[0]) for i, _ in actual["plan"]],
             "revocation": [0 for _ in actual["revocation"]]}
    for kind in records["lacks"]:
        add(f"listing_lacks.{kind}", needs[kind], collect=COLLECT_AGAIN[kind])
    want_inv, got_inv = inventory(expected), inventory(actual)
    # Recovery evidence: what the confirmed facts need against what the listing holds.
    ledger_versions = [a for _, a in expected["version"]]
    generations = list(records["generation"].values())
    want_inv["generation_records"] = [a["size"] for a in ledger_versions if not was_marker(a)]
    got_inv["generation_records"] = [r["summary"]["size"] for r in generations]
    want_inv["records_with_wrapped_keys"] = want_inv["generation_records"]
    got_inv["records_with_wrapped_keys"] = [r["summary"]["size"] for r in generations if r["key_covered"]]
    want_inv["tombstone_records"] = [0 for a in ledger_versions if is_deletion(a)]
    got_inv["tombstone_records"] = [0 for t in records["tombstone"].values() if not t["held"]]
    want_inv["revocation_records"] = [0 for _ in expected["revocation"]]
    if "revocation" in records:
        got_inv["revocation_records"] = [0 for _ in records["revocation"]]
    want_inv["plan_records"] = [a["plain_size"] for _, a in expected["piece"] if a["articles"] > 0]
    if "plan" in records:
        got_inv["plan_records"] = [piece_sizes.get(r["piece"]) for r in records["plan"].values()]
    grouped = defaultdict(dict)
    for name, finding in sorted(findings.items()):
        grouped[outcome(name)][name] = finding
    result = next((o for o in ("wrong", "damaged", "unknown") if o in grouped), "confirmed")
    report = {
        "result": result,
        # null: the listing's format cannot show that kind.
        "inventory": {name: {"expected": tally(want_inv[name]),
                             "actual": tally(got_inv[name]) if name in got_inv else None} for name in want_inv},
        "settled": {name: tally(sizes) for name, sizes in sorted(settled.items())},
        "findings": dict(sorted(grouped.items())),
    }
    return {**report, **collect_again(records)}


def collect_again(records):
    """For a listing of an older format: the listing to collect and what this one lacks."""
    if not records["lacks"]:
        return {}
    return {"collect_again": {"listing": RECORDS_FORMAT, "missing": {k: COLLECT_AGAIN[k] for k in records["lacks"]}}}


EXIT = {"confirmed": 0, "unknown": 2, "wrong": 3, "damaged": 4}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pg-env", type=Path, required=True, help="0600 connection file with PGUSER=kofra_ro")
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--records", type=Path, required=True, help="listing of the opened recovery records")
    parser.add_argument("--offsite", type=Path, help="names the off-site copy holds")
    args = parser.parse_args()
    expected, cutoff = read_ledger(args.ledger)
    records, records_cutoff = read_records(args.records)
    offsite, offsite_cutoff = read_offsite(args.offsite) if args.offsite else (None, records_cutoff)
    # Records precede their commits: a listing cut before the ledger cannot vouch for it.
    require(min(records_cutoff, offsite_cutoff) >= cutoff,
            "a records listing is older than the ledger: recovery state unknown")
    actual = read_catalogue(args.pg_env)
    report = compare(expected, actual, records, offsite)
    print(json.dumps(report, sort_keys=True, indent=1))
    return EXIT[report["result"]]


if __name__ == "__main__":
    sys.exit(diagnostic_main(main))
