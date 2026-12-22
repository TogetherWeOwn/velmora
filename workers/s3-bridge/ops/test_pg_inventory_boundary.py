"""pg_inventory.py on format-2 records the bridge's normal writer stored across the segment split.

recovery_segment_boundary.rs `boundary_records` writes them (12,287, 12,288
and 12,289 extents: the third segment one short, full, and one over) with
the catalogue they record, into a disposable directory named by
VELMORA_BOUNDARY_RECORDS; segment_boundary.sh generates, runs and removes it.
The ledger and the catalogue side come from the catalogue rows, not from the
records under test. The catalogue rows hold no extent digests, so the
snapshot's content of each piece is read from the records as the bridge
wrote them, before any test changes them. Without the directory these tests
are skipped.
"""

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

OPS = Path(__file__).resolve().parent
sys.path.insert(0, str(OPS))
import pg_inventory
from pg_catalog import Failure

RECORDS = os.environ.get("VELMORA_BOUNDARY_RECORDS")
SIZES = (12_287, 12_288, 12_289)


def facts_of(catalogue):
    """The ledger facts of one object, as both the ledger and the catalogue hold them."""
    b, v = catalogue["bucket"], catalogue["version"]
    owner, name = b["owner"], b["name"]
    facts = {kind: [] for kind in pg_inventory.KINDS}
    facts["bucket"].append(((owner, name), dict(versioning=None, wrapped_key=True, kek_version=b["kek_version"],
                                                disposable=b["disposable"], at=b["at"])))
    facts["version"].append(((owner, name, v["key"], v["id"]), dict(
        state="live", versioned=0, delete_marker=False, current=True, size=v["size"], etag=v["etag"],
        pieces=v["pieces"], at=v["at"])))
    for seq, piece, offset, size, cipher, at in catalogue["extents"]:
        facts["placement"].append(((v["id"], seq), dict(piece=piece, offset=offset, size=size)))
        facts["piece"].append(((owner, name, piece), dict(
            state="committed", protection="held", plain_size=size, cipher_size=cipher, articles=0,
            wrapped_key=True, at=at)))
    return facts


def listing(obj, segments):
    cutoff = obj["catalogue"]["version"]["at"]
    lines = [{"format": pg_inventory.RECORDS_FORMAT, "cutoff_ms": cutoff}, {"name": obj["name"], "record": obj["record"]}]
    lines += segments
    lines.append({"end": {"generation": 1, "tombstone": 0, "segment": len(segments), "plan": 0, "revocation": 0}})
    return [json.dumps(line) for line in lines]


def read(lines):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "records.jsonl"
        path.write_text("\n".join(lines) + "\n")
        return pg_inventory.read_records(path)


def flip(segment, at):
    sealed = bytearray(base64.b64decode(segment["sealed"]))
    sealed[at] ^= 1
    segment["sealed"] = base64.b64encode(bytes(sealed)).decode()


def cut(segment):
    segment["sealed"] = base64.b64encode(base64.b64decode(segment["sealed"])[:-1]).decode()


@unittest.skipUnless(RECORDS, "needs VELMORA_BOUNDARY_RECORDS; segment_boundary.sh generates it")
class Boundary(unittest.TestCase):
    def objects(self):
        for n in SIZES:
            obj = json.loads((Path(RECORDS) / f"{n}.json").read_text())
            self.assertEqual(obj["extents"], n)
            yield n, obj

    def report(self, obj, segments):
        facts = facts_of(obj["catalogue"])
        actual = copy.deepcopy(facts)
        b = obj["catalogue"]["bucket"]
        written, _ = read(listing(obj, obj["segments"]))
        content = written["generation"][obj["catalogue"]["version"]["id"]]["content"]
        v = obj["catalogue"]["version"]
        meta = {f: None if v[f] is None else hashlib.sha256(v[f].encode()).hexdigest() for f in pg_inventory.META_FIELDS}
        actual.update(bucket_ref=[((b["id"],), dict(account=b["owner"], bucket=b["name"], key=b["key"],
                                                    kek_version=b["kek_version"], disposable=b["disposable"],
                                                    at=b["at"]))],
                      generation_meta=[((v["id"],), dict(meta, retired_at=None, deleted_by=None))],
                      write_intent=[], plan=[], open_upload=[], cleanup=[], content=[((piece,), c) for piece, c in content.items()])
        records, _ = read(listing(obj, segments))
        report = pg_inventory.compare(facts, actual, records)
        self.assertNotIn("zq", json.dumps(report))
        return report

    def test_intact_records_restore_exact_counts_and_bytes(self):
        for n, obj in self.objects():
            with self.subTest(n):
                size = obj["catalogue"]["version"]["size"]
                counts = [len(s["record"]["extents"]) for s in obj["segments"]]
                self.assertEqual(counts, [4096] * (n // 4096) + ([n % 4096] if n % 4096 else []))
                print(f"\n{n} extents, {size} bytes: segments {counts}", file=sys.stderr)
                report = self.report(obj, obj["segments"])
                self.assertEqual((report["result"], report["findings"]), ("confirmed", {}))
                one = {"count": 1, "bytes": size}
                for name in ("generation_records", "records_with_wrapped_keys", "current_versions"):
                    self.assertEqual(report["inventory"][name], {"expected": one, "actual": one})
                pieces = {"count": n, "bytes": size}
                for name in ("placements", "protected_pieces"):
                    self.assertEqual(report["inventory"][name], {"expected": pieces, "actual": pieces})

    def test_refuses_faults_at_the_split(self):
        """Each fault is in the last segment or the one before it: the split. The object is then unreadable."""

        def last_two(change):
            def apply(s):
                change(s[-2], s[-1])
            return apply

        def reorder_segments(a, b):
            a["record"], b["record"] = b["record"], a["record"]
            a["sealed"], b["sealed"] = b["sealed"], a["sealed"]

        def reorder_extents(a, _):
            run = a["record"]["extents"]
            run[-1], run[-2] = run[-2], run[-1]

        def move_first_back(a, b):
            # The first extent after the split moved into the segment before it.
            a["record"]["extents"].append(b["record"]["extents"].pop(0))

        def drop_last_extent(a, _):
            a["record"]["extents"].pop()

        def resize_last_extent(a, _):
            a["record"]["extents"][-1]["plain_size"] += 1

        def cases(n):
            # Every segment holds a different plain size; at 12,288 the last two hold as many extents.
            swapped = {"digest": 2, "index": 2, "run": 2, "size": 2} | ({} if n % 4096 == 0 else {"count": 2})
            # At 12,289 the last segment is left empty, so no run of it can be wrong.
            moved = {"count": 2, "size": 2} | ({} if n % 4096 == 1 else {"run": 1})
            return {
                "missing segment after the split": (lambda s: s.pop(), {"missing": 1}),
                "segments reordered": (last_two(reorder_segments), swapped),
                "extents reordered before the split": (last_two(reorder_extents), {"run": 1}),
                "extent moved across the split": (last_two(move_first_back), moved),
                "segment truncated": (lambda s: cut(s[-1]), {"digest": 1}),
                "extent dropped before the split": (last_two(drop_last_extent), {"count": 1, "size": 1}),
                "sealed byte altered": (lambda s: flip(s[-2], 0), {"digest": 1}),
                "extent size altered": (last_two(resize_last_extent), {"size": 1}),
            }

        for n, obj in self.objects():
            for case, (change, checks) in cases(n).items():
                with self.subTest(n=n, case=case):
                    segments = copy.deepcopy(obj["segments"])
                    change(segments)
                    report = self.report(obj, segments)
                    size = obj["catalogue"]["version"]["size"]
                    self.assertEqual(report["result"], "damaged")
                    self.assertEqual(report["findings"], {"damaged": {
                        "recovery_unreadable": {"count": 1, "bytes": size, "checks": checks}}})

    def test_a_foreign_piece_at_the_split_is_stale(self):
        """A readable record naming another piece than the catalogue at the split is wrong."""
        for n, obj in self.objects():
            with self.subTest(n):
                segments = copy.deepcopy(obj["segments"])
                segments[-1]["record"]["extents"][-1]["id"] = "x_" + "f" * 26
                report = self.report(obj, segments)
                size = obj["catalogue"]["version"]["size"]
                self.assertEqual((report["result"], report["findings"]), ("wrong", {"wrong": {
                    "recovery_stale": {"count": 1, "bytes": size, "fields": {"extents": 1}}}}))

    def test_changed_content_at_the_split_is_wrong(self):
        """An opened extent whose digest is not the piece's, beside sealed bytes that still match the head."""
        for n, obj in self.objects():
            with self.subTest(n):
                segments = copy.deepcopy(obj["segments"])
                extent = segments[-1]["record"]["extents"][0]
                digest = bytearray(base64.b64decode(extent["plain_sha256"]))
                digest[0] ^= 1
                extent["plain_sha256"] = base64.b64encode(bytes(digest)).decode()
                report = self.report(obj, segments)
                size = obj["catalogue"]["version"]["size"]
                self.assertEqual((report["result"], report["findings"]), ("wrong", {"wrong": {
                    "recovery_wrong_content": {"count": 1, "bytes": size, "fields": {"plain_sha256": 1}}}}))

    def test_refuses_a_listing_cut_at_the_split(self):
        for n, obj in self.objects():
            lines = listing(obj, obj["segments"])
            with self.subTest(n), self.assertRaises(Failure):
                read(lines[:-2] + lines[-1:])
