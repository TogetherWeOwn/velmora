"""pg_inventory.py on ownership and integrity, on a migrated catalogue.

Each case has a control that must confirm and changes that must not: who
owns a record, whether each opened record holds the snapshot's content,
whether a revoked key stays revoked, and article plans the bridge itself
wrote. The owners here are synthetic: these cases prove how the tool
reads a mapping, never who owns anything in production. The database
cases run as in test_pg_inventory.py.
"""

import base64
import copy
import json
import unittest

import test_pg_inventory as inventory
from test_pg_inventory import (
    OPS,
    b64,
    insert,
    lit,
    scenario,
    segmented,
    segmented_scenario,
)

# Article plans as the bridge stores them: standalone_articles.rs
# `inventory_plan_fixture` regenerates them.
PLANS = json.loads((OPS / "testdata" / "plan_records.json").read_text())["plans"]


def load_tests(loader, tests, pattern):
    """Only the cases below, not the ones Integrity inherits."""
    return unittest.TestSuite(Integrity(name) for name in sorted(vars(Integrity)) if name.startswith("test_"))


def flip(text, at=-1):
    data = bytearray(base64.b64decode(text))
    data[at] ^= 1
    return b64(bytes(data))


def with_keys():
    """The scenario, and keys whose revocation the snapshot settles differently."""
    w = scenario()
    a, alpha = next(iter(w.roots)), w.handles["alpha"]
    present = w.access_key(a)
    w.grant(present, alpha, "ro")
    # Its record is stored first; the catalogue's revocation never ran.
    w.revocation_record(present, w.tick())
    # Made before the management plane: revoked, and no row says so.
    unmanaged = w.access_key(a, managed=False)
    w.revoke(unmanaged, managed=False)
    w.handles.update(present=present, unmanaged=unmanaged)
    return w


def bridge_plan(w, bucket, plan):
    """A held extent of `bucket` with the plan the bridge stored for it."""
    x, catalogue = plan["extent"], plan["catalogue"]
    owner, key, at = w.buckets[bucket][1], w.key("plan-" + plan["form"]), w.tick()
    gid = w.mint(bucket, key, at)
    e = {**w.extent(0, 0, x["plain_size"], at), "id": x["id"], "cipher_size": x["cipher_size"]}
    w.names.add(x["id"])
    w.sql.append(w.generation_row(bucket, key, gid, x["plain_size"], 1, at))
    w.place(bucket, gid, e)
    w.record(bucket, key, gid, x["plain_size"], at, [e])
    w.publish(bucket, key, gid, x["plain_size"], 1, at)
    raw = {k: catalogue[k] and base64.b64decode(catalogue[k]) for k in ("packed", "parity")}
    w.sql.append(f"UPDATE extents SET plan_rev = {x['plan_rev']}, article_count = {catalogue['article_count']}, "
                 f"plan = {lit(raw['packed'])}, parity = {lit(raw['parity'])} WHERE id = {lit(x['id'])};")
    for a in catalogue["articles"]:
        w.sql.append(insert("articles", extent_id=x["id"], **{k: a[k] for k in (
            "idx", "message_id", "newsgroup", "cipher_offset", "cipher_len", "yenc_name", "state")},
            headers=base64.b64decode(a["headers"]), payload_sha256=base64.b64decode(a["payload_sha256"])))
    w.facts[("piece", (owner, bucket, x["id"]))]["articles"] = len(catalogue["articles"])
    w.records[f"{w.roots[owner]}art/{x['id']}"] = copy.deepcopy(plan["record"])


def with_plans(*forms):
    def make():
        w = scenario()
        for plan in PLANS:
            if plan["form"] in forms:
                bridge_plan(w, w.handles["alpha"], plan)
        return w
    return make


class Integrity(inventory.Catalogue):
    maxDiff = None

    def verdict(self, change=None, segments=None):
        records = copy.deepcopy(self.world.records)
        if change:
            change(records)
        code, report = self.run_tool(records=self.world.record_lines(records, segments=segments))
        return code, report["result"], report["findings"]

    def assert_cases(self, cases):
        for case, (change, expected) in cases.items():
            with self.subTest(case):
                outcome = next(iter(expected), "confirmed")
                want = {"confirmed": 0, "unknown": 2, "wrong": 3}[outcome]
                self.assertEqual(self.verdict(change), (want, outcome, expected))

    def test_each_record_belongs_to_its_owner(self):
        alpha, beta = self.world.handles["alpha"], self.world.handles["beta"]
        _, (doc, _) = self.ids(alpha, "doc")
        _, (beta_doc,) = self.ids(beta, "doc")
        flat, other = self.world.roots.values()

        def moved(records):
            # Written while the bucket was the first account's; it belongs to the second now.
            record = records.pop(other + beta_doc)
            # Every record of a bucket shares one bucket dict: edit a copy.
            record["bucket"] = {**record["bucket"], "owner": next(iter(self.world.roots))}
            records[flat + beta_doc] = record

        def disagree(records):
            record = records[other + beta_doc]
            record["bucket"] = {**record["bucket"], "owner": next(iter(self.world.roots))}

        def foreign(records):
            records[flat + doc]["bucket"] = copy.deepcopy(records[other + beta_doc]["bucket"])

        def unmapped(records):
            # A bucket the snapshot does not hold: made after T, or lost.
            tid = self.world.generation_id(self.world.tick())
            records[f"{other}del/{tid}"] = dict(v=1, id=tid, bucket_id=self.world.name("b_"),
                                                key=self.world.key("late"), deleted_at=self.world.now)

        self.assert_cases({
            "one owner": (None, {}),
            "two candidate owners: the record's, and the snapshot's for the same bucket": (moved, {"unknown": {
                "owner_unconfirmed": {"count": 1, "bytes": 10, "evidence": {"record_names_another_owner": 1}}}}),
            "the record's own name and contents name two owners": (disagree, {"wrong": {
                "recovery_wrong_version": {"count": 1, "bytes": 10}}}),
            "a bucket of another account": (foreign, {"wrong": {
                "recovery_wrong_version": {"count": 1, "bytes": 10}}}),
            "a tombstone whose bucket nothing maps": (unmapped, {"unknown": {
                "tombstone_unconfirmed": {"count": 1, "bytes": 0, "evidence": {"bucket_absent": 1}}}}),
        })

    def test_each_opened_record_holds_the_snapshots_content(self):
        alpha, beta = self.world.handles["alpha"], self.world.handles["beta"]
        _, (doc, _) = self.ids(alpha, "doc")
        _, (split,) = self.ids(alpha, "split")
        _, (beta_doc,) = self.ids(beta, "doc")
        flat, other = self.world.roots.values()

        # A copy's record shares its source's extent dicts: edit copies.
        def changed(field):
            def change(records):
                extents = records[flat + split]["extents"]
                extents[1] = {**extents[1], field: flip(extents[1][field])}
            return change

        def other_content(records):
            # The same name and pieces, holding the other account's file of the same size.
            theirs = records[other + beta_doc]["extents"][0]
            extents = records[flat + doc]["extents"]
            extents[0] = {**theirs, "id": extents[0]["id"], "created_at": extents[0]["created_at"]}

        content = {"cipher_sha256": 1, "media_header": 1, "plain_md5": 1, "plain_sha256": 1, "wrapped_file_key": 1}
        self.assert_cases({
            # doc-copy's record names doc's pieces under another name: the same content, verified for each.
            "same content under another name": (None, {}),
            "same name, changed content": (changed("plain_sha256"), {"wrong": {
                "recovery_wrong_content": {"count": 1, "bytes": 15, "fields": {"plain_sha256": 1}}}}),
            "same name, another wrapped key": (changed("wrapped_file_key"), {"wrong": {
                "recovery_wrong_content": {"count": 1, "bytes": 15, "fields": {"wrapped_file_key": 1}}}}),
            "same name, another object's content": (other_content, {"wrong": {
                "recovery_wrong_content": {"count": 1, "bytes": 10, "fields": content}}}),
        })

    def test_each_opened_segment_holds_the_snapshots_content(self):
        self.load(segmented_scenario)
        size = segmented()[0]["record"]["generation"]["size"]
        segments = copy.deepcopy(self.world.segments)
        self.assertEqual(self.verdict(segments=segments), (0, "confirmed", {}))
        # The lister's opened record, beside sealed bytes that still match the head.
        extent = segments[segmented()[0]["segments"][1]["name"]]["record"]["extents"][0]
        extent["cipher_sha256"] = flip(extent["cipher_sha256"])
        self.assertEqual(self.verdict(segments=segments), (3, "wrong", {"wrong": {
            "recovery_wrong_content": {"count": 1, "bytes": size, "fields": {"cipher_sha256": 1}}}}))

    def test_revoked_access_never_counts_as_confirmed(self):
        self.load(with_keys)
        code, report = self.run_tool()
        # The scenario's managed key is absent with its row: settled. The others are not.
        self.assertEqual((code, report["result"], report["findings"]), (2, "unknown", {"unknown": {
            "revocation_unconfirmed": {"count": 1, "bytes": 0, "grants": {"count": 1}},
            "revocation_unproven": {"count": 1, "bytes": 0}}}))
        revoked = {"revoked_access_restored.catalogue": {"count": 1, "bytes": 0},
                   "revoked_key_present.catalogue": {"count": 1, "bytes": 0}}
        for case, sql in {
            "key revoked, its grant still present": lambda h, bucket: (
                f"INSERT INTO access_keys VALUES ({lit(h['revoked'])}, 'p', {lit(bytes(73))}, 1, 'active', 1);"
                f"INSERT INTO grants VALUES ({lit(h['revoked'])}, {lit(bucket)}, 'rw');"),
            "key present with a revocation row": lambda h, bucket: (
                f"UPDATE mgmt_keys SET revoked_at_ms = 1 WHERE access_key_id = {lit(h['present'])};"),
        }.items():
            with self.subTest(case):
                self.load(with_keys)
                h = self.world.handles
                self.owner_sql(sql(h, self.world.buckets[h["alpha"]][0]))
                code, report = self.run_tool()
                self.assertEqual((code, report["result"]), (3, "wrong"))
                for name, finding in revoked.items():
                    self.assertEqual(report["findings"]["wrong"][name], finding)

    def test_plans_the_bridge_wrote_and_altered_plans(self):
        sizes = {plan["form"]: plan["extent"]["plain_size"] for plan in PLANS}

        def name(form):
            extent = next(p["extent"]["id"] for p in PLANS if p["form"] == form)
            return next(n for n in self.world.records if n.endswith("art/" + extent))

        def article(form, field, change):
            def edit(records):
                a = records[name(form)]["articles"][1]
                a[field] = change(a[field])
            return edit

        def packed(field):
            # The last byte: past the check digest a seeded form carries at 25..40.
            def edit(records):
                records[name("seeded")][field] = flip(records[name("seeded")][field])
            return edit

        def wrong(form, **checks):
            return {"wrong": {"recovery_wrong_plan": {"count": 1, "bytes": sizes[form], "checks": checks}}}

        for form in ("rows", "seeded", "explicit"):
            self.load(with_plans(form))
            # The seeded record also carries the packed form its articles no longer match.
            own = {"own_packed": 1} if form == "seeded" else {}
            cases = {
                f"{form}: as the bridge wrote it": (None, {}),
                f"{form}: an article's newsgroup changed": (
                    article(form, "newsgroup", lambda v: v + ".other"), wrong(form, articles=1, **own)),
                f"{form}: an article's payload digest changed": (
                    article(form, "payload_sha256", flip), wrong(form, articles=1, **own)),
                f"{form}: an article's length changed": (
                    article(form, "cipher_len", lambda v: v - 1), wrong(form, articles=1, **own)),
            }
            if form == "seeded":
                cases.update({"seeded: its packed form changed": (packed("packed"), wrong("seeded", packed=1)),
                              "seeded: its parity addendum changed": (packed("parity"), wrong("seeded", parity=1))})
            self.assert_cases(cases)

        def under_another_name(records):
            # The seeded plan, claimed for the extent of the plan kept as rows.
            mine = records[name("rows")]
            records[name("rows")] = {**copy.deepcopy(records[name("seeded")]), "extent_id": mine["extent_id"]}

        self.load(with_plans("rows", "seeded"))
        # Its packed form also names the extent it was made for.
        self.assert_cases({"another extent's plan under this name": (under_another_name, wrong(
            "rows", articles=1, own_packed=1, packed=1, parity=1))})


if __name__ == "__main__":
    unittest.main()
