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
import secrets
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
    # The plan's articles, whether stored as rows or packed.
    w.facts[("piece", (owner, bucket, x["id"]))]["articles"] = catalogue["article_count"]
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

    def assert_worlds(self, cases):
        """Each case its own catalogue and listing: (scenario builder, findings)."""
        for case, (make, expected) in cases.items():
            with self.subTest(case):
                self.load(make)
                outcome = next(iter(expected), "confirmed")
                self.assertEqual(self.verdict(), ({"confirmed": 0, "unknown": 2, "wrong": 3}[outcome], outcome, expected))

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

        def shared_directory(records):
            # RECORD_LAYOUT tenant: every account's records in the default tenant's directory.
            for name in [n for n in records if n.startswith(flat) and not n.startswith(("m/x/", "m/rk/"))]:
                records[f"m/x/t_0000000000000000/{name[len(flat):]}"] = records.pop(name)

        def unmapped(records):
            # A bucket the snapshot does not hold: made after T, or lost.
            tid = self.world.generation_id(self.world.tick())
            records[f"{other}del/{tid}"] = dict(v=1, id=tid, bucket_id=self.world.name("b_"),
                                                key=self.world.key("late"), deleted_at=self.world.now)

        self.assert_cases({
            "one owner": (None, {}),
            "the first account's records under the bridge's tenant layout": (shared_directory, {}),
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

    def test_each_record_holds_the_snapshots_bucket_and_metadata(self):
        """One change to the records per case; the catalogue and ledger as written."""
        w = self.world
        alpha, beta = w.handles["alpha"], w.handles["beta"]
        _, (split,) = self.ids(alpha, "split")
        _, (beta_doc,) = self.ids(beta, "doc")
        flat, other = w.roots.values()
        idle = next(n for n, (_, owner, _) in w.buckets.items() if owner == w.buckets[alpha][1] and n != alpha)

        # Every record of a bucket shares one bucket dict: edit copies.
        def bucket(name, **change):
            def edit(records):
                r = records[name]
                r["bucket"] = {**r["bucket"], **{k: v(r["bucket"][k]) if callable(v) else v
                                                 for k, v in change.items()}}
            return edit

        def every_bucket_key(records):
            key = b64(secrets.token_bytes(73))
            for r in records.values():
                if isinstance(r.get("bucket"), dict):
                    r["bucket"] = {**r["bucket"], "bdk_wrapped": key}

        def generation(**change):
            def edit(records):
                records[flat + split]["generation"].update(change)
            return edit

        def revoked_at(change):
            def edit(records):
                r = records[f"m/rk/{w.handles['revoked']}"]
                r["revoked_at"] = change(r["revoked_at"])
            return edit

        def deleted_at(key, change):
            def edit(records):
                r = next(r for n, r in records.items() if "/del/" in n and r["key"] == w.key(key))
                r["deleted_at"] = change(r["deleted_at"])
            return edit

        def second_tombstone(delta):
            # Below the floor the first one left, in the same millisecond; no row links it.
            def edit(records):
                first = next(r for n, r in records.items() if "/del/" in n and r["key"] == w.key("tmp"))
                tid = w.generation_id(first["deleted_at"])
                records[f"{other}del/{tid}"] = {**first, "id": tid, "deleted_at": first["deleted_at"] + delta}
            return edit

        def held_tombstone(own, void):
            # The one `tmp` was deleted under, or one of a delete that was refused.
            def edit(records):
                name, first = next((n, r) for n, r in records.items() if "/del/" in n and r["key"] == w.key("tmp"))
                tid = first["id"] if own else w.generation_id(first["deleted_at"])
                records[name if own else f"{other}del/{tid}"] = {
                    **first, "v": 2, "id": tid, "generation": w.generation_id(1), "void": void}
            return edit

        def wrong(name, size, **fields):
            return {"wrong": {name: {"count": 1, "bytes": size, "fields": fields}}}

        def tombstone(deleted):
            return {"wrong": {"recovery_missing.tombstone": {"count": 1, "bytes": deleted},
                              "recovery_wrong_tombstone": {"count": 1, "bytes": 0, "fields": {"deleted_at": 1}}}}

        self.assert_cases({
            "control: the records as written": (None, {}),
            "R1 one record's bucket key is another wrapped key": (
                bucket(other + beta_doc, bdk_wrapped=flip), wrong("recovery_wrong_bucket", 10, key=1)),
            "R2 every record's bucket key is one other wrapped key": (every_bucket_key, {"wrong": {
                "recovery_wrong_bucket": {"count": 11, "bytes": 78, "fields": {"key": 11}}}}),
            "R3 the bucket key's version": (
                bucket(other + beta_doc, kek_version=2), wrong("recovery_wrong_bucket", 10, kek_version=1)),
            "R4 another bucket of the same owner": (
                bucket(flat + split, id=w.buckets[idle][0]), wrong("recovery_wrong_bucket", 15, id=1)),
            "R5 a bucket of the other account": (
                bucket(flat + split, id=w.buckets[beta][0]), wrong("recovery_wrong_bucket", 15, id=1)),
            "R6 a bucket nothing holds": (
                bucket(flat + split, id=w.name("b_")), wrong("recovery_wrong_bucket", 15, id=1)),
            "R7 disposable": (bucket(flat + split, disposable=True), wrong("recovery_wrong_bucket", 15, disposable=1)),
            "the bucket's creation time": (
                bucket(flat + split, created_at=lambda t: t + 1), wrong("recovery_wrong_bucket", 15, at=1)),
            "R8 content headers": (generation(content_json='{"content-type":"text/other"}'),
                                   wrong("recovery_stale", 15, content_json=1)),
            "R9 user metadata": (generation(user_meta_json='{"x":"changed"}'),
                                 wrong("recovery_stale", 15, user_meta_json=1)),
            "R10 checksum": (generation(checksum_json='{"sha256":"AAAA"}'),
                             wrong("recovery_stale", 15, checksum_json=1)),
            # A retry stores both at its own time. Two revokes that race can leave either time in
            # either place: nothing settles which.
            "R11 a revocation recorded before the catalogue's": (revoked_at(lambda t: t - 1), {"unknown": {
                "revocation_time_unproven": {"count": 1, "bytes": 0}}}),
            "a revocation recorded after the catalogue's": (revoked_at(lambda t: t + 1), {"unknown": {
                "revocation_time_unproven": {"count": 1, "bytes": 0}}}),
            # Its deletion then has no tombstone a restore can trust.
            "R12 a delete marker's tombstone at another time": (
                deleted_at("gone", lambda t: t - 1), tombstone(0)),
            "R12 a tombstone later than the delete it made": (deleted_at("tmp", lambda t: t + 1), tombstone(8)),
            "R12 a tombstone earlier than the delete it made": (deleted_at("tmp", lambda t: t - 1), tombstone(8)),
            # Its id is minted at or above its clock reading.
            "R12 a tombstone later than its own id": (second_tombstone(1), wrong("recovery_wrong_tombstone", 0,
                                                                                deleted_at=1)),
            # A delete that found nothing left, stored in the millisecond its id was minted.
            "a second tombstone of a key, at its id's time": (second_tombstone(0), {}),
            # Minted above its clock, and its delete found nothing: no row says when it was stored.
            "a second tombstone of a key, earlier than its id": (second_tombstone(-1), {"unknown": {
                "tombstone_time_unproven": {"count": 1, "bytes": 0}}}),
            "a refused delete left a held tombstone": (held_tombstone(False, False), {}),
            "a refused delete left a void tombstone": (held_tombstone(False, True), {}),
            # A rebuild brings that object back.
            "a delete whose tombstone is only held": (held_tombstone(True, False), {"wrong": {
                "recovery_missing.tombstone": {"count": 1, "bytes": 8}}}),
        })

    def test_each_tombstone_names_the_key_its_delete_made(self):
        """A tombstone's marker or retired generation is on its own key, and the marker is one."""

        def deleted_twice():
            # Each deleted key deleted again: a second tombstone covers the unversioned key whatever
            # the first names, while each marker the snapshot lists needs its own. And a later
            # fenced key on each side for the first to name instead.
            w = scenario()
            alpha, beta = w.handles["alpha"], w.handles["beta"]
            # World.delete inserts the floor; the bridge raises one already there.
            w.sql.append(f"DELETE FROM key_floors WHERE bucket_id = {lit(w.buckets[alpha][0])} "
                         f"AND key = {lit(w.key('gone'))};")
            w.delete(alpha, "gone")
            w.put(beta, "tmp", [2])
            w.delete(beta, "tmp")
            for bucket in (alpha, beta):
                w.put(bucket, "later", [1])
                w.delete(bucket, "later")
            return w

        def renamed(key, to):
            # The first tombstone of `key` names another key of its bucket.
            def make():
                w = deleted_twice()
                first = min((r for r in w.records.values() if r.get("key") == w.key(key) and "deleted_at" in r),
                            key=lambda r: r["id"])
                first["key"] = w.key(to)
                return w
            return make

        def on_a_live_version():
            # A tombstone record with the id and time of the key's current version, not of a marker.
            w = deleted_twice()
            alpha = w.handles["alpha"]
            gid = w.current[(alpha, w.key("doc"))]
            at = next(r for r in w.records.values() if r.get("generation", {}).get("id") == gid)["generation"]["created_at"]
            w.tombstone(alpha, w.key("doc"), gid, at)
            return w

        def undeleted(rewrite=False, stored=True):
            # versioning.rs delete_version of the marker: DROP_NAMED_MARKER clears only its flag (the
            # row stays 'deleted') and REPOINT makes the retained version current. A later PUT
            # publishes above the marker and clears the floor.
            def make():
                w = scenario()
                alpha = w.handles["alpha"]
                key, owner = w.key("gone"), w.buckets[alpha][1]
                versions = {i[3]: a for (kind, i), a in w.facts.items() if kind == "version" and i[2] == key}
                marker = next(g for g, a in versions.items() if a["delete_marker"])
                kept = next(g for g, a in versions.items() if a["state"] == "live")
                w.sql += [f"UPDATE generations SET delete_marker = 0 WHERE id = {lit(marker)};",
                          f"INSERT INTO objects (bucket_id, key, generation_id) VALUES "
                          f"({lit(w.buckets[alpha][0])}, {lit(key)}, {lit(kept)});"]
                versions[marker]["delete_marker"], versions[kept]["current"] = False, True
                w.current[(alpha, key)] = kept
                if rewrite:
                    w.put(alpha, "gone", [2])
                    del w.facts[("floor", (owner, alpha, key))]
                if not stored:
                    del w.records[next(n for n in w.records if n.endswith("del/" + marker))]
                return w
            return make

        wrong_key = {"wrong": {"recovery_wrong_tombstone": {"count": 1, "bytes": 0, "fields": {"key": 1}}}}
        removal = {"marker_removal_unrecorded": {"count": 1, "bytes": 4}}
        self.assert_worlds({
            "control: each key deleted twice, the records as written": (deleted_twice, {}),
            "a delete marker's tombstone names another key": (renamed("gone", "later"), {"wrong": {
                **wrong_key["wrong"], "recovery_missing.tombstone": {"count": 1, "bytes": 0}}}),
            "a retiring delete's tombstone names another key": (renamed("tmp", "later"), wrong_key),
            "a tombstone with the id of a live version": (on_a_live_version, {"wrong": {
                "recovery_wrong_tombstone": {"count": 1, "bytes": 0, "fields": {"marker": 1}}}}),
            # No record holds the removal: a replay puts the marker back over the retained version.
            "a removed marker over the version it restored": (undeleted(), {"unknown": removal}),
            # A restore from a branch saved before the removal keeps the marker under the later write.
            "a removed marker under a later write": (undeleted(rewrite=True), {"unknown": removal}),
            "a removed marker under a later write, without its tombstone": (
                undeleted(rewrite=True, stored=False), {"unknown": removal}),
        })

    def test_each_tombstone_a_replay_needs(self):
        """A replay publishes every version of a key, then each tombstone above all it listed.
        Removing each entry by its id in turn shows the next, so the replay must list what the
        snapshot does, markers under a newer version too. A missing tombstone of a listed marker,
        or one that changes a replay that already differs, is wrong; a replay of every record
        that still differs from the snapshot, or a removed marker a restore can keep, is unknown."""

        def history(steps, lose=()):
            # One key of the Enabled bucket. `rm:` deletes a version or marker by its id;
            # `null:` stamps it as written while Suspended.
            def make():
                w = scenario()
                alpha = w.handles["alpha"]
                bucket_id, owner, _ = w.buckets[alpha]
                key, names = w.key("hist"), {}

                def fact(gid):
                    return w.facts[("version", (owner, alpha, key, gid))]

                def name(prefix):
                    gid = max(i[3] for (kind, i), _ in w.facts.items() if kind == "version" and i[:3] == (owner, alpha, key))
                    names[f"{prefix}{sum(n[0] == prefix for n in names) + 1}"] = gid

                for step in steps.split():
                    if step == "put":
                        w.put(alpha, "hist", [4])
                        w.facts.pop(("floor", (owner, alpha, key)), None)
                        name("v")
                    elif step == "del":
                        # World.delete inserts the floor; the bridge raises one already there.
                        w.sql.append(f"DELETE FROM key_floors WHERE bucket_id = {lit(bucket_id)} AND key = {lit(key)};")
                        w.delete(alpha, "hist")
                        name("T")
                    elif step.startswith("null:"):
                        w.sql.append(f"UPDATE generations SET versioned = 2 WHERE id = {lit(names[step[5:]])};")
                        fact(names[step[5:]])["versioned"] = 2
                    else:
                        gid, at = names[step[3:]], w.tick()
                        if fact(gid)["delete_marker"]:
                            w.sql.append(f"UPDATE generations SET delete_marker = 0 WHERE id = {lit(gid)};")
                            fact(gid)["delete_marker"] = False
                        else:
                            w.sql.append(f"UPDATE generations SET state = 'superseded', retired_at = {at} "
                                         f"WHERE id = {lit(gid)};")
                            fact(gid)["state"] = "superseded"
                            w.retired[gid] = (at, None)
                        listed = [i[3] for (kind, i), a in w.facts.items() if kind == "version"
                                  and i[:3] == (owner, alpha, key) and (a["state"] == "live" or a["delete_marker"])]
                        top = max(listed, default=None)
                        for g in names.values():
                            fact(g)["current"] = False
                        w.sql.append(f"DELETE FROM objects WHERE bucket_id = {lit(bucket_id)} AND key = {lit(key)};")
                        w.current.pop((alpha, key), None)
                        if top and not fact(top)["delete_marker"]:
                            w.sql.append(insert("objects", bucket_id=bucket_id, key=key, generation_id=top))
                            fact(top)["current"], w.current[(alpha, key)] = True, top
                for label in lose:
                    del w.records[next(n for n in w.records if n.endswith("del/" + names[label]))]
                return w
            return make

        lost = {"recovery_missing.tombstone": {"count": 1, "bytes": 0}}

        def differs(count, size, **evidence):
            return {"replay_differs": {"count": count, "bytes": size, "evidence": evidence}}

        def removal(size):
            return {"marker_removal_unrecorded": {"count": 1, "bytes": size}}

        self.assert_worlds({
            "control: put del del": (history("put del del"), {}),
            "put del del without the first tombstone": (history("put del del", ["T1"]), {"wrong": lost}),
            "put del del del without the middle tombstone": (history("put del del del", ["T2"]), {"wrong": lost}),
            "put del del without the last tombstone": (history("put del del", ["T2"]), {"wrong": lost}),
            # A marker under a newer version: removing the versions above it by their ids answers
            # NoSuchKey, where the replay, which drops it, reads the version below.
            "put del put": (history("put del put"), {"unknown": differs(1, 4, marker_dropped=1)}),
            "put del put without the first tombstone": (history("put del put", ["T1"]), {"wrong": lost}),
            "put del put del": (history("put del put del"), {"unknown": differs(1, 4, marker_dropped=1)}),
            "put del put del without the first tombstone": (history("put del put del", ["T1"]), {"wrong": lost}),
            "put del put del without the last tombstone": (history("put del put del", ["T2"]), {
                "wrong": lost, "unknown": differs(1, 4, marker_dropped=1)}),
            "put del del put": (history("put del del put"), {"unknown": differs(2, 8, marker_dropped=2)}),
            "put del put del put": (history("put del put del put"), {"unknown": differs(2, 12, marker_dropped=2)}),
            "put del put del put without the first tombstone": (history("put del put del put", ["T1"]), {
                "wrong": lost, "unknown": differs(1, 8, marker_dropped=1)}),
            # The newer marker removed: the replay puts it back, and still drops the older one.
            "put del put del rm:T2": (history("put del put del rm:T2"), {"unknown": {
                **removal(8), **differs(1, 4, marker_dropped=1)}}),
            # Mixed: the first marker written while Suspended.
            "put del(Suspended) del": (history("put del null:T1 del"), {"unknown": differs(1, 0, null_version=1)}),
            "put del(Suspended) del without the first tombstone": (history("put del null:T1 del", ["T1"]), {
                "wrong": lost}),
            "put del(Suspended) put del": (history("put del null:T1 put del"), {
                "unknown": differs(1, 4, marker_dropped=1)}),
            "put null-version": (history("put null:v1"), {"unknown": differs(1, 4, null_version=1)}),
            # A removed marker: a replay of every record puts it back unless a newer entry hides it,
            # and a restore from a branch saved before the removal keeps it under any later write.
            "put del rm:T1": (history("put del rm:T1"), {"unknown": removal(4)}),
            "put del rm:T1 without the removed marker's tombstone": (history("put del rm:T1", ["T1"]), {
                "unknown": removal(4)}),
            "put del rm:T1 del": (history("put del rm:T1 del"), {"unknown": removal(4)}),
            "put del rm:T1 del without the removed marker's tombstone": (history("put del rm:T1 del", ["T1"]), {
                "unknown": removal(4)}),
            "put del rm:T1 put": (history("put del rm:T1 put"), {"unknown": removal(4)}),
            "put del rm:T1 put without the removed marker's tombstone": (history("put del rm:T1 put", ["T1"]), {
                "unknown": removal(4)}),
            "put del rm:T1 put del": (history("put del rm:T1 put del"), {"unknown": removal(4)}),
            "put del rm:T1 put del without the removed marker's tombstone": (
                history("put del rm:T1 put del", ["T1"]), {"unknown": removal(4)}),
            "put del rm:T1 put del without the last tombstone": (history("put del rm:T1 put del", ["T2"]), {
                "wrong": lost, "unknown": removal(4)}),
            "put put del rm:T1 put": (history("put put del rm:T1 put"), {"unknown": removal(8)}),
            "put del(Suspended) rm:T1 put": (history("put del null:T1 rm:T1 put"), {"unknown": removal(4)}),
            # Its tombstone puts back only what the snapshot no longer lists, so its loss proves none.
            "put del rm:T1 rm:v1 without the removed marker's tombstone": (
                history("put del rm:T1 rm:v1", ["T1"]), {"unknown": {
                    **removal(0), **differs(1, 4, version_removed=1)}}),
            # A version deleted for good comes back with its record.
            "put put rm:v2": (history("put put rm:v2"), {"unknown": differs(1, 4, version_removed=1)}),
            "put put rm:v1": (history("put put rm:v1"), {"unknown": differs(1, 4, version_removed=1)}),
            "put del rm:T1 put rm:v2": (history("put del rm:T1 put rm:v2"), {
                "unknown": {**removal(4), **differs(1, 4, version_removed=1)}}),
            "put del put rm:v2 del": (history("put del put rm:v2 del"), {
                "unknown": differs(2, 8, marker_dropped=1, version_removed=1)}),
            "put del put rm:v2 del without the first tombstone": (history("put del put rm:v2 del", ["T1"]), {
                "wrong": lost, "unknown": differs(1, 4, version_removed=1)}),
        })

    def test_each_key_and_bucket_change_in_the_catalogue(self):
        """One change to the catalogue per case; the ledger and records as written."""
        # alpha's versions with a generation record: both docs, empty, split, doc-copy and gone.
        alpha_records = dict(count=6, bytes=10 + 10 + 0 + 15 + 10 + 4)

        def bucket(field, n=6):
            return {"recovery_wrong_bucket": {**alpha_records, "fields": {field: n}}}

        def changed(kind, **fields):
            return {f"changed.{kind}": {"count": max(fields.values()), "expected_bytes": 0, "actual_bytes": 0,
                                        "fields": fields}}

        def alpha(w):
            return lit(w.buckets[w.handles["alpha"]][0])

        cases = {
            "C1 the bucket key is another wrapped key": (
                lambda w: f"UPDATE buckets SET bdk_wrapped = {lit(secrets.token_bytes(73))} WHERE id = {alpha(w)}",
                {"wrong": bucket("key")}),
            "C2 the bucket key's version": (
                lambda w: f"UPDATE buckets SET kek_version = 2 WHERE id = {alpha(w)}",
                {"wrong": {**bucket("kek_version"), **changed("bucket", kek_version=1)}}),
            "C3 a key moved to the other account, its grants left behind": (
                lambda w: f"UPDATE access_keys SET principal = {lit(w.buckets[w.handles['beta']][1])} "
                          f"WHERE access_key_id IN (SELECT access_key_id FROM grants WHERE bucket_id = {alpha(w)})",
                {"wrong": {"missing_from_catalogue.key": {"count": 1, "bytes": 0}},
                 "unknown": {"missing_from_ledger.key": {"count": 1, "bytes": 0}}}),
            "C4 an object's headers and metadata": (
                lambda w: "UPDATE generations SET content_json = '{\"a\":1}', user_meta_json = '{\"b\":1}' "
                          f"WHERE id = {lit(self.ids(w.handles['alpha'], 'split')[1][0])}",
                {"wrong": {"recovery_stale": {"count": 1, "bytes": 15,
                                              "fields": {"content_json": 1, "user_meta_json": 1}}}}),
            "C5 the bucket made disposable": (
                lambda w: f"UPDATE buckets SET disposable = 1 WHERE id = {alpha(w)}",
                {"wrong": {**bucket("disposable"), **changed("bucket", disposable=1)}}),
            # Committed after the ledger was cut, or never confirmed: the snapshot cannot say which.
            "C6 a key no ledger confirmed": (
                lambda w: insert("access_keys", access_key_id=w.name("AKVL"), principal=w.buckets[w.handles["alpha"]][1],
                                 secret_wrapped=inventory.wrap(40), kek_version=1, status="active", created_at=1),
                {"unknown": {"missing_from_ledger.key": {"count": 1, "bytes": 0}}}),
            "C7 every key's wrapped secret emptied": (
                lambda w: "UPDATE access_keys SET secret_wrapped = ''",
                {"wrong": {**changed("key", wrapped_secret=2),
                           "missing_wrapped_key.catalogue": {"count": 2, "bytes": 0}}}),
        }
        for case, (sql, expected) in cases.items():
            with self.subTest(case):
                self.load()
                # Exactly the rows the case names.
                self.assertRegex(self.owner_sql(f"{sql(self.world).rstrip(';')} RETURNING 1"), r"\A(1\n)+\Z")
                code, report = self.run_tool()
                outcome = next(iter(expected))
                self.assertEqual((code, report["result"], report["findings"]),
                                 ({"unknown": 2, "wrong": 3}[outcome], outcome, expected))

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
                    self.assertEqual(report["findings"]["wrong"].get(name), finding)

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

    def test_packed_plans_count_their_articles_and_need_posting_evidence(self):
        self.load(with_plans("rows", "seeded", "explicit"))
        code, report = self.run_tool()
        self.assertEqual((code, report["result"]), (0, "confirmed"))
        for name in ("pieces_with_article_plan", "plan_records"):
            self.assertEqual(report["inventory"][name]["expected"], report["inventory"][name]["actual"], name)
        extent = {p["form"]: p["extent"] for p in PLANS}

        def unrecorded(form):
            def change(records):
                del records[next(n for n in records if n.endswith("art/" + extent[form]["id"]))]
            return change

        def found(outcome, name, form, **notes):
            return {outcome: {name: {"count": 1, "bytes": extent[form]["plain_size"], **notes}}}
        # plan.rs stores the plan, then its record, then posts: until posted_at, a record can still come.
        self.assert_cases({
            f"{form}: stored, not posted, its record not yet written": (
                unrecorded(form), found("unknown", "plan_unconfirmed", form, evidence={"record_pending": 1}))
            for form in ("seeded", "explicit")})
        self.owner_sql(f"UPDATE extents SET posted_at = {self.world.now} WHERE id = {lit(extent['seeded']['id'])};")
        self.assert_cases({
            "control: seeded, posted, its record kept": (None, {}),
            "seeded: posted, its record absent": (unrecorded("seeded"), found("wrong", "recovery_missing.plan", "seeded")),
            "rows: its articles posted, its record absent": (unrecorded("rows"), found("wrong", "recovery_missing.plan", "rows")),
        })

    def test_an_unpublished_floor_needs_its_own_record(self):
        """objects.rs raise_floor: a write raises its key's floor to its own id before it stores
        that record, and a later delete keeps the flag. A record below the floor is not its record."""
        def racing(later, stored):
            def make():
                w = scenario()
                alpha = w.handles["alpha"]
                w.attempt(alpha, "racing", 4)
                gid = later(w, alpha)
                if not stored:
                    del w.records[next(n for n in w.records if n.endswith(gid))]
                return w
            return make

        def save(w, bucket):
            return w.attempt(bucket, "racing", 9)

        def delete(w, bucket):
            return w.delete_attempt(bucket, "racing")
        floor = {"missing_from_ledger.floor": {"count": 1, "bytes": 0}}
        gap = {"floor_without_record": {"count": 1, "bytes": 0, "bytes_unknown": 1}}

        def unpublished(count, size, **evidence):
            return {"unpublished_record": {"count": count, "bytes": size, "evidence": evidence}}

        def deleted_again():
            w = scenario()
            w.delete_attempt(w.handles["alpha"], "gone")
            return w

        def above_current():
            w = scenario()
            alpha = w.handles["alpha"]
            w.put(alpha, "live", [2])
            w.delete_attempt(alpha, "live")
            return w

        def below_marker():
            w = scenario()
            key = w.key("gone")
            marker = next(r for r in w.records.values() if "deleted_at" in r and r["key"] == key)
            at = marker["deleted_at"] - 1
            w.tombstone(w.handles["alpha"], key, w.generation_id(at), at)
            return w

        def below_newer():
            w = scenario()
            alpha = w.handles["alpha"]
            w.delete_attempt(alpha, "later")
            w.put(alpha, "later", [2])
            return w

        added = {"replay_differs": {"count": 1, "bytes": 0, "evidence": {"marker_added": 1}}}
        self.assert_worlds({
            "an unconfirmed delete above the current version": (above_current, {"unknown": {
                **floor, **added, "tombstone_unconfirmed": {"count": 1, "bytes": 2,
                                                           "evidence": {"live_version_below": 1}}}}),
            "an extra marker below a confirmed marker": (below_marker, {"unknown": added}),
            "control: a later version stops the marker": (below_newer, {}),
            "control: a later save stored its record": (racing(save, True), {"unknown": {
                **floor, **unpublished(2, 13, floor_above=1, unpublished_floor=1)}}),
            "a later save raised the floor and stopped before its record": (racing(save, False), {"unknown": {
                **floor, **gap, **unpublished(1, 4, floor_above=1)}}),
            "a delete stored its tombstone on a key with no rows": (racing(delete, True), {"unknown": {
                **floor, **added, **unpublished(1, 4, floor_above=1)}}),
            "a later delete raised the floor and stopped before its tombstone": (racing(delete, False), {"unknown": {
                **floor, **gap, **unpublished(1, 4, floor_above=1)}}),
            # Over the floor the ledger confirmed: a delete in flight, refused, or one another delete
            # beat to it (delete.rs commit_delete). A delete that finds nothing stores nothing.
            "a later delete stored its tombstone above a confirmed floor": (deleted_again, {"unknown": {
                **added, "floor_above_ledger": {"count": 1, "bytes": 0, "evidence": {"record_listed": 1}}}}),
        })

    def test_parts_of_an_open_upload_are_no_orphans(self):
        """uploads.rs: a part is staged extents of the upload's own bucket, which no version places
        until Complete. Its first piece is in upload_parts, each further one in upload_part_extents."""
        def upload(state="open", confirmed=True, homes=("alpha", "alpha"), at="alpha", shared_with=None):
            """`homes`: the bucket of each piece; `shared_with`: a second open upload, in that bucket,
            whose part is the first piece."""
            def make():
                w = scenario()
                buckets = {**w.handles, "idle": next(b for b, (_, owner, _) in w.buckets.items()
                                                     if owner == w.buckets[w.handles["alpha"]][1]
                                                     and b != w.handles["alpha"])}
                t = w.tick()

                def open_upload(home):
                    upload_id = w.name("u_")
                    w.sql.append(insert("uploads", id=upload_id, bucket_id=w.buckets[buckets[home]][0],
                                        key=w.key("multipart"), content_json="{}", user_meta_json="{}",
                                        state=state, initiated_at=t))
                    return upload_id

                upload_id, pieces = open_upload(at), []
                for home in homes:
                    bucket = buckets[home]
                    bucket_id, owner, _ = w.buckets[bucket]
                    e = w.extent(0, 0, 5, t)
                    w.sql.append(insert("extents", id=e["id"], bucket_id=bucket_id, state="staged", plain_size=5,
                                        cipher_size=e["cipher_size"], key_mode=1, safety_state="held",
                                        hot_safety_bytes=e["cipher_size"], created_at=t,
                                        **{f: base64.b64decode(e[f]) for f in inventory.pg_inventory.CONTENT_FIELDS}))
                    if confirmed:
                        w.confirm("piece", (owner, bucket, e["id"]), state="staged", protection="held", plain_size=5,
                                  cipher_size=e["cipher_size"], articles=0, wrapped_key=True, at=t)
                    pieces.append(e["id"])
                # One part of both pieces, numbered as part_statements numbers them.
                w.sql += [insert("upload_parts", upload_id=upload_id, part_number=1, extent_id=pieces[0],
                                 size=5 * len(pieces), etag="e1", uploaded_at=t),
                          *(insert("upload_part_extents", upload_id=upload_id, part_number=1, piece=n, extent_id=x)
                            for n, x in enumerate(pieces[1:], 1))]
                if shared_with:
                    w.sql.append(insert("upload_parts", upload_id=open_upload(shared_with), part_number=1,
                                        extent_id=pieces[0], size=5, etag="e1", uploaded_at=t))
                return w
            return make

        def foreign(n):
            # Nothing of its own bucket holds such a piece: it is orphaned on both sides too.
            return {"wrong": {**{f"orphaned_piece.{side}": {"count": n, "bytes": 5 * n}
                                 for side in ("catalogue", "ledger")},
                              "foreign_upload_piece.catalogue": {"count": n, "bytes": 5 * n}}}
        self.assert_worlds({
            "control: an open upload whose parts the ledger confirms": (upload(), {}),
            "an open upload whose parts the ledger has not confirmed": (upload(confirmed=False), {
                "unknown": {"missing_from_ledger.piece": {"count": 2, "bytes": 10}}}),
            "an aborted upload's parts, without the cleanup an abort queues": (upload("aborted"), {
                "wrong": {f"orphaned_piece.{side}": {"count": 2, "bytes": 10} for side in ("catalogue", "ledger")}}),
            "its first piece in another account's bucket": (upload(homes=("beta", "alpha")), foreign(1)),
            "a further piece in another account's bucket": (upload(homes=("alpha", "beta")), foreign(1)),
            "the upload moved to another account's bucket": (upload(at="beta"), foreign(2)),
            "a further piece in another bucket of the same account": (upload(homes=("alpha", "idle")), foreign(1)),
            "a piece its own upload holds, named by another account's upload too": (
                upload(shared_with="beta"), {"wrong": {"foreign_upload_piece.catalogue": {"count": 1, "bytes": 5}}}),
        })


    def test_each_key_holds_the_wrap_its_writer_makes(self):
        """crypto.rs wrap_secret: 0x01, a 24-byte nonce, the secret, a 16-byte tag. admin.rs mint_key
        wraps a 40-byte secret, and a scoped key's limits after it (mgmt keys.rs); an older key's secret
        is 1 to 1024 bytes. crypto.rs bind_prefixes puts a key's path limits before its wrap. The tool
        sees only that shape, never whether the wrap opens."""
        def key(prefix, wrapped):
            def make():
                w = scenario()
                w.access_key(w.buckets[w.handles["alpha"]][1], prefix=prefix, wrapped=wrapped)
                return w
            return make
        wrap, limits = inventory.wrap, b'\x02{"b_1":"reports/"}'
        bad = {"wrong": {"changed.key": {"count": 1, "expected_bytes": 0, "actual_bytes": 0,
                                         "fields": {"wrapped_secret": 1}},
                         "missing_wrapped_key.catalogue": {"count": 1, "bytes": 0}}}
        self.assert_worlds({
            "control: a key the admin or management plane minted": (key("AKVL", wrap(40)), {}),
            "an internal key": (key("AIVL", wrap(40)), {}),
            "an app password": (key("APVL", wrap(40)), {}),
            "a scoped key with its limits": (key("ASVL", wrap(40 + 107)), {}),
            "a scoped key at the most a secret holds": (key("ASVL", wrap(1024)), {}),
            "a minted key with path limits": (key("AKVL", limits + b"\0" + wrap(40)), {}),
            "a scoped key with path limits": (key("ASVL", limits + b"\0" + wrap(40 + 107)), {}),
            "an older key of one byte": (key("AKID", wrap(1)), {}),
            "an older key of 1024 bytes": (key("AKID", wrap(1024)), {}),
            "a minted key of 73 bytes, the size of a wrapped file key": (key("AKVL", wrap(32)), bad),
            "a minted key one byte longer": (key("AKVL", wrap(41)), bad),
            "a scoped key without its limits": (key("ASVL", wrap(40)), bad),
            "a scoped key over the most a secret holds": (key("ASVL", wrap(1025)), bad),
            "an older key with no secret": (key("AKID", wrap(0)), bad),
            "an older key over the most a secret holds": (key("AKID", wrap(1025)), bad),
            "a minted key of another wrap version": (key("AKVL", b"\x02" + wrap(40)[1:]), bad),
            "path limits before a wrap one byte longer": (key("AKVL", limits + b"\0" + wrap(41)), bad),
            "path limits that never end": (key("AKVL", limits), bad),
            "path limits without a wrap": (key("AKVL", limits + b"\0"), bad),
            "an empty secret": (key("AKVL", b""), bad),
        })

    def test_parts_taken_out_of_their_upload(self):
        """uploads.rs gc_staged_parts: a part sent again, an abort, and a Complete that leaves a part out
        each queue delete_safety and shred_key for its pieces in the batch that takes them out; an abort
        also drops the rows of further pieces. Only that cleanup accounts for a piece no version or open
        upload holds, and only while no key of its upload carries an unpublished mark: neither its age
        nor its staged state does. gc.rs closes a shred_key row in the batch that nulls the key, so a
        closed row beside a key still held ran no shred."""
        def dropped(again=False, cleanup=("delete_safety", "shred_key"), done=(), closed=(), shredded=False,
                    deleted=False, marked=False, shared=None, ledger_places=False):
            def make():
                w = scenario()
                alpha = w.handles["alpha"]
                bucket_id, owner, _ = w.buckets[alpha]
                t = w.tick()

                def upload(handle, state):
                    upload_id = w.name("u_")
                    w.sql.append(insert("uploads", id=upload_id, bucket_id=w.buckets[handle][0], key=w.key("multipart"),
                                        content_json="{}", user_meta_json="{}", state=state, initiated_at=t))
                    return upload_id

                def piece():
                    e = w.extent(0, 0, 5, t)
                    content = {f: base64.b64decode(e[f]) for f in inventory.pg_inventory.CONTENT_FIELDS}
                    if shredded:
                        content["wrapped_file_key"] = None
                    protection = "deleted" if deleted else "held"
                    w.sql.append(insert("extents", id=e["id"], bucket_id=bucket_id, state="staged", plain_size=5,
                                        cipher_size=e["cipher_size"], key_mode=1, safety_state=protection,
                                        hot_safety_bytes=0 if deleted else e["cipher_size"], created_at=t, **content))
                    w.confirm("piece", (owner, alpha, e["id"]), state="staged", protection=protection, plain_size=5,
                              cipher_size=e["cipher_size"], articles=0, wrapped_key=not shredded, at=t)
                    return e["id"]

                def part(upload_id, first, *further):
                    w.sql.append(insert("upload_parts", upload_id=upload_id, part_number=1, extent_id=first,
                                        size=5 * (1 + len(further)), etag="e1", uploaded_at=t))
                    w.sql.extend(insert("upload_part_extents", upload_id=upload_id, part_number=1, piece=n, extent_id=x)
                                 for n, x in enumerate(further, 1))

                first, further = piece(), piece()
                if again:
                    # The part sent again names new pieces: no row names the first ones any more.
                    part(upload(alpha, "open"), piece(), piece())
                else:
                    # The abort keeps the part's row and drops the row of its further piece.
                    part(upload(alpha, "aborted"), first)
                for x in (first, further):
                    w.sql.extend(insert("gc", extent_id=x, action=a, due_at=t, done_at=t if a in done else None)
                                 for a in cleanup)
                    # Rows of an earlier cleanup, closed before these were queued.
                    w.sql.extend(insert("gc", extent_id=x, action=a, due_at=t, done_at=t) for a in closed)
                if marked:
                    w.raise_floor(alpha, w.key("multipart"), f"g_{t:013x}{'0' * 16}", True)
                    w.confirm("floor", (owner, alpha, w.key("multipart")), floor=f"g_{t:013x}{'0' * 16}",
                              unpublished=True)
                if shared:
                    # Another open upload, in `shared`'s bucket, names the first piece, or the further one.
                    handle, which = shared
                    other = upload(w.handles[handle], "open")
                    if which == "first":
                        part(other, first)
                    else:
                        part(other, piece(), further)
                if ledger_places:
                    # A version the ledger confirms places the first piece; the catalogue lost it.
                    gid = w.generation_id(t)
                    w.confirm("version", (owner, alpha, w.key("multipart"), gid), state="current", versioned=0,
                              delete_marker=False, current=True, size=5, etag="e", pieces=1, at=t)
                    w.confirm("placement", (gid, 0), piece=first, offset=0, size=5)
                return w
            return make

        def pieces(n):
            return {"count": n, "bytes": 5 * n}

        def orphaned(n, ledger=None):
            return {"orphaned_piece.catalogue": pieces(n), "orphaned_piece.ledger": pieces(n if ledger is None else ledger)}

        def settled(n):
            return {"discarded_piece.catalogue": pieces(n), "discarded_piece.ledger": pieces(n)}

        def no_key(n):
            return {"missing_wrapped_key.catalogue": pieces(n), "missing_wrapped_key.ledger": pieces(n)}

        # The mark is the floor raised before a record is stored; that record is not in the listing.
        unproven = {"unknown": {"discard_unproven.catalogue": pieces(2), "discard_unproven.ledger": pieces(2),
                                "floor_without_record": {"count": 1, "bytes": 0, "bytes_unknown": 1}}}

        cases = {
            "control: an aborted upload's first and further piece, with the cleanup it queued": (
                dropped(), {}, settled(2)),
            "a part sent again: its first and further piece": (dropped(again=True), {}, settled(2)),
            "no cleanup: an old staged piece is still an orphan": (dropped(cleanup=()), {"wrong": orphaned(2)}, {}),
            "only delete_safety": (dropped(cleanup=("delete_safety",)), {"wrong": orphaned(2)}, {}),
            "only shred_key": (dropped(cleanup=("shred_key",)), {"wrong": orphaned(2)}, {}),
            "delete_safety marked done, the safety copy still held": (
                dropped(done=("delete_safety",)), {"wrong": orphaned(2)}, {}),
            "shred_key closed, the key still held, the safety copy pending: no shred ran": (
                dropped(done=("shred_key",)), {"wrong": orphaned(2)}, {}),
            "an earlier shred_key closed, the safety copy pending alone": (
                dropped(cleanup=("delete_safety",), closed=("shred_key",)), {"wrong": orphaned(2)}, {}),
            "an earlier cleanup closed, both rows queued again": (
                dropped(closed=("delete_safety", "shred_key")), {}, settled(2)),
            # The file check stays strict: a piece without its key is wrong, discarded or not.
            "shred_key ran and took the key, the safety copy pending": (
                dropped(done=("shred_key",), shredded=True), {"wrong": no_key(2)}, settled(2)),
            "the key gone, its shred still queued": (dropped(shredded=True), {"wrong": no_key(2)}, settled(2)),
            "the cleanup finished: the safety copy deleted, the key shredded": (
                dropped(done=("delete_safety", "shred_key"), shredded=True, deleted=True), {}, {}),
            "the cleanup of a cached copy": (dropped(cleanup=("delete_cache",)), {"wrong": orphaned(2)}, {}),
            "a key of the upload carries an unpublished mark": (dropped(marked=True), unproven, {}),
            "a part sent again, a key of its bucket marked": (dropped(again=True, marked=True), unproven, {}),
            # A lost version, not a discard: its piece stays an orphan in the catalogue.
            "a version the ledger confirms places the first piece": (dropped(ledger_places=True), {"wrong": {
                "missing_from_catalogue.version": pieces(1), "missing_from_catalogue.placement": pieces(1),
                "orphaned_piece.catalogue": pieces(1)}}, {k: pieces(1) for k in settled(1)}),
            "the first piece held by an open upload of its bucket": (
                dropped(shared=("alpha", "first")), {}, {k: pieces(1) for k in settled(1)}),
            "the further piece held by an open upload of its bucket": (
                dropped(shared=("alpha", "further")), {}, {k: pieces(1) for k in settled(1)}),
            "the first piece named by an open upload of another account": (
                dropped(shared=("beta", "first")), {"wrong": {"foreign_upload_piece.catalogue": pieces(1)}}, settled(2)),
        }
        for case, (make, expected, discarded) in cases.items():
            with self.subTest(case):
                self.load(make)
                code, report = self.run_tool(records=self.world.record_lines(self.world.records))
                outcome = next(iter(expected), "confirmed")
                self.assertEqual((code, report["result"], report["findings"]),
                                 ({"confirmed": 0, "unknown": 2, "wrong": 3}[outcome], outcome, expected))
                self.assertEqual({k: v for k, v in report["settled"].items() if k.startswith("discarded_piece")},
                                 discarded)

    def test_cleanup_rows_of_placed_pieces(self):
        """Rows a version's pieces carry are no discard and no shred. versioning.rs retire_gc queues
        delete_cache, delete_safety and shred_key for a retired version's pieces; replay.rs
        CLOSE_REPLAY_GC closes the open rows of each piece it publishes again, unrun."""
        retirement = ("delete_cache", "delete_safety", "shred_key")

        def placed(handle, replaced, rows):
            def make():
                w = scenario()
                bucket = w.handles[handle]
                gid = w.put(bucket, "placed", [5])
                if replaced:
                    w.put(bucket, "placed", [6])
                t = w.tick()
                w.sql.extend(f"INSERT INTO gc(extent_id, action, due_at, done_at) SELECT id, {lit(a)}, {t}, "
                             f"{t if done else 'NULL'} FROM extents WHERE generation_id = {lit(gid)};"
                             for a, done in rows)
                return w
            return make

        cases = {
            "a version a replay published again, its retirement's rows closed unrun": (
                "alpha", False, [(a, True) for a in retirement]),
            "a version replaced in a bucket without versioning, its retirement's rows pending": (
                "beta", True, [(a, False) for a in retirement]),
            "the same, after a replay closed an earlier retirement's rows": (
                "beta", True, [(a, done) for a in retirement for done in (True, False)]),
        }
        for case, (handle, replaced, rows) in cases.items():
            with self.subTest(case):
                self.load(placed(handle, replaced, rows))
                code, report = self.run_tool(records=self.world.record_lines(self.world.records))
                self.assertEqual((code, report["result"], report["findings"]), (0, "confirmed", {}))
                self.assertEqual({k for k in report["settled"] if k.startswith("discarded_piece")}, set())


if __name__ == "__main__":
    unittest.main()
