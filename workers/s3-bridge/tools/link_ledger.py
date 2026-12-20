#!/usr/bin/env python3
"""Compare a drill's private replay evidence with the independent ledger.

  link_ledger.py --work DIR --ledger FILE --records FILE

A local check, not a drill step. The evidence (`replay-evidence.jsonl`,
read by dr_drill.Evidence) links each piece the replay found missing to
the versions the restored catalogue says use it. The ledger
(pg_inventory's format, written by whatever confirmed the writes) says
which versions should. A clean link summary can still omit a version the
restored catalogue lost, so every answer is checked against the ledger.

A replay passes only when the drill recorded it finished (`state.json`
replay_exit 0) and the latest pass starts for this catalogue and ends
with exit 0 under the same pass number. Otherwise the result is unknown
(`drill_unfinished` or `replay_unfinished`). A clean final pass does
not establish that the earlier piece list survived. Check it against
the drill's saved link counts. Unverified totals are JSON null.

A listed generation absent from the ledger is `pending`. Its write may
have committed after the cutoff, still be in flight or have failed.
A record that disagrees with its path supplies no owner or pending link.
For an intact record, only links to pieces it names for its own account
can be pending. Other links to that generation are `unexpected_version`.

Each version a missing piece links to restores from its own record: one
the listing lacks is `record_missing`. One that omits the linked piece
or names another bucket, key or id is `record_mismatch`. A record of
another owner of the same bucket may predate a move or be wrong
(`owner_unconfirmed`, unknown). A record
whose name and contents name two accounts, or two ids, is `record_mismatch`,
committed or not. The bridge stores every account's records under one layout
(RECORD_LAYOUT: flat, or the default tenant's directory), so neither of
those names an account.

A piece's owner comes from the ledger and from the pending records that
name it. When they name two accounts the piece is `ambiguous_owner`:
unknown, whichever the records list first and whether or not the restore holds it. A link to an account none of
them names is `foreign_account`. A ledger that places a piece without
saying whose it is is refused.

A format-2 record whose segments fail its head is a `damaged_record`,
committed or not: the listing is damaged evidence. The pieces of a
damaged pending record are unknown, so a piece that only such a
record could explain is `unattributed_piece`, never `unknown_piece`.

A listing in the first format holds no plan or revocation records. It is
read, never passes, and the report names each kind it lacks
(`listing_lacks`) and what to collect again (`collect_again`).

The report holds counts only, among them the confirmed versions the
missing pieces link to (`affected`) and their bytes as the ledger records
them; a missing version counts once for each confirmed version that loses
the piece. Its result and exit are pg_inventory's: `confirmed` 0, `unknown` 2
when the evidence cannot settle an answer, `wrong` 3, `damaged` 4 when the
records listing is damaged, and 1 with `{"result": "refused"}` on input that
is incomplete, invalid or cannot be read. A wrong answer is reported over damage only when intact evidence
shows it.
"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ops"))
import dr_drill  # noqa: E402
import pg_inventory  # noqa: E402
from pg_catalog import Failure, require  # noqa: E402

# Any other finding leaves the answer unknown: pending, stale_mapping, unlinked, ambiguous,
# ambiguous_owner, owner_unconfirmed, malformed, truncated, drill_unfinished, replay_unfinished, listing_lacks.
WRONG = frozenset({"missing_version", "unexpected_version", "stale_state", "foreign_account",
                   "linked_twice", "unknown_piece", "record_missing", "record_mismatch"})
DAMAGED = frozenset({"damaged_record", "unattributed_piece"})


def matches_path(gid, record):
    return gid == record["ident"][3] and pg_inventory.named_owner(record["tenant"]) in (None, record["ident"][0])


def ledger_links(ledger, records):
    """Per piece, the versions the ledger confirms use it, the accounts that
    may own it (the ledger's, and those of the pending records that name
    it), what the intact pending records claim (generation, piece,
    account), and the damaged records: how many, and which pending ones."""
    versions = {i[3]: (a["state"], i[0]) for i, a in ledger["version"]}
    owners = defaultdict(set)
    for i, _ in ledger["piece"]:
        owners[i[2]].add(i[0])
    want = defaultdict(set)
    for (gid, _), a in ledger["placement"]:
        require(gid in versions, "ledger places a piece in a version it never confirmed")
        require(a["piece"] in owners, "ledger places a piece whose owner it never confirmed")
        want[a["piece"]].add((gid, *versions[gid]))
    claims, damaged, damaged_pending = set(), 0, set()
    for gid, record in records["generation"].items():
        damaged += bool(record["unreadable"])
        if gid not in versions and matches_path(gid, record):
            if record["unreadable"]:
                damaged_pending.add(gid)
                continue
            for e in record["summary"]["extents"]:
                claims.add((gid, e[1], record["ident"][0]))
                owners[e[1]].add(record["ident"][0])
    return want, owners, claims, damaged, damaged_pending


def record_faults(ledger, records, linked):
    """Check each version's expected pieces and identity, and every record's name against its contents."""
    idents = {i[3]: i for i, _ in ledger["version"]}
    generations = records["generation"]
    found = Counter()
    mismatched = {gid for gid, r in generations.items() if not matches_path(gid, r)}
    for gid, pieces in linked.items():
        record = generations.get(gid)
        if record is None:
            found["record_missing"] += 1
        elif record["unreadable"] or gid in mismatched:
            continue
        elif record["ident"][1:] != idents[gid][1:] or not pieces <= record["content"].keys():
            mismatched.add(gid)
        elif record["ident"][0] != idents[gid][0]:
            found["owner_unconfirmed"] += 1
    found["record_mismatch"] += len(mismatched)
    return found


def latest_pass(path, catalogue):
    """Return the latest pass's exit and link answer counts since its start.
    Without a matching start and finish for this catalogue the exit is None."""
    exit_code, answers, run = None, Counter(), None
    for line in path.read_bytes().split(b"\n"):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if "since_ms" in entry:
            exit_code, answers, run = None, Counter(), entry.get("pass")
            if (catalogue is None or entry.get("catalogue") != catalogue or type(entry["since_ms"]) is not int
                    or type(run) is not int or run < 1):
                run = None
        elif "exit" in entry:
            number = entry.get("pass")
            exit_code = entry["exit"] if type(number) is int and number == run else None
            run = None
        if entry.get("catalogue") == catalogue and "since_ms" not in entry:
            answers.update([*entry.get("linked", {}), *entry.get("unresolved", {})])
    return exit_code, answers


def piece_total(summary):
    """The drill counts each piece once across passes. Unlisted ids may repeat."""
    if not summary or "linked" not in summary or "unresolved" not in summary:
        return None
    counts = [summary["linked"], *summary["unresolved"].values()]
    return sum(counts) if all(type(n) is int and n >= 0 for n in counts) else None


def compare(work, ledger, records):
    """Counts of each finding over the pieces the evidence holds."""
    state = dr_drill.State(work)
    catalogue = dr_drill.catalogue_of(state)
    evidence = dr_drill.Evidence(work)
    want, owners, claims, damaged, damaged_pending = ledger_links(ledger, records)
    pending_pieces = {piece for _, piece, _ in claims}
    exit_code, answers = latest_pass(evidence.path, catalogue)
    sizes = {i[3]: a["size"] for i, a in ledger["version"]}
    found, affected = Counter(damaged_record=damaged), set()
    # Both must say the replay ran to its end clean: an int 0, not false, 0.0 or a cut-off pass.
    for name, code in (("drill_unfinished", state.data["facts"].get("replay_exit")), ("replay_unfinished", exit_code)):
        if type(code) is not int or code != 0:
            found[name] += 1
    if evidence.unlisted:
        found["truncated"] += evidence.unlisted
    for kind in records["lacks"]:
        found[f"listing_lacks.{kind}"] += 1
    # A damaged pending record may hold a piece no intact record names.
    unknown = "unattributed_piece" if damaged_pending else "unknown_piece"
    linked = 0
    expected = defaultdict(set)
    for piece, of in evidence.pieces.items():
        if of != catalogue:
            found["stale_mapping"] += 1
            continue
        for gid, _, _ in want.get(piece, ()):
            expected[gid].add(piece)
        if answers[piece] > 1:
            found["linked_twice"] += 1
        answer = evidence.links.get((catalogue, piece))
        if answer is None:
            found["unlinked"] += 1
        elif answer in ("ambiguous", "malformed"):
            found[answer] += 1
        elif answer == "absent":
            if len(owners.get(piece, ())) > 1:
                found["ambiguous_owner"] += 1
            if piece in pending_pieces and piece not in want:
                found["pending"] += 1
            elif want[piece]:
                found["missing_version"] += len({v[0] for v in want[piece]})
            else:
                found[unknown] += 1
        else:
            got = set() if answer == "no_version" else {tuple(v) for v in answer}
            if answer != "no_version" and len(got) != len(answer):
                found["linked_twice"] += 1
            linked += len(got)
            affected.update(v[0] for v in got if v[0] in sizes)
            owner = owners.get(piece)
            if not owner:
                found[unknown] += 1
            elif any(v[2] not in owner for v in got):
                found["foreign_account"] += 1
            elif len(owner) > 1:
                # A piece is one account's: the evidence names two, and cannot say which.
                found["ambiguous_owner"] += 1
            # A pending link stands only where its record names this piece for this account;
            # an unreadable record names nothing either way.
            held = {v for v in got - want[piece] if (v[0], piece, v[2]) in claims or v[0] in damaged_pending}
            extra = got - want[piece] - held
            lost = want[piece] - got
            restated = {v[0] for v in extra} & {v[0] for v in lost}
            if restated:
                found["stale_state"] += len(restated)
            found["unexpected_version"] += len({v[0] for v in extra} - restated)
            found["missing_version"] += len({v[0] for v in lost} - restated)
            if held:
                found["pending"] += 1
    found.update(record_faults(ledger, records, expected))
    # A clean last pass can survive the loss of the earlier pass that found the pieces.
    counted = piece_total(state.data["facts"].get("replay_links")) == len(evidence.pieces) + evidence.unlisted
    if not counted and not found["unlinked"]:
        found["incomplete_evidence"] += 1
    findings = {k: n for k, n in sorted(found.items()) if n}
    result = ("wrong" if findings.keys() & WRONG else "damaged" if findings.keys() & DAMAGED
              else "unknown" if findings else "confirmed")
    complete = counted and not findings.keys() & {"truncated", "drill_unfinished", "replay_unfinished"}
    linked_all = complete and not findings.keys() & {"unlinked", "stale_mapping", "ambiguous", "malformed"}
    return {"result": result, "pieces": len(evidence.pieces) if complete else None,
            "linked_versions": linked if linked_all else None, "findings": findings,
            "affected": {"versions": len(affected) if linked_all else None,
                         "bytes": sum(sizes[v] for v in affected) if linked_all else None},
            **pg_inventory.collect_again(records)}


def run(work, ledger_path, records_path):
    ledger, cutoff = pg_inventory.read_ledger(ledger_path)
    records, records_cutoff = pg_inventory.read_records(records_path)
    require(records_cutoff >= cutoff, "records listing is older than the ledger: recovery state unknown")
    require((Path(work) / "replay-evidence.jsonl").exists(), "no replay evidence in the work directory")
    return compare(work, ledger, records)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--records", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = run(args.work, args.ledger, args.records)
    except Failure as e:
        print(json.dumps({"result": "refused", "reason": str(e)}))
        return 1
    except (OSError, ValueError, dr_drill.DrillError):
        # Not the error's text: it can quote a private path or a line of the input.
        print(json.dumps({"result": "refused", "reason": "an input cannot be read or decoded"}))
        return 1
    except (TypeError, KeyError, AttributeError, IndexError):
        # JSON of another shape than the drill writes: its state or evidence is not this tool's input.
        print(json.dumps({"result": "refused", "reason": "an input does not have the shape the drill writes"}))
        return 1
    print(json.dumps(report, sort_keys=True))
    return pg_inventory.EXIT[report["result"]]


if __name__ == "__main__":
    sys.exit(main())
