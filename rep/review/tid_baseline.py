"""Read-only, post hoc endpoint projections. No Android/device operations."""
import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

CAPTURE = Path(__file__).resolve().parents[1] / "pixel" / "capture"


def project(records, keep_tid):
    # One synchronous call row provides one TID. Copy it to both synthetic
    # endpoints; this is NOT an independent observation of a provider TID.
    starts, ends = [], []
    for rec in records:
        lane = rec["tid"] if keep_tid else "*"
        starts.append((int(rec["start_ns"]), lane))
        ends.append((int(rec["end_ns"]), lane))
    random.Random(25).shuffle(starts)
    random.Random(31).shuffle(ends)
    return starts, ends


def possible_first_ends(starts, ends):
    # Use only same-lane and forward-time edges. For each forced first edge
    # test whether an augmenting path matching covers the remaining starts.
    t0 = min(starts)
    def can_complete(e0):
        owner = {}
        def reserve(s, seen):
            for e in ends:
                if e == e0 or e in seen or e[1] != s[1] or e[0] <= s[0]:
                    continue
                seen.add(e)
                if e not in owner or reserve(owner[e], seen):
                    owner[e] = s
                    return True
            return False
        return all(reserve(s, set()) for s in starts if s != t0)
    return {e[0] for e in ends if e[1] == t0[1] and e[0] > t0[0] and can_complete(e)}


def replay():
    receipts = json.loads((CAPTURE / "receipts.json").read_text())
    bursts = defaultdict(list)
    for session in (1, 2, 3):
        p = CAPTURE / f"requests{session}.csv"
        assert hashlib.sha256(p.read_bytes()).hexdigest() == receipts["files"][p.name]
        with p.open(newline="") as stream:
            for r in csv.DictReader(stream):
                if r["phase"] == "R" and r["mode"] in {"serial", "barrier"}:
                    bursts[(session, r["cycle"])].append(r)
    assert len(bursts) == 360
    totals = defaultdict(Counter)
    for rows in bursts.values():
        mode, width = rows[0]["mode"], int(rows[0]["width"])
        assert len(rows) == width
        starts, ends = project(rows, True)
        assert len({x[0] for x in starts + ends}) == 2 * width
        times_only = possible_first_ends(*project(rows, False))
        with_tid = possible_first_ends(starts, ends)
        # Also reconstruct all calls by within-thread order, without pairing IDs.
        remaining = sorted(ends)
        inferred = {}
        for ts, tid in sorted(starts):
            e = next(e for e in remaining if e[1] == tid and e[0] > ts)
            inferred[ts] = e[0]
            remaining.remove(e)
        # Use tickets, original pairings and outcomes only for scoring.
        truth = {int(r["start_ns"]): int(r["end_ns"]) for r in rows}
        first = min(rows, key=lambda r: int(r["ticket"]))
        true_end = int(first["end_ns"])
        assert true_end in times_only and true_end in with_tid
        assert int(first["start_ns"]) == min(truth)
        stat = totals[mode, width]
        stat.update(groups=1, opens=width, first_end_wrong=int(min(ends)[0] != true_end),
                    time_forced=int(len(times_only) == 1), tid_forced=int(len(with_tid) == 1),
                    all_paired=sum(inferred[k] == v for k, v in truth.items()),
                    all_exceptions=int(all(r["outcome"] == "java.lang.SecurityException" for r in rows)))
    print("mode width groups opens first_end_wrong time_forced tid_forced all_paired all_exceptions")
    for key in sorted(totals):
        stat = totals[key]
        assert stat["groups"] == 60
        print(*key, *[stat[k] for k in ("groups", "opens", "first_end_wrong", "time_forced",
                                       "tid_forced", "all_paired", "all_exceptions")])


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    replay()
