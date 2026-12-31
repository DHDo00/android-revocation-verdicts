"""Offline checks of Sections 3.1 and 3.2, including equal timestamps."""
from collections import Counter
from itertools import combinations, combinations_with_replacement, permutations, product
from math import comb
from certify import decide, support


def oracle(starts, reports, coarse):
    """Enumerate injective assignments, allowing any tied minimum as probe."""
    candidates = set()
    probes = [i for i,t in enumerate(starts) if t == starts[0]]
    for assignment in permutations(range(len(starts)), len(reports)):
        feasible = all((starts[i] <= t if coarse else starts[i] < t)
                       for i,t in zip(assignment,reports))
        if feasible:
            for probe in probes:
                candidates.add(assignment.index(probe) if probe in assignment else -1)
    return candidates


def timestamp_checks():
    # All ordered multisets from four ticks. Test partial exports as well as
    # oversized/infeasible ones. -1 means no observed report for the probe.
    counts = Counter()
    ticks = range(4)
    for w in range(1,5):
        for starts in combinations_with_replacement(ticks,w):
            for q in range(w+2):
                for ends in combinations_with_replacement(ticks,q):
                    for coarse in (False,True):
                        st = [2*x for x in starts]
                        en = [2*x+int(coarse) for x in ends]
                        possible = oracle(starts,ends,coarse)
                        pred = support(st,en)
                        counts['inputs'] += 1
                        if not possible:
                            assert pred is None
                            continue
                        h, absence = pred
                        assert possible == set(range(h)) | ({-1} if absence else set())
                        assert h == q or absence or ends[h-1] < ends[h]
                        for labs in product('DR',repeat=q):
                            what = {labs[i] if i >= 0 else 'missing' for i in possible}
                            expected = next(iter(what)) if len(what)==1 else 'unknown'
                            assert decide(pred,labs) == expected
                            counts['labels'] += 1
                        for k in range(q+1):
                            for dropped in combinations(range(q),k):
                                keep = [j for j in range(q) if j not in dropped]
                                after = support(st,[en[j] for j in keep])
                                lost = absence or bool(dropped and dropped[0]<h)
                                assert after == ((len(keep),True) if lost else (h,False))
                                counts['deletions'] += 1
    print('Multiset clocks, strict and coarse:',dict(counts))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Assertions required')
    timestamp_checks()
