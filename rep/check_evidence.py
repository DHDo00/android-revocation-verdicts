"""Independent checks of native projections and synchronous deletions."""
import csv
import hashlib
import io
from pathlib import Path
from collections import Counter, defaultdict
from itertools import product



def verdict(starts, events):
    # The archive's theorem on application timestamps. Be explicit about input.
    assert len(starts) == len(set(starts)) and starts
    assert len(events) <= len(starts)
    assert all(starts[i] < t for i, (t, _) in enumerate(events))
    for j, (t, _) in enumerate(events, 1):
        if j == len(starts) or t <= starts[j]:
            labs = {y for _, y in events[:j]}
            return labs.pop() if len(labs) == 1 else 'unknown'
    return 'unknown' if events else 'missing'


def simpler(width, events, second=None):
    # Assumes valid groups and trustworthy width. No other starts, labels or IDs.
    if len(events) == width and len({y for _, y in events}) == 1:
        return events[0][1]
    if second is not None and events and events[0][0] < second:
        return events[0][1]
    return 'unknown' if events else 'missing'


def compare(counts, width, starts, events, truth):
    base = simpler(width, events)
    short = simpler(width, events, starts[1])
    full = verdict(starts, events)
    assert full in ('unknown', 'missing', truth)
    assert base in ('unknown', short) and short in ('unknown', full)
    counts.update(total=1, width=int(base in ('D', 'R')),
                  second=int(short in ('D', 'R')), full=int(full in ('D', 'R')),
                  extra=int(full != short),
                  partial=int(full in ('D', 'R') and len(events) < width))
    return full


def replay(site, rows, read):
    # The planned width comes from controller checks, not the surviving log.
    totals = defaultdict(Counter)
    tails = {(int(r['session']), int(r['drop'])): r
             for r in rows('data/eager_tails.csv') if r['site'] == site}
    assert len(tails) == 8061
    for s in (1, 2, 3):
        folder = f'paired/evidence/{site}/'
        widths = {int(r['cycle']): int(r['width']) for r in rows(folder + f'checks{s}.csv')
                  if r['phase'] == 'end'}
        truth = {int(r['cycle']): r['outcome'] for r in rows(folder + f'requests{s}.csv')
                 if r['id'] == '1'}
        assert set(widths) == set(truth) == set(range(1, 145))
        events = defaultdict(list)
        line_no = 0
        for line in read(folder + f'logcat{s}.txt').splitlines():
            if line.startswith('--------- beginning of '):
                continue
            _, g, stream, stamp, y, _ = line.split('SEC27Probe: ')[1].split('|')
            line_no += 1
            events[int(g)].append((line_no, stream, int(stamp), y))
        assert line_no == 2688
        for g, records in events.items():
            w = widths[g]
            assert Counter(c for _, c, _, _ in records) == {c:w for c in 'SEAB'}
            a, b = records[0][0], records[-1][0]
            assert b-a+1 == 4*w
            st = sorted(t for _, c, t, _ in records if c == 'S')
            for c in 'EAB':
                results = sorted((t, y) for _, k, t, y in records if k == c)
                compare(totals[c], w, st, results, truth[g])
                for j in range(w):
                    compare(totals[c+'-one'], w, st, results[:j]+results[j+1:], truth[g])
            # Group of the last discarded event, including cuts between groups.
            for cut in range(a, min(b+1, line_no)):
                keep = [(c,t,y) for pos,c,t,y in records if pos > cut]
                left = sum(c == 'S' for c,_,_ in keep)
                eager = sorted((t,y) for c,t,y in keep if c == 'A')
                full = compare(totals['tail'], w, st, eager, truth[g])
                baseline = eager[0][1] if eager else 'missing'
                false_pass = truth[g] == 'R' and baseline == 'D'
                ref = tails.pop((s,cut))
                assert (g,w,left,len(eager)) == tuple(int(ref[k]) for k in
                          ('group','width','starts_in_tail','eager_left'))
                assert (truth[g],baseline,full,int(false_pass)) == (
                    ref['truth'],ref['earliest'],ref['prefix_with_full_starts'],int(ref['false_pass']))
                assert left < w and (not false_pass or full == 'unknown')
                totals['tail']['false_pass'] += int(false_pass)
    assert not tails
    return totals


def main():
    if not __debug__:
        raise RuntimeError('Run without -O to verify assertions')
    root = Path(__file__).resolve().parent
    hashes = {}
    for name in ('SHA256SUMS', 'expected.sha256'):
        for line in (root/name).read_text().splitlines():
            h, path = line.split('  ', 1)
            assert path not in hashes, path
            hashes[path] = h

    def read(name):
        raw = (root/name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == hashes[name], name
        return raw.decode()

    def rows(name):
        return csv.DictReader(io.StringIO(read(name)))

    print('site view n width width+s2 full extra partial FP_earliest_tail')
    for site in ('phone','virtual','p11'):
        result = replay(site, rows, read)
        for k,v in result.items():
            print(site, k, *(v[x] for x in
                  ('total','width','second','full','extra','partial')), v.get('false_pass','-'))
        assert result['tail']['total'] == 8061
    projections = {(r['phone'],int(r['session']),int(r['cycle']),int(r['deleted_rank'])):r
                   for r in rows('cross/results/sync_deletions.csv')}
    assert len(projections) == 1680
    for phone, folder in (('Pixel 8','pixel/capture'), ('Pixel 11','cross/p11_sync')):
        counts = Counter()
        for session in range(1,4):
            groups = defaultdict(list)
            for r in rows(f'{folder}/requests{session}.csv'):
                if r['mode'] == 'barrier' and r['phase'] == 'R':
                    groups[int(r['cycle'])].append(r)
            assert len(groups) == 60
            for cycle, group in groups.items():
                w = int(group[0]['width'])
                assert w == len(group) and all(r['outcome'] == 'java.lang.SecurityException' for r in group)
                st = sorted(int(r['start_ns']) for r in group)
                ev = sorted((int(r['end_ns']), 'D') for r in group)
                assert ev[0][0] > st[1]
                for j in range(w):
                    observed = compare(counts, w, st, ev[:j]+ev[j+1:], 'D')
                    ref = projections.pop((phone,session,cycle,j+1))
                    assert observed == ref['decision']
                    assert (observed == 'D') == (j >= int(ref['h']))
        print(phone, 'sync-one', *(counts[k] for k in
              ('total','width','second','full','extra','partial')), '-')
        assert counts['total'] == 840
        assert counts['full'] == {'Pixel 8': 0, 'Pixel 11': 161}[phone]
    assert not projections
    for w in (4,8):
        errors = sum(ys.count(ys[0]) == w-1 for ys in product('RD', repeat=w))
        assert errors == 2*(w-1)
        print('singleton', w, errors, 'of', 2**w)


if __name__ == '__main__':
    main()
