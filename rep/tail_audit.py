"""Post hoc tail sensitivity, using physical order for loss and application time for SQL."""
import sqlite3
from collections import Counter
from pathlib import Path
from output_csv import dump
from paired.certify import support, decide
from paired.validate import capture

ROOT = Path(__file__).resolve().parent

def runs(site):
    # Read the filtered stream in recorded order; keep the four event types together.
    for s in (1, 2, 3):
        path = ROOT / 'paired' / 'evidence' / site / f'logcat{s}.txt'
        assert path.stat().st_size < 232000
        groups = {}
        total = 0
        for line in path.read_text().splitlines():
            if line.startswith('--------- beginning of '):
                continue
            _, raw = line.split('SEC27Probe: ', 1)
            _, g, channel, stamp, label, _ = raw.split('|')
            total += 1
            groups.setdefault(int(g), []).append((total, channel, int(stamp), label))
        assert total == 2688 and list(groups) == list(range(1,145))
        yield s, groups, total

def evaluate(site):
    # Splitting a session can leave at most one partial group. The other groups
    # are fully omitted or intact (we verify all intact eager selections below).
    reference = {(s,i): (mode,w,rr,logs) for _,s,i,_,mode,w,rr,logs in capture(site)}
    results = []
    for s, groups, total in runs(site):
        db = sqlite3.connect(':memory:')
        db.executescript('''
            CREATE TABLE receipts(run,burst,PRIMARY KEY(run,burst));
            CREATE TABLE reports(run,burst,stamp,result,role,visible,
                                 PRIMARY KEY(run,burst,stamp));
        ''')
        expected = {}
        # run here indexes the cut, not a new device trial; a cut drops events 1..k.
        for i, events in groups.items():
            mode,w,rr,logs = reference[s,i]
            begin, end = events[0][0], events[-1][0]
            assert end-begin+1 == len(events) == 4*w
            assert Counter(ch for _,ch,_,_ in events) == {ch:w for ch in 'SEAB'}
            starts = sorted(t for _,ch,t,_ in events if ch=='S')
            eager = sorted((t,y) for _,ch,t,y in events if ch=='A')
            assert starts == [t for t,*_ in logs['S']]
            assert eager == [(t,y) for t,_,y,_ in logs['A']]
            assert eager[0] == (int(rr[0]['eager_ns']),rr[0]['outcome'])
            for k in range(begin, min(end,total-1)+1):
                kept = [(t,y) for pos,ch,t,y in events if pos>k and ch=='A']
                db.execute('INSERT INTO receipts VALUES (?,?)', (k,i))
                db.executemany('INSERT INTO reports VALUES (?,?,?,?,NULL,1)',
                               [(k,i,t,y) for t,y in kept])
                ends = sorted(kept)
                cert = decide(support(starts,[t for t,_ in ends]), [y for _,y in ends])
                retained = sum(pos>k and ch=='S' for pos,ch,_,_ in events)
                expected[k] = (i,min(ends,default=(None,None)),cert,retained,len(kept))
        rows = list(db.execute((ROOT/'first_survivor.sql').read_text()))
        db.close()
        assert [row[0] for row in rows] == list(range(1,total))
        for k,i,t,y,marker,flag in rows:
            j,first,cert,retained,count = expected[k]
            assert j==i and first==(t,y) and marker is None and flag is None
            mode,w,rr,_ = reference[s,i]
            target = rr[0]['outcome']
            assert cert in {target,'missing','unknown'}
            fp = target=='R' and y=='D'
            ff = target=='D' and y=='R'
            if fp or ff:
                assert cert=='unknown' and retained<w and mode==('RD' if fp else 'DR')
            results.append(dict(site=site,session=s,drop=k,group=i,width=w,schedule=mode,
                                starts_in_tail=retained,eager_left=count,truth=target,
                                earliest=y or 'missing',false_pass=int(fp),false_fail=int(ff),
                                prefix_with_full_starts=cert))
    return results

if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Run without -O')
    all_rows = []
    for site in ('phone','virtual','p11'):
        rows = evaluate(site)
        all_rows.extend(rows)
        print('Eager tails:',site,len(rows),'cuts, FP/FF by session:',
              [(sum(r['false_pass'] for r in rows if r['session']==s),
                sum(r['false_fail'] for r in rows if r['session']==s)) for s in (1,2,3)])
        print('FP cuts:', sum(r['false_pass'] for r in rows),
              'distinct FP groups:',len({(r['session'],r['group']) for r in rows if r['false_pass']}))
    dump('eager_tails.csv',all_rows)
