"""Check pilot replay using the forced-edge oracle and frozen exports."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import csv
import json
import runpy
import sys

if not __debug__:
    raise RuntimeError("Use Python without -O to verify.")
here = Path(__file__).resolve().parent
rep, out = (Path(s).resolve() for s in sys.argv[1:])
for line in (here/'inputs.sha256').read_text().splitlines():
    digest, path = line.split('  ',1)
    assert sha256((rep/path).read_bytes()).hexdigest()==digest, path
for f in ['inputs.sha256','results.json','reads.json','split.csv']:
    assert (here/f).read_bytes()==(out/f).read_bytes(), f
engine = runpy.run_path(str(rep/'onsite/certify.py'))
read_stats = json.loads((out/'reads.json').read_text())
assert len(read_stats)==18
assert all(x['capacity']==10000 and x['tagged']==2688 and x['empty']==x['n'] for x in read_stats)
with (out/'split.csv').open() as f:
    by_key={(r['site'],int(r['session']),int(r['group'])):r for r in csv.DictReader(f)}
assert len(by_key)==36
stats=Counter()
for site in ('phone','p11','virtual'):
    for sid in (1,2,3):
        prefix=site+'-'+str(sid)+'-'
        whole,=json.loads((out/(prefix+'2688.json')).read_text())
        slices=json.loads((out/(prefix+'500.json')).read_text())
        assert list(map(len,slices))==[501,500,500,500,500,188]
        assert sum(slices,[])==whole
        root=rep/'paired/evidence'/site
        assert whole==(root/f'logcat{sid}.txt').read_text().splitlines()
        truth=defaultdict(list)
        with (root/f'requests{sid}.csv').open() as f:
            for r in csv.DictReader(f):
                truth[int(r['cycle'])].append(r)
        events=defaultdict(list)
        for i,page in enumerate(slices):
            for line in page:
                if line.startswith('---------'):continue
                token,g,c,t,y,f=line.split('SEC27Probe: ')[1].split('|')
                events[int(g)].append((i,c,int(t),y,f))
        assert events.keys()==truth.keys()
        for g,items in events.items():
            stats['groups']+=1
            origin=sorted(truth[g],key=lambda t:int(t['start_ns']))
            answer=origin[0]['outcome']
            starts=sorted(t for _,c,t,y,f in items if c=='S')
            assert starts==[int(t['start_ns']) for t in origin]
            pages=sorted(set(row[0] for row in items))
            assert len(pages)<=2
            key=site,sid,g
            assert (len(pages)==2)==(key in by_key)
            if len(pages)==2:
                stats['split']+=1
                split=by_key[key]
                assert int(split['cut'])==pages[-1]*500 and split['truth']==answer
                assert sum(i==pages[-1] and c=='S' for i,c,t,y,f in items)==int(split['starts_left_in_new_page'])<len(starts)
            for ch in 'EAB':
                for suffix in range(len(pages)):
                    reports=sorted((t,y) for i,c,t,y,f in items if c==ch and i>=pages[suffix])
                    support=engine['crosscheck']([(t,0) for t in starts],[(t,0) for t,y in reports])
                    decision=engine['decide'](support,[y for t,y in reports])
                    assert decision in (answer,'unknown','missing')
                    stats['oracle_checks']+=1
                    if suffix:
                        status='missing' if not reports else 'correct' if reports[0][1]==answer else 'false_pass' if answer=='R' else 'false_fail'
                        assert split[ch+'_page_only_first']==status
                        assert split[ch+'_scan_with_starts']=={'unknown':'?','missing':'M'}.get(decision,decision)
                        if ch=='A':stats['tail_'+status]+=1
                    elif ch=='A':
                        assert reports[0][1]==answer
                        stats['full_cert']+=int(decision==answer)
assert stats==Counter(groups=1296,split=36,oracle_checks=3996,full_cert=1290,
                      tail_correct=18,tail_false_pass=6,tail_false_fail=6,tail_missing=6),stats
print('Inputs, original matching oracle, and exported results agree:',dict(stats))
