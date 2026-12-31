"""Validate the running example and table denominators against the public recordings."""
from pathlib import Path
from collections import Counter, defaultdict
import csv, json, runpy, tempfile
ROOT=Path(__file__).resolve().parent
engine=runpy.run_path(str(ROOT/'onsite/certify.py'))
def groups(file):
    out=defaultdict(list)
    with file.open() as f:
        for row in csv.DictReader(f):out[int(row['cycle'])].append(row)
    return out
def query(s,events):
    p=engine['crosscheck']([(a,0) for a in s],[(b,0) for b,y in events])
    assert p is not None
    h,absence=p
    labels=set(y for t,y in events[:h])
    if absence:labels.add('missing')
    return h,labels
def verify_examples():
    for site in ('p8','p11'):
        src=ROOT/'onsite/study'/site/'overlap'
        stats=Counter()
        for session in (1,2,3):
            requests=groups(src/f'requests{session}.csv')
            observers=groups(src/f'observers{session}.csv')
            assert len(requests)==len(observers)==144
            for cycle,rows in requests.items():
                rows.sort(key=lambda a:int(a['start_ns']))
                s=[int(r['start_ns']) for r in rows]
                y=rows[0]['outcome']
                stats['groups']+=1
                stats['calls']+=len(s)
                w=sorted((int(r['end_ns']),r['outcome']) for r in rows)
                e=sorted((int(r['eager_ns']),r['outcome']) for r in rows)
                o=sorted((int(r['arrival_ns']),r['outcome']) for r in observers[cycle])
                assert len(o)==len(e)==len(w)==len(s)
                h,v=query(s,w)
                assert h in (1,2) and v=={y}
                stats['h1']+=int(h==1)
                safe=sum(query(s,w[:j]+w[j+1:])[1]=={y} for j in range(len(w)))
                stats['delete']+=safe
                overlap=min(int(a['call_end']) for a in rows[:2])>max(int(a['call_start']) for a in rows[:2])
                if site=='p8':
                    assert (not overlap)==((session,cycle)==(2,25))
                    assert (s[0]==s[1])==((session,cycle)==(2,95))
                stats['overlap']+=int(overlap)
                if overlap:
                    assert h==2
                    stats['overlap_cuts']+=len(s)
                    stats['safe_overlap_cuts']+=safe
                assert all(r['outcome']==y for r in rows if int(r['start_ns'])==s[0])
                if site=='p11' and o[0][1]!=y:
                    assert (session,cycle)==(3,4)
                    assert int(rows[0]['id'])==2 and s[2]<e[0][0]
                    assert [v for _,v in e[:2]]==['R','R']
                    assert [v for _,v in o[:3]]==['D','R','R']
                _,obs=query(s,o)
                correct=(o[0][1]==y)
                stats['first_correct']+=int(correct)
                if obs=={y}:stats['cert']+=1
                else:
                    assert obs=={'R','D'} and o[1][0]>s[2]
                    stats['guess_in_unresolved']+=int(correct)
                if site=='p11' and (session,cycle)==(3,4):
                    assert s[1]<w[0][0]<w[1][0]<s[2] and w[0][1]==w[1][1]=='R'
                    assert e[0][1]=='R' and o[0][1]=='D' and y=='R'
                    assert query(s,w)==(2,{'R'})
                    assert query(s,e)==query(s,o)==(8,{'D','R'})
                    assert query(s,w[:2])==(2,{'R'})
                    for j in range(8):
                        assert query(s,w[:j]+w[j+1:])[1]==({'R','D','missing'} if j<2 else {'R'})
        assert stats['groups']==432 and stats['calls']==2592
        assert stats['delete']==2592-432*2+stats['h1']
        assert (stats['safe_overlap_cuts'],stats['overlap_cuts'])==(
            (1726,2588) if site=='p8' else (1712,2568))
        expected=(1,1729,431,432,417,15) if site=='p8' else (3,1731,428,431,173,258)
        assert tuple(stats[k] for k in ('h1','delete','overlap','first_correct','cert','guess_in_unresolved'))==expected
        print(site,dict(stats))
def verify_queue():
    tf=ROOT/'tradefed'
    with tempfile.TemporaryDirectory() as dest:
        dest=Path(dest)
        engine=runpy.run_path(str(tf/'queue_order.py'))
        engine['summarize'](ROOT,json.loads((tf/'queue_sha256.json').read_text()),dest)
        for file in ['batch_order.csv','order_counts.json']:
            assert (dest/file).read_bytes()==(tf/file).read_bytes()
        with (dest/'batch_order.csv').open() as f:records=list(csv.DictReader(f))
        flips=[r for r in records if r['changed']=='1']
        assert len(records)==1296 and len(flips)==46
        assert all(r['timestamp_verdict']=='unknown' and r['queue_first']==r['truth'] for r in flips)
        assert Counter(r['platform'] for r in flips)=={'phone':17,'virtual':18,'p11':11}
        print('46/1296 batch predictions differ; all 46 unresolved. No upstream verdict assumed.')
if __name__=='__main__':
    if not __debug__:raise RuntimeError('Do not disable assertions')
    verify_examples()
    verify_queue()
