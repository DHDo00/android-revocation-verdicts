"""Replay de-identified tagged lines; no Android operation or new device trace."""
from pathlib import Path
from collections import Counter,defaultdict
from hashlib import sha256
import csv, json, sys, runpy
if not __debug__:
    raise RuntimeError("Enable assertions")
def summarize(rep, path, out, tf=None):
    totals={}
    records=[]
    cert=runpy.run_path(str(rep/'onsite/certify.py'))
    for platform in ['phone','virtual','p11']:
        stats=Counter()
        for sess in (1,2,3):
            stem=rep/'paired'/'evidence'/platform
            names=[f'{platform}-{sess}-{i}.txt' for i in (1,500,2688)]
            tags=[ln.partition('SEC27Probe: ')[2] for ln in (stem/f'logcat{sess}.txt').read_text().splitlines() if 'SEC27Probe: ' in ln]
            assert len(tags)==2688 and all(tags)
            if tf:
                for name in names:
                    assert (tf/name).read_text().splitlines()==tags, name
                tags=(tf/names[-1]).read_text().splitlines()
            digest=sha256(('\n'.join(tags)+'\n').encode()).hexdigest()
            if path:assert path[names[-1]]==digest
            truth=defaultdict(list)
            with (stem/f'requests{sess}.csv').open() as f:
                for row in csv.DictReader(f):
                    truth[int(row['cycle'])].append(row)
            assert len(truth)==144
            data=defaultdict(list)
            for tag in tags:
                run,g,c,t,label,flag=tag.split('|')
                data[int(g)].append((c,int(t),label,flag))
            assert data.keys()==truth.keys()
            stats.update(tagged=len(tags),groups=len(data))
            for g,ev in sorted(data.items()):
                rows=sorted(truth[g],key=lambda r:int(r['start_ns']))
                y=rows[0]['outcome']
                starts=sorted(t for c,t,*_ in ev if c=='S')
                assert starts==[int(r['start_ns']) for r in rows]
                for channel in ('E','A','B'):
                    events=[(t,z,f) for c,t,z,f in ev if c==channel]
                    clock=sorted(events)
                    assert len(events)==len(starts)==len({e[0] for e in events})
                    t_first,z_first,_=events[0]
                    t_min,z_min,_=clock[0]
                    first=cert['crosscheck']([(s,0) for s in starts],[(t,0) for t,*_ in clock])
                    verdict=cert['decide'](first,[z for _,z,_ in clock])
                    assert verdict=='unknown' or verdict==y
                    stats[channel+'_first_label_change']+=int(z_first!=z_min)
                    stats[channel+'_first_record_change']+=int(t_first!=t_min)
                    stats[channel+'_certified']+=int(verdict==y)
                    if channel!='B':continue
                    assert [v for _,v,f in events if f=='1']==[y]
                    for field,label in [('queue',z_first),('clock',z_min)]:
                        status='correct' if label==y else 'FP' if label=='D' else 'FF'
                        stats[field+'_'+status]+=1
                    stats['flip_to_correct' if z_first==y else 'flip_to_wrong']+=int(z_min!=z_first)
                    records.append([platform,sess,g,y,z_first,z_min,int(z_min!=z_first),verdict,t_first,t_min])
        assert [stats['E_first_label_change'],stats['A_first_label_change']]==[0,0]
        assert stats['B_certified']==216
        totals[platform]=dict(sorted(stats.items()))
    assert [v['B_first_label_change'] for v in totals.values()]==[17,18,11]
    with (out/'batch_order.csv').open('w') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow('platform session group truth queue_first app_clock_first changed timestamp_verdict queue_first_stamp min_stamp'.split())
        w.writerows(records)
    (out/'order_counts.json').write_text(json.dumps(totals,indent=2)+'\n')
    print('Batch timestamp vs. file order:', [v['B_first_label_change'] for v in totals.values()])
if __name__=='__main__':
    rep,out=map(Path,sys.argv[1:3])
    out.mkdir(exist_ok=True,parents=True)
    tf=Path(sys.argv[3]) if len(sys.argv)==4 else None
    if tf:
        hashes={f.name:sha256(f.read_bytes()).hexdigest() for f in sorted(tf.glob('*.txt')) if '-2688.' in f.name}
        assert len(hashes)==9
        (out/'queue_sha256.json').write_text(json.dumps(hashes,indent=2)+'\n')
    else:
        hashes=json.loads((Path(__file__).parent/'queue_sha256.json').read_text())
    summarize(rep,hashes,out,tf)
