"""Score incremental exports from appium-adb. Real metadata is reserved for scoring."""
from pathlib import Path
from collections import defaultdict,Counter
import json,sys,csv,sqlite3,hashlib
rep=Path(sys.argv[1])
out=Path(sys.argv[2])
sql=(rep/'first_survivor.sql').read_text()
db=sqlite3.connect(':memory:')
db.executescript('CREATE TABLE reports(run TEXT,burst INTEGER,stamp INTEGER,result TEXT,visible INTEGER,role INTEGER); CREATE TABLE receipts(run TEXT,burst INTEGER);')
def earliest(events,stream):
    q=[x for x in events if x[0]==stream]
    db.execute('DELETE FROM reports')
    db.execute('DELETE FROM receipts')
    db.execute("INSERT INTO receipts VALUES ('session',1)")
    db.executemany("INSERT INTO reports VALUES ('session',1,?,?,1,?)",[(t,y,f) for _,t,y,f in q])
    row,=db.execute(sql)
    return row[3],row[5]
def parse(lines):
    d=defaultdict(list)
    for line in lines:
        token,g,c,t,y,f=line.split('SEC27Probe: ')[1].split('|')
        d[int(g)].append((c,int(t),y,f))
    return d
def scan(start,E):
    assert len(E)<=len(start) and all(start[i]<e[0] for i,e in enumerate(E))
    for j,(t,y) in enumerate(E,1):
        if j==len(start) or t<=start[j]:
            labels={k for _,k in E[:j]}
            return y if len(labels)==1 else '?'
    return '?' if E else 'M'
def label(x,y):
    return 'missing' if x is None else ('correct' if x==y else 'false_pass' if x=='D' else 'false_fail')
records=[]
stats={}
hashes={}
for site in ('phone','p11','virtual'):
    z=Counter()
    for session in (1,2,3):
        src=rep/'paired/evidence'/site
        req=src/f'requests{session}.csv'
        log=src/f'logcat{session}.txt'
        for fn in [req,log]:
            hashes[str(fn.relative_to(rep))]=hashlib.sha256(fn.read_bytes()).hexdigest()
        truth=defaultdict(list)
        for r in csv.DictReader(req.open()):
            truth[int(r['cycle'])].append(r)
        pages=json.loads((out/f'{site}-{session}-500.json').read_text())
        full,=json.loads((out/f'{site}-{session}-2688.json').read_text())
        assert sum(pages,[])==full==log.read_text().splitlines()
        assert len(pages)==6 and pages[0].pop(0)=='--------- beginning of main'
        allgroups=parse(full[1:])
        assert len(truth)==len(allgroups)==144
        z.update(tagged=len(full)-1,groups=len(allgroups),boundaries=len(pages)-1)
        for g,events in allgroups.items():
            rows=sorted(truth[g],key=lambda r:int(r['start_ns']))
            y=rows[0]['outcome']
            S=sorted(t for a,t,b,f in events if a=='S')
            assert S==[int(r['start_ns']) for r in rows]
            for stream in ('E','A','B'):
                first,flag=earliest(events,stream)
                verdict=scan(S,sorted((t,b) for a,t,b,f in events if a==stream))
                assert verdict in [y,'?']
                z['whole_'+stream+'_'+label(first,y)]+=1
                z['scan_'+stream+'_'+('certified' if verdict==y else 'unresolved')]+=1
                if stream=='B':assert flag==y
        for i in range(1,len(pages)):
            left=parse(pages[i-1]);right=parse(pages[i])
            same=left.keys()&right.keys()
            if not same:
                z['between']+=1
                continue
            assert len(same)==1
            g,=same
            assert left[g]+right[g]==allgroups[g]
            rows=sorted(truth[g],key=lambda r:int(r['start_ns']))
            y=rows[0]['outcome']
            w=len(rows)
            S=sorted(t for a,t,b,f in allgroups[g] if a=='S')
            remaining=sum(a=='S' for a,t,b,f in right[g])
            assert remaining<w
            z.update(split=1,reject_start_count=1)
            detail=dict(site=site,session=session,cut=i*500,group=g,truth=y,width=w,starts_left_in_new_page=remaining)
            for stream in ('E','A','B'):
                first,flag=earliest(right[g],stream)
                verdict=scan(S,sorted((t,b) for a,t,b,f in right[g] if a==stream))
                assert verdict in [y,'?','M']
                z['suffix_'+stream+'_'+label(first,y)]+=1
                z['independent_starts_'+stream+'_'+('certified' if verdict==y else verdict)]+=1
                detail[stream+'_page_only_first']=label(first,y)
                detail[stream+'_scan_with_starts']=verdict
                if stream=='B':
                    assert flag in (None,y)
                    z['suffix_flag_'+label(flag,y)]+=1
                    detail['B_flag']=label(flag,y)
            records.append(detail)
    stats[site]=dict(sorted(z.items()))
    print(site,{k:v for k,v in stats[site].items() if k in ['boundaries','between','groups','split','tagged'] or k.startswith(('suffix_A','suffix_E','whole_A','independent_starts_A','scan_A','suffix_flag'))})
hashes['first_survivor.sql']=hashlib.sha256((rep/'first_survivor.sql').read_bytes()).hexdigest()
(out/'results.json').write_text(json.dumps(stats,indent=2)+'\n')
(out/'inputs.sha256').write_text(''.join(d+'  '+k+'\n' for k,d in sorted(hashes.items())))
with (out/'split.csv').open('w') as f:
    c=csv.DictWriter(f,fieldnames=list(records[0]));c.writeheader();c.writerows(records)

