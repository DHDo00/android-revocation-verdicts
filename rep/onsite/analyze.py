"""Generate session and device summaries. Stdlib only. All times on the device."""
import json,math,statistics as stats,csv
from collections import Counter,defaultdict
from verify import validate,ROOT,ARMS
from certify import crosscheck,decide

def dump(path,records):
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]))
        w.writeheader()
        w.writerows(records)
def q95(a):return sorted(a)[math.ceil(.95*len(a))-1]
def score(events,starts,y,orig_h,indices,kind,rank):
    times=[events[i][0] for i in indices]
    labs=[events[i][1] for i in indices]
    p= crosscheck([(s,0) for s in starts],[(t,0) for t in times])
    assert p
    k,absent=p
    scan=decide(p,labs)
    base=labs[0] if (len(times)==len(starts) and len(set(labs))==1) or times[0]<starts[1] else '?'
    # Post hoc specificity check: use just s2 and s3 to look for h <= 2.
    two=base if base!='?' else (labs[0] if len(times)>=2 and times[1]<=starts[2] and labs[0]==labs[1] else '?')
    assert base in ('?',scan) and two in ('?',scan)
    assert scan in ('unknown',y)
    if kind!='all':
        assert absent==(not set(range(orig_h)).issubset(indices))
    return dict(view=kind,removed=rank,n=len(times),h=0 if absent else k,
                first=labs[0],simple=base,two=two,scan=scan)

def analyze(site,records):
    details=[];statsrows=[];paired=[];projection=[];observations=[]
    groups=defaultdict(list)
    for s in (1,2,3):
        time,req,obs,notes=records['overlap',s]
        observations.append(dict(session=s,starts=sum(map(len,req.values())),
                                 observer=sum(map(len,obs.values())),appops=len(notes)))
        for z in time:
            c=z['cycle'];w=z['width']; mode=z['mode']
            calls=sorted(req[c],key=lambda a:a['start_ns'])
            start=[e['start_ns'] for e in calls]
            y=calls[0]['outcome']
            assert y==mode[0] and calls[1]['outcome']==y
            overlap=min(e['call_end'] for e in calls[:2])-max(e['call_start'] for e in calls[:2])
            data=dict(session=s,cycle=c,mode=mode,width=w,probe=calls[0]['id'] if start[0]<start[1] else 0,truth=y,overlap_ns=overlap)
            for label,field in [('worker','end_ns'),('eager','eager_ns'),('observer','arrival_ns')]:
                ev=sorted((e[field],e['outcome'],e.get('id',-1)) for e in
                          (obs[c] if label=='observer' else calls))
                ok=Counter(e[1] for e in ev)==Counter(e['outcome'] for e in calls)
                # All equal-time reports have identical labels. No tie crosses from start to end.
                assert not set(start).intersection(t for t,_,_ in ev)
                assert len({(e[0],e[1]) for e in ev})==len({e[0] for e in ev})
                ok=ok and all(t>start[j] for j,(t,_,_) in enumerate(ev))
                rec=dict(**data,stream=label,valid=int(ok),count=len(ev),
                         probe_rank=next((i+1 for i,(_,_,k) in enumerate(ev) if k==data['probe']),0) if len(ev)>1 and ev[0][0]<ev[1][0] else 0)
                details.append(rec)
                if not ok:
                    assert label=='observer'
                    continue
                full=score(ev,start,y,None,list(range(w)),'all',0)
                assert full['h']>0
                views=[full]
                for i in range(w):
                    views.append(score(ev,start,y,full['h'],[j for j in range(w) if j!=i],'one',i+1))
                for i in range(1,w):
                    views.append(score(ev,start,y,full['h'],list(range(i,w)),'suffix',i))
                for view in views:
                    projection.append(dict(**rec,**view))
                    for session in (0,s):
                        groups[session,label,view['view']].append(projection[-1])
    for (s,label,view),rows in sorted(groups.items()):
        C=Counter()
        for e in rows:
            C['n']+=1
            C['read']+=e['truth']=='R'
            C['FP']+=e['first']=='D' and e['truth']=='R'
            C['FF']+=e['first']=='R' and e['truth']=='D'
            C['simple']+=e['simple']!='?'
            C['two']+=e['two']!='?'
            C['scan']+=e['scan'] in ('D','R')
            C['pass']+=e['scan']=='D';C['fail']+=e['scan']=='R'
            C['unknown']+=e['scan']=='unknown'
            C['h1']+=e['h']==1;C['h2']+=e['h']==2;C['h3plus']+=e['h']>=3
            C['overlap']+=e['overlap_ns']>0
            C['overlap_scan']+=e['overlap_ns']>0 and e['scan'] in ('D','R')
            C['overlap_simple']+=e['overlap_ns']>0 and e['simple']!='?'
            C['link_known']+=e['probe_rank']>0 if view=='all' else 0
            C['first_wrong_link']+=e['probe_rank']>1 if view=='all' and label!='observer' else 0
        if view!='all' or label=='observer':C.pop('first_wrong_link',None)
        statsrows.append(dict(session=s,stream=label,view=view,**C))
    for s in (1,2,3):
        by=defaultdict(dict)
        for row in records['cost',s][0]:
            if row['block']==0:continue
            key=row['block'],row['mode'],row['width']
            arm=row['policy']
            by[key][arm]=row['finish_ns']-row['begin_ns']
            if arm=='sync':by[key]['sync_tail']=row['finish_ns']-row['commit_ns']
        assert len(by)==144
        for (b,m,w),durations in sorted(by.items()):
            paired.append(dict(session=s,block=b,mode=m,width=w,**{a:durations[a] for a in (*ARMS,'sync_tail')}))
    costs=[]
    for s in range(4):
        pts=[p for p in paired if s==0 or s==p['session']]
        for arm in (*ARMS,'sync_tail'):
            x=[p[arm] for p in pts]
            ref='plain' if arm=='flag' else 'off'
            diff=[p[arm]-p[ref] for p in pts]
            off=[p[arm]-p['off'] for p in pts]
            def ms(x):return round(x/1e6,6)
            sample=dict(session=s,arm=arm,n=len(x),median_ms=ms(stats.median(x)),p95_ms=ms(q95(x)))
            if arm!='sync_tail':
                q1,_,q3=stats.quantiles(diff,n=4,method='inclusive')
                sample.update(ref=ref,delta_ms=ms(stats.median(diff)),q1_ms=ms(q1),q3_ms=ms(q3),
                              delta_off_ms=ms(stats.median(off)),positive=sum(v>0 for v in diff))
            costs.append(sample)
    out=ROOT/'results'/site
    out.mkdir(exist_ok=True,parents=True)
    for name,rows in [('cases',details),('projections',projection),('notification_counts',observations),
                      ('pairs_ns',paired),('cost',costs)]:
        dump(out/(name+'.csv'),rows)
    result=dict(site=site,streams=observations,invalid=sum(not t['valid'] for t in details),
                scored=len(projection),accuracy=statsrows,cost=costs)
    (out/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    print(site,'streams',observations,'invalid',result['invalid'],'oracle checks',len(projection))
    for d in statsrows:
        if d['session']==0:print(*(str(k)+':'+str(v) for k,v in d.items() if k!='session'))
    for d in costs:
        if d['session']==0 or d['arm']=='flag':print(d)
    return result

if __name__=='__main__':
    import sys
    if not __debug__:raise RuntimeError('assertions required')
    for site in sys.argv[1:] or ['p8','p11']:
        analyze(site,validate('study',site))
