"""Score actual collector streams and separately identified offline projections."""
from validate import *
from certify import possibilities, crosscheck, decide, support
import sys

scores=[]; cases=[]; deletes=[]; examples=[]
def score(site,s,i,mode,w,channel,strategy,truth,v,loss=False):
    assert v in ('D','R','missing','unknown','inconsistent')
    scores.append(dict(site=site,session=s,group=i,mode=mode,width=w,channel=channel,
                       strategy=strategy,truth=truth,verdict=v,deleted=int(loss)))

def summarize(fields,rows):
    by=defaultdict(Counter)
    for r in rows:
        g=by[tuple(r[k] for k in fields)]
        t,v=r['truth'],r['verdict']
        g.update(groups=1,should_fail=int(t=='R'),should_pass=int(t=='D'),decided=int(v in ('D','R')),
                 false_pass=int(t=='R' and v=='D'),false_fail=int(t=='D' and v=='R'),missing=int(v=='missing'),
                 unresolved=int(v=='unknown'),inconsistent=int(v=='inconsistent'))
    return [dict(**dict(zip(fields,k)),**v) for k,v in sorted(by.items())]

def marked(end):
    a=[x[2] for x in end if x[3]=='1']
    return a[0] if len(a)==1 else 'missing' if not a else 'inconsistent'

def judge(site,s,i,b,m,w,rr,logs):
    starts=[(t,h) for t,h,_,_ in logs['S']]
    assert starts[0][0]==int(rr[0]['start_ns'])
    truth=rr[0]['outcome']
    for ch,field in [('E','end'),('A','eager'),('B','batch')]:
        if ch not in logs:continue
        def put(name,v,deleted=False):
            score(site,s,i,m,w,ch,name,truth,v,deleted)
        end=logs[ch]
        observed=[(t,h) for t,h,y,z in end]
        labels=[r[2] for r in end]
        sup=crosscheck(starts,observed)
        assert sup and not sup[1]
        p=sup[0]
        cert=decide(sup,labels)
        assert cert in ('unknown',truth)
        lanes=possibilities(starts,observed,True)
        lane_labels={labels[j] for j in lanes}
        lane=next(iter(lane_labels)) if len(lane_labels)==1 else 'unknown' if lanes else 'inconsistent'
        if ch=='E':assert lane==truth
        put('first-end',labels[0])
        put('unique-only',labels[0] if p==1 else 'unknown')
        put('prefix',cert)
        put('same-tid',lane)
        # Full ticket is a separate private-oracle comparison.
        coordinate=int(rr[0][field+'_ns'])
        rank=1+[t for t,h in observed].index(coordinate)
        assert rank<=p and labels[rank-1]==truth
        put('full-key',labels[rank-1])
        cases.append(dict(site=site,session=s,group=i,block=b,mode=m,width=w,channel=ch,
            truth=truth,candidates=p,rank=rank,labels=''.join(labels),first_wrong=int(rank!=1),
            fp=int(labels[0]=='D' and truth=='R'),ff=int(labels[0]=='R' and truth=='D'),
            verdict=cert,tid=lane,tid_unique=int(len(lanes)==1),
            tight_bits=(p-1).bit_length(),adaptive_bits=(p-1).bit_length() if cert=='unknown' else 0,
            raw_bits=w*(w-1).bit_length()))
        if ch!='B':continue
        assert marked(end)==truth
        put('marker',marked(end))
        # Extra prior: the repeats all have one common outcome. For w=2
        # a mixed pair has no minority; never use the injection label.
        rule=labels[0] if len(set(labels))==1 else 'unknown' if w==2 else min(set(labels),key=labels.count)
        assert rule in ('unknown',truth)
        put('uniform-repeats',rule)
        if m=='RD' and labels[0]!=truth and w==2:
            examples.append(dict(site=site,session=s,group=i,times=[t for t,h in starts]+[t for t,h in observed],labels=labels,rank=rank))
        for j in range(w):
            surv=end[:j]+end[j+1:]
            alt=crosscheck(starts,observed[:j]+observed[j+1:])
            cert2=decide(alt,[v[2] for v in surv])
            predicted=marked(surv)
            assert cert2=='unknown' and predicted==('missing' if j+1==rank else truth)
            put('prefix',cert2,True);put('marker',predicted,True);put('first-end',surv[0][2],True)
            deletes.append(dict(site=site,session=s,group=i,width=w,removed_rank=j+1,
                first_missing=int(j+1==rank),truth=truth,earliest=surv[0][2],prefix=cert2,marker=predicted))
def main():
    assert __debug__
    sites=sys.argv[1:] or ['phone','virtual']
    for site in sites:
        for args in capture(site):judge(*args)
    save('cases',cases);save('loss',deletes)
    save('scores',scores)
    for name,ks in [('summary',[]),('session',['session']),('breakdown',['mode','width'])]:
        tab=summarize(['site','deleted','channel','strategy']+ks,scores)
        save(name,tab)
        if name=='summary':
            for x in tab:
                if x['channel']=='B' or x['strategy'] in ('first-end','prefix','same-tid'):
                    print(' '.join(str(i) for i in x.values()))
    print('Witnesses',examples[:1])
    (OUT/'witnesses.json').write_text(json.dumps(examples,indent=1)+'\n')
if __name__=='__main__':main()
