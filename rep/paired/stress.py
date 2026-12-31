"""Post hoc only: header-resolution sensitivity, erasure profiles, and tight-prefix certificates."""
from collections import Counter
from itertools import combinations
from math import comb
from validate import EV, capture, save
from certify import crosscheck, decide, support

def clock_map(site, session):
    out = {}
    for line in (EV/site/f'logcat{session}.txt').read_text().splitlines():
        if ' SEC27Probe: ' not in line:
            continue
        _, time, _, _, _, _, payload = line.split()
        _, group, channel, nanos, _, _ = payload.split('|')
        # Each recorded session fits in one calendar day.
        h, m, sec, ms = map(int,time.replace('.',':').split(':'))
        assert len(time.split('.')[-1]) == 3
        key = (int(group),channel,int(nanos))
        assert key not in out
        out[key] = ((h * 60 + m) * 60 + sec) * 1000 + ms
    assert len(out)==2688
    return out

def exhaustive():
    # Also check deletion formula on all feasible complete interleavings through w=8.
    count = check = 0
    for w in range(1,9):
        for slots in combinations(range(w*2),w):
            times = [t for t in range(w*2) if t not in slots]
            sup = support(slots,times)
            if sup is None:
                continue
            count += 1
            p, lost = sup
            assert not lost
            for mask in range(1<<w):
                kept = [t for i,t in enumerate(times) if not (1<<i) & mask]
                predicted = (len(kept),True) if mask & ((1<<p)-1) else (p,False)
                assert support(slots,kept) == predicted
                check += 1
    print('Complete interleavings and deletion subsets:',count,check)

def main():
    assert __debug__
    exhaustive()
    data=[]; masks=Counter()
    for site in ('phone','virtual'):
        clocks = {s:clock_map(site,s) for s in (1,2,3)}
        for _,s,i,b,m,w,rr,logs in capture(site):
            def header(c,t):
                return clocks[s][i,c,t]
            for ch, column in (('E','end_ns'),('A','eager_ns'),('B','batch_ns')):
                for view in ('app','header'):
                    def project(c,t):
                        return t if view=='app' else 2*header(c,t)+int(c!='S')
                    st = sorted(project('S',t) for t,_,_,_ in logs['S'])
                    # Break ties arbitrarily within a class; no raw line order is used as a constraint.
                    reports=sorted([(project(ch,t),y) for t,_,y,_ in logs[ch]],key=lambda pair:pair[0])
                    en = [a for a,_ in reports]
                    labs = [y for _,y in reports]
                    # Private pairs only for validating that the true history is admissible.
                    assert st[0]==project('S',int(rr[0]['start_ns']))
                    assert all(project('S',int(r['start_ns'])) < project(ch,int(r[column])) for r in rr)
                    sup = crosscheck([(a,0) for a in st],[(a,0) for a in en])
                    p,absent=sup
                    assert not absent and (p==w or en[p-1] < en[p])
                    v = decide(sup,labs)
                    assert v in ('unknown',rr[0]['outcome'])
                    data.append(dict(site=site,session=s,group=i,channel=ch,view=view,width=w,
                                     candidates=p,unique=int(p==1),decision=v,
                                     tied_first=int(en[0]==en[1]),start_tie=int(st[0]==st[1])))
                    for k in range(w+1):
                        counts=Counter()
                        for removed in combinations(range(w),k):
                            kept = [j for j in range(w) if j not in removed]
                            alt = support(st,[en[j] for j in kept])
                            pred = (w-k,True) if removed and removed[0]<p else (p,False)
                            assert alt == pred
                            state = decide(alt,[labs[j] for j in kept])
                            counts[state]+=1
                            masks[site,ch,view,w,k,state]+=1
                        assert sum(counts.values())==comb(w,k)
                        assert counts['D']+counts['R']==(comb(w-p,k) if v!='unknown' else 0)
    save('resolution',data)
    save('subsets',[dict(site=a,channel=b,view=c,width=d,deleted=e,verdict=f,projections=n)
                    for (a,b,c,d,e,f),n in sorted(masks.items())])
    tab=[]
    for a in ('phone','virtual'):
        for b in 'EAB':
            for c in ('app','header'):
                sub=[r for r in data if (r['site'],r['channel'],r['view'])==(a,b,c)]
                assert len(sub)==432
                single=sum(n for (x,y,z,w,k,v),n in masks.items()
                           if (x,y,z)==(a,b,c) and k==1 and v in ('D','R'))
                tab.append(dict(site=a,channel=b,view=c,first_ties=sum(r['tied_first'] for r in sub),
                         start_ties=sum(r['start_tie'] for r in sub),unique=sum(r['unique'] for r in sub),
                         decisive=sum(r['decision'] in ('D','R') for r in sub),one_loss=single))
                print(*tab[-1].values())
    save('clocks',tab)
    print('All masks incl. empty and full:',sum(masks.values()))
if __name__=='__main__':
    main()
