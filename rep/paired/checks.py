"""Post hoc robustness and data checks, not Android experiments."""
from validate import *
from certify import *
import itertools,statistics
def main():
    assert __debug__
    sites=['phone','virtual']
    hashes=[json.loads((EV/t/'manifest.json').read_text()) for t in sites]
    for k in ['apk','hashes']:assert hashes[0][k]==hashes[1][k]
    records=read(OUT/'cases.csv')
    c=Counter()
    for r in records:
        site=r['site'];ch=r['channel']
        if site in sites and ch=='B':
            w,p,j=map(int,(r['width'],r['candidates'],r['rank']))
            assert w==p
            fixed=bin(j-1)[2:].zfill((p-1).bit_length())
            assert r['labels'][int(fixed,2)]==r['truth']
            c[site,'rank']+=len(fixed)
            c[site,'adaptive']+=len(fixed) if r['verdict']=='unknown' else 0
            c[site,'ids']+=int(r['raw_bits'])
            c[site,'flag']+=w
    print(c)
    for t in sites:assert [c[t,x] for x in ('ids','flag','rank','adaptive')]==[4896,2016,864,432]
    # Equal-weight exhaustive test, not a failure rate. Every permutation
    # of labels is compatible with a batch where all starts precede all ends.
    rows=[]
    for w in (2,4,8):
        for ys in itertools.product('DR',repeat=w):
            if len(set(ys))==1:rule=ys[0]
            elif w>2 and min(ys.count('D'),ys.count('R'))==1:rule=min(set(ys),key=ys.count)
            else:rule='unknown'
            if len(set(ys[1:]))==1:assert rule in (ys[0],'unknown')
            rows.append(dict(width=w,truth=ys[0],repeat_uniform=int(len(set(ys[1:]))==1),
                             pattern=''.join(ys),heuristic=rule,wrong=int(rule not in ('unknown',ys[0])),
                             prefix=decide((w,False),ys)))
    save('prior_sensitivity',rows)
    for w in (2,4,8):
        subset=[v for v in rows if v['width']==w]
        print(w,len(subset),'misleading singleton',sum(v['wrong'] for v in subset))
    times=defaultdict(list)
    for r in read(EV/'cpu.csv'):
        times[r['engine'],int(r['width'])].append(int(r['total_cpu_ns'])/int(r['iterations'])/1000)
    costs=[]
    for (engine,w),v in times.items():
        assert len(v)==21
        q=statistics.quantiles(v,n=4,method='inclusive')
        costs.append(dict(engine=engine,width=w,q1=q[0],median_us=q[1],q3=q[2]))
    save('cost',costs)
    for site in sites:
        for ch in ['E','A','B']:
            subset=[r for r in records if r['site']==site and r['channel']==ch]
            assert len(subset)==432
            print(site,ch,'identity errors',sum(int(r['first_wrong']) for r in subset),'possible',Counter(r['candidates'] for r in subset))
    for t in sites:
        p=EV/t
        print(t,sum((p/f'logcat{i}.txt').stat().st_size for i in (1,2,3)),'captured bytes including headers')
if __name__=='__main__':main()
