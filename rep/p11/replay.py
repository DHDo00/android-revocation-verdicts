"""Replay the third platform without overwriting the frozen Android 16 results."""
import sys
from pathlib import Path
from collections import Counter
from timing import save,read,ROOT
sys.path.insert(0,str(ROOT/'paired'))
from validate import EV,capture
from evaluate import judge,scores,cases,deletes,summarize
from compare import load,check_witness
from certify import support,decide,crosscheck
from stress import clock_map

def replay():
    masks=0
    summary=[]
    clocks={s:clock_map('p11',s) for s in (1,2,3)}
    counts=Counter()
    for item in capture('p11'):
        site,s,i,block,m,w,rr,logs=item
        judge(*item)
        counts.update(r['outcome'] for r in rr)
        assert all(e['outcome']==m[min(j,1)] for j,e in enumerate(rr))
        for ch,key in zip('EAB',('end_ns','eager_ns','batch_ns')):
            for clock in ('app','header'):
                def t(k,a):
                    return a if clock=='app' else clocks[s][i,k,a]*2+int(k!='S')
                st=sorted(t('S',ts) for ts,*_ in logs['S'])
                ends=sorted([(t(ch,ts),y) for ts,tid,y,flag in logs[ch]],key=lambda x:x[0])
                et=[e for e,y in ends]
                assert st[0]==t('S',int(rr[0]['start_ns']))
                assert all(t('S',int(r['start_ns']))<t(ch,int(r[key])) for r in rr)
                p,lost=crosscheck([(a,0) for a in st],[(a,0) for a in et])
                assert not lost and (p==w or et[p-1]<et[p])
                verdict=decide((p,lost),[y for e,y in ends])
                assert verdict in (rr[0]['outcome'],'unknown')
                summary.append(dict(session=s,group=i,channel=ch,clock=clock,
                                    unique=int(p==1),verdict=verdict))
                for mask in range(1<<w):
                    rest=[e for j,e in enumerate(et) if not mask&(1<<j)]
                    assert support(st,rest)==((len(rest),True) if mask&((1<<p)-1) else (p,False))
                    masks+=1
    assert counts=={'R':1008,'D':1008} and masks==238464
    print('Pixel 11 subsets:',masks)
    save('cases.csv',cases)
    save('clocks.csv',summary)
    save('loss.csv',deletes)
    for k in ('app','header'):
        a=[r for r in summary if r['channel']=='A' and r['clock']==k]
        print('Eager',k,'unique / decided',sum(r['unique'] for r in a),sum(r['verdict']!='unknown' for r in a))
    sql={(int(r['session']),int(r['group']),r['channel']):r
         for r in read(ROOT/'data/sql_trials.csv') if r['site']=='p11' and r['scenario']=='intact'}
    assert len(sql)==len(cases)==1296
    for r in cases:
        row=sql[r['session'],r['group'],r['channel']]
        assert (r['first_wrong'],r['fp'],r['ff'])==tuple(int(row[k]) for k in ('wrong_link','false_pass','false_fail'))
        assert r['tid']==(r['truth'] if r['channel']=='E' else 'inconsistent')
    folds=[]
    witnesses=0
    for ch in 'EAB':
        data=[r for r in cases if r['channel']==ch]
        for s in (1,2,3):
            votes=Counter(r['rank'] for r in data if r['session']!=s)
            pick=max((1,2),key=lambda k:(votes[k],-k))
            held=[r for r in data if r['session']==s]
            assert len(held)==144 and sum(votes.values())==288
            logs=load(EV/'p11'/f'logcat{s}.txt',ch)
            for r in held:
                w=r['width']
                starts,ends=logs[r['group']]
                entry=check_witness(starts,ends,w)
                assert (entry['verdict'],entry['candidates'])==(r['verdict'],r['candidates'])
                witnesses+=1
                for j in range(w):
                    check_witness(starts,ends[:j]+ends[j+1:],w)
                    witnesses+=1
                for method,rank in [('last',w),('mode',pick)]:
                    y=r['labels'][rank-1]
                    folds.append(dict(site='p11',session=s,group=r['group'],channel=ch,strategy=method,
                                      selected_rank=rank,correct_link=int(rank==r['rank']),
                                      fp=int(y=='D' and r['truth']=='R'),ff=int(y=='R' and r['truth']=='D')))
        for method in ('last','mode'):
            f=[x for x in folds if x['channel']==ch and x['strategy']==method]
            print(ch,method,sorted({x['selected_rank'] for x in f}),
                  *(sum(r[k] for r in f) for k in ('correct_link','fp','ff')))
    assert witnesses==7344
    print('Pixel 11 witness cases:',witnesses)
    save('rank_baselines.csv',folds)
    for filename,keys in [('summary.csv',[]),('session.csv',['session'])]:
        tab=summarize(['site','deleted','channel','strategy']+keys,scores)
        save(filename,tab)
        for x in tab:
            if x['channel']=='B' and not x['deleted'] and (not keys or x['strategy']=='first-end'):
                print(x['strategy'],x.get('session','all'),*(x[k] for k in ('decided','false_pass','false_fail')))
    print('Earliest B wrong:',sum(x['first_wrong'] for x in cases if x['channel']=='B'))

if __name__=='__main__':
    if not __debug__:raise SystemExit('Assertions required')
    replay()
