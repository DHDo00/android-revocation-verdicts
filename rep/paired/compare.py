"""Post hoc rank baselines and checks of independent log-only witness generation."""
from collections import Counter
from audit import load, certify_group
from validate import EV, OUT, read, save
from certify import support,decide

def check_witness(starts,reports,width):
    entry=certify_group(starts,reports,width)
    history=entry['example_end_to_start']
    s=entry['starts_ns']
    ends=entry['reports']
    assert history
    for state,assignment in history.items():
        assert len(assignment)==len(ends)==len(set(assignment))
        assert all(1<=i<=width and s[i-1]<t for (t,_),i in zip(ends,assignment))
        assert state==('missing' if 1 not in assignment else ends[assignment.index(1)][1])
    expected=next(iter(history)) if len(history)==1 else 'unknown'
    assert entry['verdict']==expected
    return entry

def main():
    assert __debug__
    rows=read(OUT/'cases.csv')
    checks=0
    folds=[]
    for site in ('phone','virtual'):
        for ch in 'EAB':
            group=[r for r in rows if r['site']==site and r['channel']==ch]
            assert len(group)==432
            for session in ('1','2','3'):
                train=[r for r in group if r['session']!=session]
                held=[r for r in group if r['session']==session]
                assert len(held)==144 and len(train)==288
                logs=load(EV/site/f'logcat{session}.txt',ch)
                assert len(logs)==len(held)
                votes=Counter(int(r['rank']) for r in train)
                # One shared rank across widths, restricted to ranks available in every group.
                pick=max((1,2),key=lambda k:(votes[k],-k))
                for r in held:
                    s,e=logs[int(r['group'])]
                    w=int(r['width'])
                    a=check_witness(s,e,w)
                    assert (a['verdict'],a['candidates'])==(r['verdict'],int(r['candidates']))
                    checks+=1
                    for j in range(len(e)):
                        check_witness(s,e[:j]+e[j+1:],w)
                        checks+=1
                    for rule,k in [('last',w),('mode',pick)]:
                        y=r['labels'][k-1]
                        folds.append(dict(site=site,channel=ch,session=session,group=r['group'],width=w,
                                          strategy=rule,selected_rank=k,correct_link=int(k==int(r['rank'])),
                                          fp=int(y=='D' and r['truth']=='R'),ff=int(y=='R' and r['truth']=='D')))
            for rule in ('last','mode'):
                vals=[x for x in folds if x['site']==site and x['channel']==ch and x['strategy']==rule]
                assert len(vals)==432
                print(site,ch,rule,sorted(set(x['selected_rank'] for x in vals)),
                      'correct links / false passes / false failures:',
                      *(sum(x[k] for x in vals) for k in ('correct_link','fp','ff')))
    save('rank_baselines',folds)
    assert certify_group([10,20],[(7,'D')],2)['verdict']=='inconsistent'
    assert check_witness([1,2],[],2)['verdict']=='missing'
    assert check_witness([1,2],[(3,'D')],2)['verdict']=='unknown'
    assert check_witness([1,4],[(3,'D')],2)['verdict']=='D'
    assert check_witness([1,1,5],[(2,'D'),(2,'D'),(6,'R')],3)['verdict']=='D'
    assert check_witness([1,1],[(2,'D'),(2,'R')],2)['verdict']=='unknown'
    assert certify_group([1,1],[(1,'R')],2)['verdict']=='inconsistent'
    print('Log-only complete and one-deletion audits checked:',checks)
if __name__=='__main__':
    main()
