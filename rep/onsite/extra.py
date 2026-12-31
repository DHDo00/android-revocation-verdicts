"""Post-collection evidence checks for the two-wave and timing study."""
from collections import Counter
from verify import ROOT,rows,groups,sha,validate
from analyze import analyze
import json,statistics as st

def check(site):
    k=int(site=='p11')
    pilot=validate('pilot',site)
    study=validate('study',site)
    pilotmeta=json.loads((ROOT/'pilot'/site/'manifest.json').read_text())
    meta=json.loads((ROOT/'study'/site/'manifest.json').read_text())
    assert meta['apk']==pilotmeta['apk'] and meta['source']==pilotmeta['source']
    result=analyze(site,study)
    assert result['scored']==15552 and result['invalid']==0
    subset=[x for x in result['accuracy'] if not x['session']]
    assert sum(r['n'] for r in subset)==15552
    assert all(r['two']==r['scan'] for r in result['accuracy'])
    assert all(r['scan']==r['pass']+r['fail'] and r['scan']+r['unknown']==r['n'] for r in subset)
    assert all(r['scan']==0 for r in subset if r['view']=='suffix')
    def sub(what,key):
        return next(e for e in subset if e['stream']==what and e['view']==key)
    w=sub('worker','all')
    assert w['overlap']==[431,428][k] and w['overlap_scan']==w['overlap'] and w['overlap_simple']==0
    assert (w['pass'],w['fail'])==(216,216) and w['simple']==[1,3][k]
    w1=sub('worker','one')
    assert (w1['overlap'],w1['overlap_scan'])==[(2588,1726),(2568,1712)][k]
    assert (w1['simple'],w1['scan'])==[(3,1729),(17,1731)][k]
    assert all(not x['appops'] and x['starts']==x['observer']==864 for x in result['streams'])
    assert [v['scan'] for v in result['accuracy'] if v['session'] and v['stream']=='observer' and v['view']=='all']==[[138,138,141],[60,62,51]][k]
    assert (sub('observer','all')['FP'],sub('observer','all')['FF'])==(k,0)
    assert sub('observer','suffix')['FP']==[864,863][k]
    assert sub('observer','suffix')['read']==1080
    ties=Counter()
    for s in (1,2,3):
        time,req,events,_=study['overlap',s]
        for group,attempts in req.items():
            for key in ('start_ns','end_ns','eager_ns'):
                if len({a[key] for a in attempts})!=len(attempts):
                    ties[key]+=1
            # Validate that the notification times admit at least one outcome-preserving
            # matching to earlier publisher timestamps, without identifying calls.
            for label in ('R','D'):
                sent=sorted(a['eager_ns'] for a in attempts if a['outcome']==label)
                seen=sorted(a['arrival_ns'] for a in events[group] if a['outcome']==label)
                assert len(sent)==len(seen) and all(i<j for i,j in zip(sent,seen))
    assert ties==[Counter(start_ns=1,end_ns=4),Counter()][k]
    detail=rows(ROOT/'results'/site/'projections.csv')
    assert all(r['scan']=='unknown' or r['scan']==r['truth'] for r in detail)
    errors=[r for r in detail if r['view']=='all' and r['truth']!=r['first']]
    assert len(errors)==k
    intact=[r for r in detail if r['view']=='all' and r['stream']=='observer']
    assert len(intact)==432 and sum(r['truth']==r['first'] for r in intact)==432-k
    undecided=[r for r in intact if r['scan']=='unknown']
    assert len(undecided)==[15,259][k]
    for r in undecided:
        _,req,events,_=study['overlap',r['session']]
        group=r['cycle']
        third=sorted(a['start_ns'] for a in req[group])[2]
        notices=sorted(events[group],key=lambda x:x['arrival_ns'])
        assert third < notices[1]['arrival_ns']
        assert r['h']==r['width'] and {n['outcome'] for n in notices[:r['h']]}=={'D','R'}
    if not k:
        pair=sorted(study['overlap',2][1][95],key=lambda a:a['start_ns'])
        assert pair[0]['start_ns']==pair[1]['start_ns']<pair[2]['start_ns']
        assert pair[0]['outcome']==pair[1]['outcome']=='R'
    if k:
        case=errors[0]
        assert (case['session'],case['cycle'],case['stream'],case['h'],case['scan'])==(3,4,'observer',8,'unknown')
        _,req,events,_=study['overlap',3]
        calls=sorted(req[4],key=lambda r:r['start_ns'])
        start=calls[0]['start_ns']
        assert calls[0]['id']==2 and ''.join(r['outcome'] for r in calls)=='RRDDDDDD'
        assert ''.join(r['outcome'] for r in events[4])=='DRRDDDDD'
        eager=sorted(calls,key=lambda r:r['eager_ns'])
        assert ''.join(r['outcome'] for r in eager)=='RRDDDDDD'
        assert [round((r['eager_ns']-start)/1e6,3) for r in eager[:3]]==[11.107,11.161,11.447]
        assert [round((r['arrival_ns']-start)/1e6,3) for r in events[4][:3]]==[14.307,14.595,14.800]
        assert round((calls[1]['end_ns']-start)/1e6,3)==8.822
    for stream in ('worker','eager','observer'):
        assert sub(stream,'all')['n']==432 and sub(stream,'one')['n']==2592
    cost=result['cost']
    assert all(v['n']==432 for v in cost if v['session']==0)
    flag=[v['delta_ms'] for v in cost if v['arm']=='flag']
    assert min(flag)<0<max(flag)
    assert round(flag[0],3)==[.033,.063][k]
    paired=rows(ROOT/'results'/site/'pairs_ns.csv')
    assert len(paired)==432
    assert round(st.median(r['sync']-r['off'] for r in paired)/1e6,3)==[2.999,1.894][k]
    return meta['apk']

if __name__=='__main__':
    if not __debug__:raise RuntimeError('Assertions required')
    assert check('p8')==check('p11')
    print('Verified both study devices, pilot exclusion, 31,104 matching checks, tie cases, paired logs and observer example.')
