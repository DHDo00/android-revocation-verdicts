"""Offline cross-device checks. Run python3 -B -m cross.replay from the archive root."""
from collections import Counter
from pathlib import Path
import hashlib
import json

import verdict
from paired.certify import crosscheck,decide
from pixel import audit_phone
from p11 import timing

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
RESULTS=HERE/'results'
SYNC=HERE/'p11_sync'

def check(folder):
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    def load(path):
        return json.loads(path.read_text())
    m=load(folder/'manifest.json')
    z=load(folder/'receipts.json')
    original=ROOT/'pixel/capture'/'manifest.json'
    source=ROOT/'pixel'
    ref=load(original)
    assert m['phase']=='sync' and m['original_sha256']==digest(original)
    assert m['apk']==ref['apk'] and m['hashes']==ref['hashes']
    assert set(m['extension'])=={'cross/PROTOCOL.md','cross/collect.py','paired/testlab/collect.py','p11/collect.py'}
    commitments=load(ROOT/'host_commitments.json')
    for name,h in m['extension'].items():
        assert h==commitments[name]
    for name,h in m['hashes'].items():
        if name in ('collect.py','PROTOCOL.md'):
            assert h==commitments['pixel/'+name]
        else:
            assert digest(source/name)==h,name
    for name,h in z['files'].items():
        assert digest(folder/name)==h,name
    d=m['device']
    assert d['selinux']=='Enforcing' and d['sys.boot_completed']=='1'
    assert d['ro.product.model']=='Pixel 11' and d['ro.build.version.sdk']=='37'
    assert 'boot_count' not in d  # Omitted from the public device profiles.
    assert d==load(ROOT/'paired/evidence/p11/manifest.json')['device']
    assert z['remaining']=='' and z['removed']=={'owner':'Success','client':'Success'}
    assert len(z['sessions'])==3
    prev=m['start']
    for s,(begin,end,reply,*extra) in enumerate(z['sessions'],1):
        assert prev<begin<end<z['end']
        prev=end
        assert not extra and 'INSTRUMENTATION_CODE: -1' in reply
        assert f'session={s} cycles=126 tickets=950 ends=950' in reply
    assert all(z['installed'][k][0]==m['apk'][k] for k in ('client','owner'))
    return z

def deletion_replay():
    # Post hoc sensitivity test. Drop one end, keeping all starts and no TIDs.
    result=[]
    for model,capture in (('Pixel 8',ROOT/'pixel/capture'),('Pixel 11',SYNC)):
        cases=[]
        for s in range(1,4):
            groups={}
            for row in timing.read(capture/f'requests{s}.csv'):
                if row['mode']=='barrier' and row['phase']=='R':
                    groups.setdefault(int(row['cycle']),[]).append(row)
            assert len(groups)==60
            for i,group in groups.items():
                w=len(group)
                assert all(int(r['width'])==w and r['outcome']=='java.lang.SecurityException' for r in group)
                starts=sorted((int(r['start_ns']),0) for r in group)
                ends=sorted((int(r['end_ns']),0) for r in group)
                h,absent=crosscheck(starts,ends)
                assert not absent
                for j in range(w):
                    kept=ends[:j]+ends[j+1:]
                    cert=decide(crosscheck(starts,kept),['D']*len(kept))
                    assert cert==('D' if j>=h else 'unknown')
                    cases.append(dict(phone=model,session=s,cycle=i,width=w,h=h,
                                      deleted_rank=j+1,decision=cert))
        result.extend(cases)
        affected={(r['session'],r['cycle']) for r in cases if r['decision']=='D'}
        assert len(cases)==840
        print(model,'single omissions still certified:',sum(r['decision']=='D' for r in cases),
              'of',len(cases),'in',len(affected),'bursts')
    timing.save('sync_deletions.csv',result,RESULTS)

def main():
    if not __debug__: raise SystemExit('Use assertions')
    print('Cross-device: Pixel 11 synchronous')
    RESULTS.mkdir(exist_ok=True)
    audit_phone.analyze(SYNC,check(SYNC),RESULTS)
    rows=verdict.synchronous(SYNC,'p11_synchronous.csv')
    reference={(int(r['session']),int(r['cycle'])):r for r in timing.read(RESULTS/'bursts.csv')}
    for row in rows:
        burst=reference[row['session'],row['cycle']]
        assert row['rank']==int(burst['first_rank'])
        assert row['time_forced']==(int(burst['possible'])==1)
    original=timing.read(ROOT/'data/synchronous.csv')
    assert [(int(r['session']),int(r['cycle']),r['mode'],int(r['width'])) for r in original]==[
        (r['session'],r['cycle'],r['mode'],r['width']) for r in rows]
    for w in (2,4,8):
        part=[r for r in rows if r['mode']=='barrier' and r['width']==w]
        assert Counter(r['session'] for r in part)=={1:20,2:20,3:20}
        print('Pixel 11 concurrent width',w, 'rank histogram',sorted(Counter(r['rank'] for r in part).items()))
    deletion_replay()
    print('Cross-device replay: synchronous schedules and single deletions checked.')

if __name__=='__main__':
    main()
