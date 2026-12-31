"""Read-only validation of the scoped URI experiment. Python 3.10+, stdlib only."""
from pathlib import Path
from collections import Counter, defaultdict
import csv, json, struct, hashlib, sys

ROOT=Path(__file__).resolve().parent
digest=hashlib.sha256(bytes((i*31+ord('X'))&255 for i in range(911))).hexdigest()
ARMS=('off','plain','flag','ram','sync','full')
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def rows(file):
    with file.open(newline='') as stream:
        return [{k:int(v) if v.lstrip('-').isdigit() and k!='sha256' else v for k,v in row.items()}
                for row in csv.DictReader(stream)]
def groups(data):
    out=defaultdict(list)
    for r in data:out[r['cycle']].append(r)
    return out

def check(root,session,phase,token,site):
    d=root/phase
    def read(k):return rows(d/f'{k}{session}.csv')
    paired=phase=='overlap'
    pilot=session==0
    totals=(4 if pilot else 144) if paired else (72 if pilot else 936)
    timings=read('timing')
    req=groups(read('requests'))
    ctrl=groups(read('checks'))
    obs=groups(read('observers')) if paired else {}
    notes=read('appops') if paired else []
    assert len(timings)==totals==len(ctrl)==len(req)
    assert not set(obs)-set(req)
    reply=(d/f'instrument{session}.txt').read_text()
    attempts=sum(len(x) for x in req.values())
    notifs=sum(len(x) for x in obs.values())
    signature=f'session={session} cycles={totals} opens={attempts} notifications={notifs} notes={len(notes)}'
    assert signature in reply and 'INSTRUMENTATION_CODE: -1' in reply
    assert attempts==((24 if pilot else 864) if paired else (336 if pilot else 4368))
    active=0
    prev=None
    last=0
    expected=[]
    binary=bytearray()
    combos=Counter()
    uids=set()
    for j,z in enumerate(timings,1):
        assert z['cycle']==j and z['session']==session
        w=z['width']; mode=z['mode']; arm=z['policy']
        combos[z['block'],mode,w,arm]+=1
        calls=req[j]
        assert [e['id'] for e in calls]==list(range(1,w+1))
        assert all(r[k]==z[k] for k in ('session','block','cycle','width','mode') for r in ctrl[j]+calls)
        f=2 if paired else 1
        count=sum(e['outcome']=='R' for e in calls)
        checks=ctrl[j]
        assert [c['phase'] for c in checks]==['reset','first','rest','end']+(['close'] if j==totals else [])
        assert [c['code'] for c in checks]==[1,1 if mode[0]=='R' else 2,1 if mode[1]=='R' else 2,3]+([2] if j==totals else [])
        assert [c['x_permission'] for c in checks]==[0,0 if mode[0]=='R' else -1,0 if mode[1]=='R' else -1,0 if mode[1]=='R' else -1]+([-1] if j==totals else [])
        current=checks[0]['x_count']
        if prev is not None:assert current==prev
        prev=current+count
        assert [c['x_count'] for c in checks]==[current,current,current+f*(mode[0]=='R'),prev]+([prev] if j==totals else [])
        for c in checks:
            assert c['owner_uid']!=c['client_uid'] and c['owner_pid']!=c['client_pid']
            assert c['y_permission']==-1 and c['y_count']==0
            uids.add((c['owner_uid'],c['client_uid']))
        assert last<z['begin_ns']<z['transition_ns']<=z['switched_ns']<=z['commit_ns']<=z['finish_ns']
        last=z['finish_ns']
        # Equal ticks do not imply a lost record. A tied earliest set must agree on truth.
        first_tick=min(x['start_ns'] for x in calls)
        assert {x['outcome'] for x in calls if x['start_ns']==first_tick}=={mode[0]}
        for e in calls:
            first=e['id']<=f
            y=e['outcome']
            assert y==mode[0 if first else 1]
            assert (e['bytes'],e['sha256'])==((911,digest) if y=='R' else (0,'-'))
            assert e['start_tid']==e['end_tid']!=e['eager_tid']
            assert z['begin_ns']<=e['start_ns']<=e['call_start']<e['call_end']<=e['end_ns']<=e['eager_ns']<=z['commit_ns']
            assert e['end_ns']<z['transition_ns'] if first else e['start_ns']>z['switched_ns']
            if paired:
                assert e['batch_ns']==e['batch_tid']==0
            else:
                assert max(x['end_ns'] for x in calls)<e['batch_ns']<=z['commit_ns']
            assert e['retained']==(e['start_ns'] if arm in ('ram','sync') else 0)
            if arm in ('flag','plain','full'):
                for k,field in zip('SEAB',['start_ns','end_ns','eager_ns','batch_ns']):
                    if arm!='full' and k!='B':continue
                    line=f"{token}|{j}|{k}|{e[field]}|"+('-' if k=='S' else y)
                    if k=='B' and arm!='plain':line+='|'+str(int(e['id']==1))
                    expected.append(line)
        if arm=='sync':
            binary.extend(struct.pack('>ii'+'q'*w,j,w,*(e['start_ns'] for e in calls)))
        if paired and max(x['call_start'] for x in calls[:2]) < min(x['call_end'] for x in calls[:2]):active+=1
    assert len(uids)==1
    blocks=range(1,2 if pilot else 37) if paired else range(1 if pilot else 13)
    cases=Counter((b,m,w,p) for b in blocks for m in (['RD','DR'] if paired else ['DD','DR','RD','RR'])
                  for w in ([4,8] if paired else [2,4,8]) for p in (['overlap'] if paired else ARMS))
    assert combos==cases
    if not paired:assert binary==(d/f'ledger{session}.bin').read_bytes()
    got=(d/f'log{session}.txt').read_text().splitlines()
    assert Counter(expected)==Counter(got),(site,session,len(expected),len(got))
    print(site,phase,signature,'verified','fd-overlap',active,'loglines',len(got),'file bytes',len(binary))
    return timings,req,obs,notes

def validate(stage,site):
    assert __debug__ and stage in ('pilot','study')
    root=ROOT/stage/site
    m=json.loads((root/'manifest.json').read_text())
    rec=json.loads((root/'receipts.json').read_text())
    assert (m['site'],m['stage'])==(site,stage)
    assert m['device']['ro.product.vendor.device']=={'p8':'shiba','p11':'cubs'}[site]
    assert m['device']['selinux']=='Enforcing' and m['device']['user']=='0'
    for f,h in m['source'].items():assert sha(ROOT/f)==h,f
    assert rec['removed']=={'owner':'Success','client':'Success'} and not rec['remaining']
    for f,h in rec['files'].items():assert sha(root/f)==h,f
    seq=[0] if stage=='pilot' else [1,2,3]
    assert [(x['phase'],x['session']) for x in rec['runs']]==[(p,s) for p in ['overlap','cost'] for s in seq]
    return {(x['phase'],x['session']):check(root,x['session'],x['phase'],x['token'],site) for x in rec['runs']}

if __name__=='__main__':
    if not __debug__:raise RuntimeError('assertions required')
    for site in sys.argv[2:]:validate(sys.argv[1],site)
