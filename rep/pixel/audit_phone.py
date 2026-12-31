"""Offline replay only. Verify the Android study against client and owner records."""
import csv, hashlib, json
from pathlib import Path
from collections import Counter

ROOT=Path(__file__).resolve().parent
D=ROOT/'capture'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def table(p):
    with p.open() as f:return list(csv.DictReader(f))
def write(dest,name,rows):
    with (dest/(name+'.csv')).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def order(s):
    # java.util.Random.nextInt and Collections.shuffle for lists of length six.
    state=(270000+s)^0x5deece66d
    for _ in range(20):
        a=[2,4,8,-2,-4,-8]
        for n in range(6,1,-1):
            while True:
                state=(state*0x5deece66d+11)&((1<<48)-1);bits=state>>17
                if (n & (n-1))==0:j=(bits*n)>>31;break
                j=bits%n
                if bits-j+n-1<2**31:break
            a[n-1],a[j]=a[j],a[n-1]
        yield from a
def endpoint_audit(a,b):
    # Post hoc: only the two independently sorted time streams are observable.
    starts=sorted(int(r['start_ns']) for r in a)
    ends=sorted(int(r['end_ns']) for r in b)
    n=len(starts)
    assert len(set(starts+ends))==2*n
    # First balanced prefix. Match the first start to each proposed end;
    # test the remaining edges by earliest-to-earliest assignment.
    prefix=next((j for j in range(1,n) if ends[j-1]<starts[j]),n)
    possible=[]
    for k in range(n):
        right=ends[:k]+ends[k+1:]
        if starts[0]<ends[k] and all(t<u for t,u in zip(starts[1:],right)):
            possible.append(k+1)
    assert possible==list(range(1,prefix+1))
    return prefix,int(starts[-1]<ends[0])

def audit():
    assert __debug__
    m=json.loads((D/'manifest.json').read_text()); rec=json.loads((D/'receipts.json').read_text())
    for folder,entries in [(D,rec['files']),(ROOT,m['hashes'])]:
        for name,h in entries.items():
            if folder==ROOT and name in ('collect.py','PROTOCOL.md'):
                assert h==json.loads((ROOT.parent/'host_commitments.json').read_text())['pixel/'+name]
            else:
                assert sha(folder/name)==h,name
    assert m['device']['ro.product.vendor.device']=='shiba' and m['device']['ro.build.version.release']=='16'
    assert rec['remaining']=='' and rec['removed']=={'owner':'Success','client':'Success'}
    assert all(rec['installed'][p][0]==m['apk'][p] for p in ('owner','client'))
    assert len(rec['sessions'])==3 and m['start']<rec['sessions'][0][0]<rec['sessions'][-1][1]<rec['end']
    analyze(D,rec,ROOT)

def analyze(capture,rec,dest):
    uid={k:v[1].split('uid:')[1] for k,v in rec['installed'].items()}
    assert len(set(uid.values()))==2
    bursts=[];sums=[];pids=set();owners=set(); xc=yc=0
    for s in range(1,4):
        rr=table(capture/f'requests{s}.csv'); cc=table(capture/f'checks{s}.csv')
        assert len(rr)==950 and len(cc)==508 and all(int(r['session'])==s for r in rr+cc)
        assert rec['sessions'][s-1][2]==(capture/f'instrument{s}.txt').read_text().strip()
        assert len({r['client_pid'] for r in cc})==len({r['owner_pid'] for r in cc})==1
        pids.add(cc[0]['client_pid']);owners.add(cc[0]['owner_pid'])
        assert all(r['client_uid']==uid['client'] and r['owner_uid']==uid['owner'] for r in cc)
        for key,stamp in [('ticket','start_ns'),('rank','end_ns')]:
            a=sorted(rr,key=lambda r:int(r[key]))
            assert [int(r[key]) for r in a]==list(range(1,951))
            times=[int(r[stamp]) for r in a]
            assert times==sorted(set(times)),(s,stamp,'tie or reversal')
        assert all(int(r['start_ns'])<int(r['end_ns']) for r in rr)
        # Mirror the six native control cycles in src/Run.java.
        plan=[('Y' if p=='Y' else 'X',p) for c in range(1,7)
              for p in ('ARYRS' if (s+c)%2 else 'ARRYS')]
        assert plan==[(r['obj'],r['phase']) for r in rr[:30]]
        for row in rr:
            if row['phase']=='R':
                assert (row['outcome'],row['bytes'],row['sha256'])==('java.lang.SecurityException','0','-'),row
            else:
                fixture=bytes((i*31+ord(row['obj']))&255 for i in range(911))
                assert (row['outcome'],row['bytes'],row['sha256'])==('read','911',hashlib.sha256(fixture).hexdigest()),row
        def checkpoint(row,phase,op,x,y,px,py):
            assert (row['phase'],*[int(row[t]) for t in ['code','x_count','y_count','x_permission','y_permission']])==(phase,op,x,y,px,py),row
        checkpoint(cc[0],'reset',2,xc,yc,-1,-1);checkpoint(cc[1],'ready',4,xc,yc,-1,0)
        off=0;prev=0
        for c,v in enumerate([2]*6+list(order(s)),1):
            mode='core' if c<=6 else ('serial' if v>0 else 'barrier')
            n=abs(v);block=(c-1)//6
            rc=rr[off:off+n+3];log=cc[4*c-2:4*c+2]
            assert all((int(r['block']),int(r['cycle']),r['mode'],int(r['width']))==(block,c,mode,n) for r in rc+log)
            checkpoint(log[0],'grant',1,xc,yc,0,0)
            checkpoint(log[1],'revoke',2,xc+1,yc,-1,0)
            checkpoint(log[2],'restore',1,xc+1,yc+1,0,0)
            xc+=2;yc+=1
            checkpoint(log[3],'end',3,xc,yc,0,0)
            assert all((r['obj']=='Y')==(r['phase']=='Y') for r in rc)
            if block:assert ''.join(r['phase'] for r in rc)=='A'+'R'*n+'YS'
            rset=[r for r in rc if r['phase']=='R'];assert len(rset)==n
            assert len({r['tid'] for r in rset})==(n if mode=='barrier' else 1)
            assert min(int(r['start_ns']) for r in rc)>prev
            prev=max(int(r['end_ns']) for r in rc)
            a=sorted(rset,key=lambda r:int(r['ticket']));b=sorted(rset,key=lambda r:int(r['rank']))
            assert sorted(r['ticket'] for r in rset)==sorted(r['rank'] for r in rset)
            assert sorted(int(r['ticket']) for r in rc)==list(range(off+1,off+n+4))
            nonserial=any(int(v['start_ns'])<int(u['end_ns']) for u,v in zip(a,a[1:]))
            rank=b.index(a[0])+1
            initial=min(rset,key=lambda r:int(r['start_ns']))
            alt=1+sum(int(r['end_ns'])<int(initial['end_ns']) for r in rset)
            assert rank==alt and (rank==1 or nonserial)
            possible,all_started=endpoint_audit(a,b)
            assert 1<=rank<=possible
            bursts.append(dict(session=s,block=block,cycle=c,mode=mode,width=n,overlap=int(nonserial),
                possible=possible,all_started=all_started,
                first_ticket=a[0]['ticket'],first_end_ticket=b[0]['ticket'],first_rank=rank,wrong=int(rank!=1),
                end_order=' '.join(str(a.index(e)+1) for e in b)))
            off+=n+3
        checkpoint(cc[-2],'closeX',2,xc,yc,-1,0);checkpoint(cc[-1],'closeY',5,xc,yc,-1,-1)
        assert off==950
        for mode,n in [('core',2)]+[(t,k) for t in ('serial','barrier') for k in (2,4,8)]:
            subset=[r for r in bursts if (r['session'],r['mode'],r['width'])==(s,mode,n)]
            rows=[r for r in rr if (r['mode'],int(r['width']))==(mode,n)]
            assert len(subset)==(6 if mode=='core' else 20)
            sums.append(dict(session=s,mode=mode,width=n,bursts=len(subset),opens=len(rows),
                reads=sum(r['outcome']=='read' for r in rows),exceptions=sum(r['phase']=='R' for r in rows),
                overlap=sum(r['overlap'] for r in subset),mismatch=sum(r['wrong'] for r in subset),
                **{'rank'+str(j):sum(r['first_rank']==j for r in subset) for j in range(1,9)}))
    assert len(pids)==3 and len(owners)==1
    dest.mkdir(exist_ok=True)
    write(dest,'bursts',bursts);write(dest,'summary',sums)
    print('Three client PIDs, same owner, sorted endpoint times have no ties. Verified receipts and hashes.')
    print('Open calls, reads, SecurityExceptions, callback counts X/Y:',*[sum(r[x] for r in sums) for x in ('opens','reads','exceptions')],xc,yc)
    for mode in ('core','serial','barrier'):
        print(mode,'post-hoc candidates',Counter((r['width'],r['possible'],r['all_started']) for r in bursts if r['mode']==mode))
        print(mode,Counter(r['first_rank'] for r in bursts if r['mode']==mode), 'overlap',sum(r['overlap'] for r in bursts if r['mode']==mode))
if __name__=='__main__':audit()
