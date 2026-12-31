"""Import measured Android records, not simulated scheduling data."""
from collections import Counter, defaultdict
from pathlib import Path
import csv, hashlib, json, re, random
ROOT=Path(__file__).resolve().parent
EV=ROOT/'evidence'
OUT=ROOT/'results'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):
    with p.open(newline='') as f:return list(csv.DictReader(f))
def save(name,rows):
    OUT.mkdir(exist_ok=True)
    with (OUT/(name+'.csv')).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader();w.writerows(rows)
def deck(s):
    state=(72600+s)^0x5deece66d
    for b in range(1,13):
        a=[(b,k,w) for k in ('DD','RD','DR','RR') for w in (2,4,8)]
        for n in range(len(a),1,-1):
            while True:
                state=(state*0x5deece66d+11)&((1<<48)-1)
                bits=state>>17
                if n&(n-1)==0:j=bits*n>>31;break
                j=bits%n
                if bits-j+n-1<2**31:break
            a[j],a[n-1]=a[n-1],a[j]
        yield from a

def capture(site):
    d=EV/site
    m=json.loads((d/'manifest.json').read_text())
    z=json.loads((d/'receipts.json').read_text())
    assert z['removed']=={'client':'Success','owner':'Success'} and z['remaining']==''
    assert all(m['apk'][k]==z['installed'][k][0] for k in ('owner','client'))
    uid={k:int(z['installed'][k][1].split('uid:')[1]) for k in ('owner','client')}
    assert len(set(uid.values()))==2 and len(z['sessions'])==3
    for base,items in [(ROOT/'testlab',m['hashes']),(d,z['files'])]:
        for p,h in items.items():
            if base==ROOT/'testlab' and p=='collect.py':
                assert h==json.loads((ROOT.parent/'host_commitments.json').read_text())['paired/testlab/'+p]
            else:
                assert sha(base/p)==h,p
    if site=='p11':
        assert m['phase']=='core'
        assert set(m['extension'])=={'collect.py','PROTOCOL.md'}
        for p,h in m['extension'].items():
            assert h==json.loads((ROOT.parent/'host_commitments.json').read_text())['p11/'+p]
    original=json.loads((EV/'phone/manifest.json').read_text())
    assert m['hashes']==original['hashes'] and m['apk']==original['apk']
    assert m['start']<z['sessions'][0][0]<z['sessions'][-1][1]<z['end']
    digest=hashlib.sha256(bytes((31*i+88)&255 for i in range(911))).hexdigest()
    total=Counter();clients=set()
    for s,(_,__,response,token) in enumerate(z['sessions'],1):
        assert (d/f'instrument{s}.txt').read_text().strip()==response
        assert f"session={s} cycles=144 opens=672" in response
        rows=read(d/f'requests{s}.csv')
        checks=read(d/f'checks{s}.csv')
        pids={int(c['client_pid']) for c in checks}
        assert len(pids)==1 and len({c['owner_pid'] for c in checks})==1
        pid=pids.pop(); clients.add(pid)
        assert len(rows)==672 and len(checks)==577
        assert all(int(c[k+'_uid'])==uid[k] for c in checks for k in uid)
        events=defaultdict(list)
        for line in (d/f'logcat{s}.txt').read_text().splitlines():
            if token not in line:continue
            hit=re.search(r'(\d+)\s+(\d+)\s+I\s+SEC27Probe:\s+'+token+r'\|(\d+)\|([SEAB])\|(\d+)\|([DR-])\|([-01])$',line)
            assert hit and int(hit[1])==pid,line
            events[int(hit[3]),hit[4]].append((int(hit[5]),int(hit[2]),hit[6],hit[7]))
        assert sum(map(len,events.values()))==4*len(rows)
        offset=0;x=int(checks[0]['x_count'])
        def check(c,label,code,state,count):
            assert (c['phase'],int(c['code']),int(c['x_count']),int(c['y_count']))==(label,code,count,0),c
            assert (int(c['x_permission']),int(c['y_permission']))==(0 if state=='R' else -1,-1)
        for i,(block,mode,width) in enumerate(deck(s),1):
            rr=rows[offset:offset+width];offset+=width
            ck=checks[4*i-4:4*i]
            assert all((int(r['session']),int(r['block']),int(r['cycle']),r['mode'],int(r['width']))==(s,block,i,mode,width) for r in rr+ck)
            check(ck[0],'reset',1,'R',x)
            check(ck[1],'first',2 if mode[0]=='D' else 1,mode[0],x)
            check(ck[2],'rest',2 if mode[1]=='D' else 1,mode[1],x+int(rr[0]['outcome']=='R'))
            x+=sum(r['outcome']=='R' for r in rr)
            check(ck[3],'end',3,mode[1],x)
            for j,r in enumerate(rr):
                assert int(r['id'])==j+1
                a,e,b,c=(int(r[k+'_ns']) for k in ('start','end','eager','batch'))
                assert a<e<min(b,c) and r['start_tid']==r['end_tid']
                assert j==0 or int(rr[0]['end_ns'])<a
                got=r['outcome']
                assert (got,int(r['bytes']),r['sha256']) in [('R',911,digest),('D',0,'-')]
                total[got]+=1
                total['deviation']+=got!=mode[min(j,1)]
            data={}
            for channel,prefix in zip('SEAB',('start','end','eager','batch')):
                actual=events[i,channel]
                truth=[(int(r[prefix+'_ns']),int(r[prefix+'_tid']),r['outcome'] if channel!='S' else '-',str(int(j==0)) if channel=='B' else '-') for j,r in enumerate(rr)]
                assert sorted(actual)==sorted(truth),(site,s,i,channel,actual,truth)
                assert len({item[0] for item in actual})==width
                data[channel]=sorted(actual)
            assert max(v[0] for v in data['E'])<data['B'][0][0]
            yield site,s,i,block,mode,width,rr,data
        check(checks[-1],'close',2,'D',x)
        assert offset==len(rows)
    print(site,total,'PIDs',len(clients))
    assert len(clients)==3
if __name__=='__main__':
    assert __debug__
    import sys
    for site in sys.argv[1:]:print('bursts',len(list(capture(site))))
