"""Run only on a dedicated, authorized owner-user lab phone. No adb serial saved."""
import hashlib,json,sys,subprocess,secrets,time,re
from datetime import datetime,timezone
from pathlib import Path
root=Path(__file__).resolve().parent
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,obj): p.write_text(json.dumps(obj,indent=2)+'\n')
def stamp():return datetime.now(timezone.utc).isoformat()
def pkg(k):return 'org.sec27.duet.'+k
def run(transport,site,stage,build,d):
    assert __debug__ and transport.isdigit() and stage in ('pilot','study')
    target={'p8':['shiba','Pixel 8','16','userdebug'],'p11':['cubs','Pixel 11','17','user']}[site]
    cmd=['adb','-t',transport]
    def adb(*args,binary=False):
        a=subprocess.run(cmd+list(map(str,args)),capture_output=True,timeout=210)
        if a.returncode:raise RuntimeError(a.stderr.decode()[:200])
        return a.stdout if binary else a.stdout.decode().strip()
    def sh(*args):return adb('shell',*args)
    def ident():
        rec={p:sh('getprop',p) for p in ('ro.product.vendor.device','ro.product.vendor.model','ro.build.version.release','ro.build.type','ro.build.version.sdk','ro.build.id','sys.boot_completed')}
        assert list(rec.values())[:4]==target and rec['sys.boot_completed']=='1'
        rec.update(selinux=sh('getenforce'),user=sh('am','get-current-user'),boot=sh('settings','get','global','boot_count'))
        assert rec['user']=='0' and rec['selinux']=='Enforcing' and rec['boot'].isdigit()
        return rec
    def installed(k):
        p=sh('pm','path',pkg(k)).removeprefix('package:')
        assert re.fullmatch('/data/app/[^ ]+/base.apk',p)
        return sh('sha256sum',p).split()[0]
    def remaining():return sh('pm','list','packages','-u','org.sec27.duet')
    ks=('owner','client')
    assert not remaining()
    m=dict(stage=stage,site=site,start=stamp(),device=ident(),
           apk={k:sha(build/(k+'.apk')) for k in ks},
           source={str(p.relative_to(root)):sha(p) for p in [root/'build.sh',root/'PLAN.md',root/'collect.py',*sorted((root/'src').glob('*'))]})
    d.mkdir(parents=True,exist_ok=False)
    save(d/'manifest.json',m)
    log={'installed':{},'removed':{},'runs':[]}
    owned=[]
    try:
        for k in ks:
            assert not sh('pm','list','packages','-u',pkg(k))
            msg=adb('install','--no-streaming','--user','0',build/(k+'.apk'))
            assert 'Success' in msg,msg
            owned.append(k)
            assert installed(k)==m['apk'][k]
            log['installed'][k]=sh('pm','list','packages','-U',pkg(k))
        assert len({x.split('uid:')[-1] for x in log['installed'].values()})==2
        for phase in ['overlap','cost']:
            out=d/phase
            out.mkdir()
            for session in ([0] if stage=='pilot' else [1,2,3]):
                assert ident()==m['device']
                token=secrets.token_hex(8)
                st=stamp()
                watch=None
                with (out/f'log{session}.txt').open('wb') as f:
                    try:
                        if phase=='cost':
                            watch=subprocess.Popen(cmd+['logcat','-b','main','-v','raw','-T','1','SEC27Duet:I','*:S'],stdout=f,stderr=subprocess.DEVNULL)
                            time.sleep(.6)
                            assert watch.poll() is None
                        reply=sh('am','instrument','-w','-r','-e','phase',phase,'-e','session',str(session),'-e','token',token,pkg('client')+'/.Run')
                        time.sleep(.5)
                    finally:
                        if watch is not None:
                            watch.terminate()
                            watch.wait(timeout=10)
                lf=out/f'log{session}.txt'
                lf.write_bytes(b''.join(row for row in lf.read_bytes().splitlines(True) if row.startswith(token.encode()+b'|')))
                (out/f'instrument{session}.txt').write_text(reply+'\n')
                print(site,phase,reply[:580],flush=True)
                assert 'INSTRUMENTATION_CODE: -1' in reply and 'receipt=' in reply
                names=['requests','checks','timing']+(['observers','appops'] if phase=='overlap' else ['ledger'])
                for stem in names:
                    name=stem+str(session)+('.bin' if stem=='ledger' else '.csv')
                    raw=adb('exec-out','run-as',pkg('client'),'cat','files/'+name,binary=True)
                    assert raw and not raw.startswith(b'run-as:')
                    (out/name).write_bytes(raw)
                log['runs'].append(dict(phase=phase,session=session,token=token,start=st,finish=stamp()))
                assert ident()==m['device']
    finally:
        for k in reversed(owned):
            try:
                if installed(k)!=m['apk'][k]:raise RuntimeError('changed package')
                log['removed'][k]=adb('uninstall',pkg(k))
            except Exception as e:
                log['removed'][k]=str(e)
        log['end']=stamp()
        log['remaining']=remaining()
        log['files']={str(p.relative_to(d)):sha(p) for p in sorted(d.rglob('*')) if p.is_file()}
        save(d/'receipts.json',log)
        print(site,'cleanup',log['removed'],'remaining',bool(log['remaining']),flush=True)
        assert not log['remaining'] and all(log['removed'][k]=='Success' for k in ks)
if __name__=='__main__':
    if not __debug__:raise RuntimeError('Assertions required')
    t,site,stage,build,d=sys.argv[1:]
    run(t,site,stage,root/build,root/d)
