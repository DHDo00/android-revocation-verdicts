"""Replay the CTS helper under its documented occurrence contract. No live device."""
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime,timezone
import os,subprocess,hashlib,json,sys,csv
def prepare(rep,out):
    lines=[]
    for site in ['phone','p11','virtual']:
        for sid in (1,2,3):
            bursts=defaultdict(list)
            ids={}
            log=rep/f'paired/evidence/{site}/logcat{sid}.txt'
            for raw in log.read_text().splitlines()[1:]:
                date,clock,rest=raw.split(" ",2)
                message=rest.split("SEC27Probe: ")[1]
                tag,group,ch,ns,y,flag=message.split('|')
                if ch not in ('S','E'):continue
                if group not in ids:
                    assert ch=='S'
                    ids[group]=tag+'|'+group+'|S|'
                when=datetime.strptime("2000-"+date+" "+clock,'%Y-%m-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc)
                stamp=f'{int(when.timestamp())}.{when.microsecond:06d}'
                bursts[group].append(stamp+' '+rest)
            for group,events in bursts.items():
                assert all('|A|' not in e and '|B|' not in e for e in events)
                lines.append('\t'.join([site,str(sid),group,ids[group]]+events))
    assert len(lines)==1296
    (out/'inspector-input.tsv').write_text('\n'.join(lines)+'\n')
def evaluate(rep,out):
    counts=Counter()
    with open(out/'inspector.csv') as f:
        actual={(r['platform'],int(r['session']),r['group']):(r['observed_D']=='true',r['observed_R']=='true') for r in csv.DictReader(f)}
    assert len(actual)==1296
    for site in ['phone','p11','virtual']:
        for sid in (1,2,3):
            grouped=defaultdict(list)
            with (rep/f'paired/evidence/{site}/requests{sid}.csv').open() as f:
                for r in csv.DictReader(f): grouped[r['cycle']].append(r)
            for group,rs in grouped.items():
                labels=[r['outcome'] for r in sorted(rs,key=lambda v:int(v['start_ns']))]
                result=actual[site,sid,group]
                assert result==('D' in labels,'R' in labels)
                counts['groups']+=1
                counts['contains_both']+=int(all(result))
                counts['any_D']+=int(result[0])
                counts['any_D_probe_R']+=int(result[0] and labels[0]=='R')
    return dict(counts)
def run(rep,out,tree):
    out.mkdir(exist_ok=True,parents=True)
    prepare(rep,out)
    tf=tree/'tools/tradefederation/prebuilts/filegroups/tradefed'
    binaries=tree/'prebuilts/jdk/jdk21/linux-x86/bin'
    base=tree/'platform_testing/libraries/compatibility-common-util/src/com/android/compatibility/common/util'
    files=[base/'LogcatInspector.java',base/'StreamUtil.java']
    jar=tf/'tradefed.jar'
    hashes={str(f.relative_to(tree)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files+[jar]}
    (out/'inspector-hashes.json').write_text(json.dumps(hashes,indent=2)+'\n')
    classes=out/'classes'
    classes.mkdir(exist_ok=True)
    cp=os.pathsep.join(map(str,[classes,jar]))
    here=Path(__file__).resolve().parent
    subprocess.run([binaries/'javac','-proc:none','-cp',cp,'-d',classes,*files,here/'InspectorReplay.java'],check=True)
    subprocess.run([binaries/'java','-ea','-cp',cp,'InspectorReplay',out],check=True)
    print(evaluate(rep,out))
if __name__=='__main__':
    run(*[Path(a).resolve() for a in sys.argv[1:]])
