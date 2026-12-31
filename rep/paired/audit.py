"""Log-only prefix audit of one lab group. Never reads grants, flags, or the private record."""
from pathlib import Path
import argparse
import json
import re
from certify import support, decide

def load(path, channel):
    groups = {}
    session = set()
    for line in Path(path).read_text().splitlines():
        if 'SEC27Probe:' not in line:
            continue
        message=line.split('SEC27Probe:',1)[1].strip()
        match = re.fullmatch(r'([a-f0-9]{16})\|(\d+)\|([SEAB])\|(\d+)\|([DR-])\|[^|]+',message)
        if not match:
            raise ValueError('Malformed SEC27Probe event')
        run,group,site,t,y=match.groups()
        if site not in ('S',channel):
            continue
        session.add(run)
        if (site=='S') != (y=='-'):
            raise ValueError('Unexpected label')
        starts,reports=groups.setdefault(int(group),([],[]))
        if site=='S':
            starts.append(int(t))
        else:
            reports.append((int(t),y))
    if len(session)!=1:
        raise ValueError('Supply one nonempty session')
    return groups

def certify_group(starts,reports,width):
    s=sorted(starts)
    en=sorted(reports)
    t=[x for x,y in en]
    labels=[y for x,y in en]
    if len(s)!=width or width<1:
        raise ValueError('Need all planned starts')
    if set(labels)-{'D','R'}:
        raise ValueError('Need D/R outcomes')
    sup=support(s,t)
    verdict=decide(sup,labels)
    if sup is None:
        return dict(verdict=verdict,first_invalid_end=next(j for j,x in enumerate(t,1)
                                                           if j>width or x<=s[j-1]))
    p,absence=sup
    # One witness per possible answer. Entry j is the 1-based start assigned to report j.
    histories={}
    for k in range(1,p+1):
        if labels[k-1] not in histories:
            histories[labels[k-1]]=list(range(2,k+1))+[1]+list(range(k+1,len(t)+1))
    if absence:
        histories['missing']=list(range(2,len(t)+2))
    return dict(verdict=verdict,candidates=p,absence_possible=absence,
                starts_ns=s,reports=en,example_end_to_start=histories)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file')
    parser.add_argument('stream',choices=['E','A','B'])
    parser.add_argument('group',type=int)
    parser.add_argument('width',type=int,help='trusted number of planned starts')
    args=parser.parse_args()
    try:
        s,r=load(args.file,args.stream)[args.group]
        result=certify_group(s,r,args.width)
    except (KeyError,ValueError,OSError) as err:
        parser.error(str(err))
    print(json.dumps(result,indent=2))

if __name__=='__main__':
    main()
