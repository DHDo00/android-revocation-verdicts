"""Offline evidence audit. No Android connection. The SQL rank never sees the schedule."""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import sqlite3

from output_csv import dump
from review.tid_baseline import possible_first_ends, project
from paired.certify import decide, support
from paired.validate import capture

ROOT = Path(__file__).resolve().parent

def csv_rows(path):
    with path.open(newline='') as handle:
        return list(csv.DictReader(handle))

def synchronous(capture_dir=ROOT/'pixel'/'capture',table='synchronous.csv'):
    groups = defaultdict(list)
    for s in range(1,4):
        for r in csv_rows(capture_dir/f'requests{s}.csv'):
            if r['mode'] in ('serial','barrier') and r['phase']=='R':
                groups[s,int(r['cycle'])].append(r)
    assert len(groups)==360
    out=[]
    for (s,group),rows in sorted(groups.items()):
        ordered=sorted(rows,key=lambda x:int(x['ticket']))
        first=ordered[0]
        mode=first['mode']
        width=int(first['width'])
        assert len(rows)==width and all(r['outcome']=='java.lang.SecurityException' for r in rows)
        st,en=project(rows,True)
        a,b=project(rows,False)
        t=[x for x,_ in sorted(a)]
        u=[x for x,_ in sorted(b)]
        assert len(set(t+u))==2*width and t==[int(r['start_ns']) for r in ordered]
        possible=possible_first_ends(a,b)
        tids=possible_first_ends(st,en)
        target=int(first['end_ns'])
        assert target in possible and tids=={target}
        sup=support(t,u)
        assert sup==(len(possible),False) and possible==set(u[:sup[0]])
        assert decide(sup,['D']*width)=='D'
        # Independent within-thread order join, before consulting ticket associations.
        rest=sorted(en)
        pairs={}
        for start,lane in sorted(st):
            end=next(pair for pair in rest if pair[1]==lane and pair[0]>start)
            pairs[start]=end[0]
            rest.remove(end)
        correct=sum(pairs[int(r['start_ns'])]==int(r['end_ns']) for r in rows)
        assert correct==width
        out.append(dict(session=s,cycle=group,mode=mode,width=width,rank=1+u.index(target),
                        earliest_correct=int(u[0]==target),time_forced=int(len(possible)==1),
                        tid_forced=int(len(tids)==1),pairs_correct=correct,verdict='D'))
    dump(table,out)
    for mode in ('serial','barrier'):
        chunk=[r for r in out if r['mode']==mode]
        print(mode,len(chunk),'correct earliest / time unique / TID unique / TID pairs',
              *(sum(r[k] for r in chunk) for k in ('earliest_correct','time_forced','tid_forced','pairs_correct')))
        assert len(chunk)==180 and sum(r['pairs_correct'] for r in chunk)==840
        if mode=='serial':
            assert all(r['earliest_correct'] and r['time_forced'] for r in chunk)
    if table!='synchronous.csv':
        return out
    barrier=[r for r in out if r['mode']=='barrier']
    assert sum(r['earliest_correct'] for r in barrier)==95 and not any(r['time_forced'] for r in barrier)
    # Export the measured nested intervals in microseconds, without rounding to ms.
    rr=sorted(groups[1,24],key=lambda v:int(v['ticket']))
    zero=int(rr[0]['start_ns'])
    spans=[dict(ticket=r['ticket'],tid=r['tid'],start_us=f"{(int(r['start_ns'])-zero)/1000:.3f}",
                end_us=f"{(int(r['end_ns'])-zero)/1000:.3f}") for r in rr]
    assert [r['ticket'] for r in spans]==['165','166']
    dump('intervals.csv',spans)
    print(spans)

def query_audit():
    query=(ROOT/'first_survivor.sql').read_text()
    report=[]
    for site in ('phone','virtual','p11'):
        groups=list(capture(site))
        for channel,field in [('E','end_ns'),('A','eager_ns'),('B','batch_ns')]:
            db=sqlite3.connect(':memory:')
            db.executescript('''
                CREATE TABLE receipts(run,burst,PRIMARY KEY(run,burst));
                CREATE TABLE reports(run,burst,stamp,result,role,visible,
                                    PRIMARY KEY(run,burst,stamp));
            ''')
            truth={}
            for _,s,i,_,schedule,w,rr,logs in groups:
                db.execute('INSERT INTO receipts VALUES (?,?)',(s,i))
                truth[s,i]=(schedule,w,int(rr[0][field]),rr[0]['outcome'])
                for stamp,_,label,flag in logs[channel]:
                    target=int(stamp==int(rr[0][field]))
                    if channel=='B':
                        assert target==int(flag)
                        role=int(flag)
                    else:
                        role=target # oracle for applying the deletion mask; never used for selection
                    db.execute('INSERT INTO reports VALUES (?,?,?,?,?,1)',(s,i,stamp,label,role))
            for loss in ('intact','drop_target'):
                if loss=='drop_target':
                    db.execute('UPDATE reports SET visible=0 WHERE role=1')
                rows=list(db.execute(query))
                assert len(rows)==432
                for s,i,stamp,observed,flagstamp,flagged in rows:
                    schedule,w,target,y=truth[s,i]
                    assert stamp is not None
                    if loss=='drop_target':
                        assert stamp!=target and flagged is None and flagstamp is None
                        assert observed==schedule[1]
                    else:
                        assert (flagstamp,flagged)==(target,y)
                    report.append(dict(site=site,channel=channel,session=s,group=i,mode=schedule,width=w,
                         scenario=loss,truth=y,earliest=observed,wrong_link=int(stamp!=target),
                         false_pass=int(y=='R' and observed=='D'),false_fail=int(y=='D' and observed=='R'),
                         retained_B_role=(flagged or 'missing') if channel=='B' else 'not_logged'))
            db.close()
    dump('sql_trials.csv',report)
    summary=[]
    for scope in ('all','DD','RD','DR','RR'):
        for site in ('phone','virtual','p11'):
            for ch in ('E','A','B'):
                for scenario in ('intact','drop_target'):
                    g=[r for r in report if (r['site'],r['channel'],r['scenario'])==(site,ch,scenario)
                       and (scope=='all' or r['mode']==scope)]
                    row=dict(site=site,stream=ch,scenario=scenario,schedule=scope,n=len(g),
                             reads=sum(r['truth']=='R' for r in g),denials=sum(r['truth']=='D' for r in g),
                             **{f:sum(r[f] for r in g) for f in ('wrong_link','false_pass','false_fail')})
                    summary.append(row)
                    if scenario=='drop_target' and scope=='RD':
                        assert row['false_pass']==row['n']==108
                    if scenario=='drop_target' and scope=='all':
                        assert (row['false_pass'],row['false_fail'])==(108,108)
                    if scope=='all' and ch=='B':
                        print(row)
    dump('sql_summary.csv',summary)

if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Use Python without -O')
    synchronous()
    query_audit()
