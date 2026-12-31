"""A designated-start query over asynchronous completions, with deletion."""
from itertools import combinations, permutations
import math, random

def support(starts, ends):
    """Nondecreasing inputs, all starts, at most one end per start.
    A matched start must strictly precede its report. Retain ties within
    each list. The caller checks the trusted group width before scanning.
    Return (number of feasible initial ends, absence feasible), or None.
    The scan uses no outcomes.
    """
    w=len(starts); q=len(ends)
    if not w or q>w:return None
    p=None
    for j,t in enumerate(ends):
        if t<=starts[j]:return None
        if p is None and (j+1==w or t<=starts[j+1]):p=j+1
    return (q,True) if p is None else (p,False)

def decide(sup,labels):
    if sup is None:return 'inconsistent'
    p,absent=sup
    if p==0:return 'missing'
    if absent:return 'unknown'
    vals=set(labels[:p])
    return next(iter(vals)) if len(vals)==1 else 'unknown'

def edges(starts,ends,lanes=False):
    # General oracle: each end must have a distinct earlier start.
    return [[i for i,(s,l) in enumerate(starts) if s<e and (not lanes or l==k)] for e,k in ends]

def match(adj,target):
    # Return an end-to-start witness. target=-1 forbids all use of start 0.
    if target!=-1 and 0 not in adj[target]:return None
    owner={}
    def augment(j,seen):
        for i in adj[j]:
            if i==0 or i in seen:continue
            seen.add(i)
            if i not in owner or augment(owner[i],seen):
                owner[i]=j
                return True
        return False
    for j in range(len(adj)):
        if j!=target and not augment(j,set()):return None
    if target!=-1:owner[0]=target
    answer={j:i for i,j in owner.items()}
    return tuple(answer[j] for j in range(len(adj)))

def possibilities(starts,ends,lanes=False):
    adj=edges(starts,ends,lanes)
    return {j:w for j in range(-1,len(ends)) if (w:=match(adj,j)) is not None}

def crosscheck(starts,ends):
    oracle=possibilities(starts,ends)
    fast=support([v[0] for v in starts],[v[0] for v in ends])
    if fast is None:assert not oracle
    else:
        p,a=fast
        assert set(oracle)==set(range(p))|({-1} if a else set())
    return fast

def verify():
    cases=labels=invalid=0
    for w in range(1,9):
        for q in range(w+1):
            for slots in combinations(range(w+q),w):
                st=[(i,0) for i in slots]
                en=[(i,0) for i in range(w+q) if i not in slots]
                sup=crosscheck(st,en);cases+=1
                if sup is None:invalid+=1
                if w>5:continue
                # Independent enumeration incl. impossible interleavings.
                candidates=set()
                for assignment in permutations(range(w),q):
                    if all(st[i][0]<en[j][0] for j,i in enumerate(assignment)):
                        candidates.add(assignment.index(0) if 0 in assignment else -1)
                for mask in range(1<<q):
                    results=['D' if mask>>j&1 else 'R' for j in range(q)]
                    facts={results[j] if j>=0 else 'missing' for j in candidates}
                    verdict=next(iter(facts)) if len(facts)==1 else 'unknown' if facts else 'inconsistent'
                    assert verdict==decide(sup,results)
                    labels+=1
    print('Exhaustive: interleavings',cases,'infeasible',invalid,'labelled projections w<=5',labels)
if __name__=='__main__':
    assert __debug__
    verify()
