"""Exploratory host CPU microbenchmark, excluding parsing, sorting, and I/O."""
from certify import support,decide,possibilities
import csv, json, statistics, sys, time, platform, random
from pathlib import Path
def scan(st,en,ys):
    return decide(support(st,en),ys)
def general(st,en,ys):
    a=possibilities(st,en)
    values={ys[j] if j>=0 else 'missing' for j in a}
    return next(iter(values)) if len(values)==1 else 'unknown'
def main():
    assert __debug__
    rep=21
    results=[]
    for n in (2,4,8,16,32,64,128,256,512,1024,2048,4096):
        st=list(range(n));en=list(range(n,2*n));ys=list('DR'*(n//2))
        models=[('prefix',scan,(st,en,ys),max(16,3000//n))]
        if n<=16:models.append(('matching',general,([(i,0) for i in st],[(i,0) for i in en],ys),max(2,500//n**2)))
        for name,func,args,count in models:
            assert func(*args)=='unknown'
            for _ in range(10):func(*args)
            times=[]
            for r in range(rep):
                start=time.process_time_ns()
                for _ in range(count):func(*args)
                elapsed=time.process_time_ns()-start
                results.append(dict(width=n,engine=name,block=r+1,iterations=count,total_cpu_ns=elapsed))
                times.append(elapsed/count/1000)
            print(n,name,'median us',round(statistics.median(times),3))
    path=Path(sys.argv[1])
    with path.open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(results[0]));w.writeheader();w.writerows(results)
    print(platform.python_version(),platform.machine())
if __name__=='__main__':main()
