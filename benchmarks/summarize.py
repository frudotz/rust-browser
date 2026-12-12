import json,math,statistics as st,csv
from collections import defaultdict
from pathlib import Path
p=Path('benchmarks/raw')
def stats(xs):
    return [round(v,3) for v in [st.median(xs),sorted(xs)[math.ceil(len(xs)*.95)-1],st.variance(xs) if len(xs)>1 else 0]]
def total(row,k):return sum(x[k] for x in row.values())
def mem(row):return total(row,'footprint')/1048576
def delta(r,k):
    return sum(v[k]-r['a'].get(i,{}).get(k,0) for i,v in r['b'].items())
groups=defaultdict(list)
for f in sorted(p.glob('*-*.jsonl')):
    for r in map(json.loads,f.open()):
        assert r['result']==200
        groups[r['mode'],r['n']].append(r)
with open('benchmarks/summary.csv','w') as out:
    w=csv.writer(out)
    w.writerow(['mode','tabs','reps']+[m+'_'+s for m in ['end_MiB','two_sample_max_MiB','cpu_ms','read_B','write_B','median_load_ms','activate_ms','stage_ms'] for s in ['p50','p95','variance']])
    for (mode,n),g in sorted(groups.items()):
        cols=[[mem(r['b']),max(mem(r['a']),mem(r['b'])),delta(r,'cpu_ticks')*125/3e6,delta(r,'read'),delta(r,'write'),st.median(r['loads']),r['restore'],r['elapsed']] for r in g]
        w.writerow([mode,n,len(g)]+sum([stats(x) for x in zip(*cols)],[]))
        if mode=='active' or n==100:print(mode,n,len(g),[x for x in map(lambda x:stats(x)[0],zip(*cols))])
q=list(map(json.loads,(p/'queue.jsonl').open()))
for n in [1,5,10,20]:print('P7',n,stats([x['wall']*1000 for x in q if x['n']==n]))
if (p/'hibernate.jsonl').exists():
    h=list(map(json.loads,(p/'hibernate.jsonl').open()))
    print('hibernate',len(h),all(x['equal'] for x in h))
    for k in ['before','reduced','restored']:print(k,stats([mem(x[k]) for x in h]))
    print('change%',stats([100*(1-mem(x['reduced'])/mem(x['before'])) for x in h]))
    print('reload',stats([x['reload'] for x in h]))
if (p/'restore.jsonl').exists():
    h=list(map(json.loads,(p/'restore.jsonl').open()))
    print('full restore',len(h),all(x['equal'] for x in h),sum(x['lost'] for x in h))
    for k in ['before','reduced','restored']:print(k,stats([mem(x[k]) for x in h]))
    print('change%',stats([100*(1-mem(x['reduced'])/mem(x['before'])) for x in h]))
    print('reload',stats([x['reload'] for x in h]),'individual',stats([d for x in h for d in x['delays']]))
