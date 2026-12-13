import sys,json,statistics as st,csv
from pathlib import Path
base=Path(__file__).parent
warm='--warm' in sys.argv
name='warm' if warm else 'freeze'
data=list(map(json.loads,(base/(name+'.jsonl')).open()))
assert len(data)==(6 if warm else 5)
def mem(d):return sum(v['footprint'] for v in d.values())/1048576
def cpu(a,b):return sum(v['cpu_ticks']-a.get(i,{}).get('cpu_ticks',0) for i,v in b.items())*125/3000000
rows=[]
for r in data:
    p=r['phase']
    assert r['version']=='Chrome/159.0.8154.59' and len(p['helper'])==1
    l,f=p['live'],p['frozen']
    def ticks(prefix):return sum(p[prefix+'After'])-sum(p[prefix+'Before'])
    rows.append([mem(l[1]),mem(f[1]),mem(p['helper']),100*(1-(mem(f[1])+mem(p['helper']))/mem(l[1])),
       cpu(*l),cpu(*f),ticks('live'),ticks('freeze'),p['unfreeze_ms'],len(l[0].keys()-l[1].keys()),len(f[0].keys()-f[1].keys())])
with (base/(name+'.csv')).open('w') as file:
    w=csv.writer(file,lineterminator='\n')
    w.writerow(['rep','live_MiB','frozen_MiB','helper_MiB','saving_pct','live_cpu_ms','frozen_cpu_ms','live_ticks','freeze_ticks','resume_ms','live_missing','frozen_missing'])
    for i,row in enumerate(rows):w.writerow([i+1,*[round(x,3) for x in row]])
    w.writerow(['median',*[round(st.median(x),3) for x in zip(*rows)]])
