"""Independent measurement checks. Run after each complete block, from repo root."""
from pathlib import Path
import json, statistics as st, csv, collections
base=Path(__file__).resolve().parent
groups=collections.defaultdict(dict)
def split(r):
    ids=collections.defaultdict(set)
    assert len(r['frames'])==r['n']
    assert [v for _,v in r['frames']].count('visible')==1,r['frames']
    for pid,state in r['frames']:
        assert pid and str(pid) in r['b'],(r['n'],pid)
        ids[str(pid)].add(state)
    out=dict.fromkeys('browser gpu services active background mixed other_renderer unknown'.split(),0)
    for pid,pr in r['b'].items():
        role=pr.get('role')
        if pid in ids:
            assert role=='renderer',role
            k='mixed' if len(ids[pid])>1 else 'active' if 'visible' in ids[pid] else 'background'
        elif role=='renderer':k='other_renderer'
        elif role=='browser':k='browser'
        elif role=='GPU':k='gpu'
        elif role:k='services'
        else:k='unknown'
        out[k]+=pr['footprint']/2**20
    out['total']=sum(out.values())
    out['idle']=sum(p['footprint'] for p in r['idle'].values())/2**20
    out['load_ms']=st.median(r['loads'])
    out['cpu_ms']=sum(v['cpu_ticks']-r['a'].get(k,{}).get('cpu_ticks',0) for k,v in r['b'].items())*125/3e6
    out['missing']=len(set(r['a'])-set(r['b']))
    return out
for f in sorted((base/'raw').glob('*.jsonl')):
    data=list(map(json.loads,f.open()))
    assert [r['n'] for r in data]==[1,5,10,20,50,100]
    for r in data:
        arm,rep=r['arm'],r['rep']
        assert r['version']=='Chrome/159.0.8154.59',r['version']
        assert f.stem==arm+'-'+rep and r['pressure']>=20
        pref=r['prefs']
        assert pref['safebrowsing.enabled']==[True,True]
        assert pref['safebrowsing.enhanced']==[False,False]
        if arm=='max':assert [v[1] for v in list(pref.values())[:3]]==[2,2,2]
        else:assert all(x[0]==x[1] for x in pref.values() if x)
        groups[arm,r['n']][rep]=split(r)
with open(base/'summary.csv','w') as f:
    w=csv.writer(f,lineterminator='\n')
    keys=list(next(iter(next(iter(groups.values())).values())))
    w.writerow(['arm','tabs','reps',*keys,'total_min','total_max','total_sd','p50_saving_pct','min_saving_pct','max_saving_pct'])
    for (arm,n),g in sorted(groups.items()):
        ref=groups.get(('stock',n),{})
        savings=[100*(1-m['total']/ref[i]['total']) for i,m in g.items() if i in ref]
        totals=[m['total'] for m in g.values()]
        row=[st.median(m[k] for m in g.values()) for k in keys]
        row.extend([min(totals),max(totals),st.stdev(totals) if len(g)>1 else None])
        row.extend([st.median(savings),min(savings),max(savings)] if savings else [None]*3)
        w.writerow([arm,n,len(g),*[round(x,3) if x is not None else '' for x in row]])
        print(arm,n,len(g),round(st.median(totals),2),round(st.median(savings),2) if savings else '-')
print('stages with PID loss',sum(x['missing']>0 for g in groups.values() for x in g.values()))
if (base/'sites.jsonl').exists():
    sites=collections.defaultdict(dict)
    for r in map(json.loads,(base/'sites.jsonl').open()):
        assert r['version']=='Chrome/159.0.8154.59' and r['n']==20 and r['prefs']['safebrowsing.enabled']==[True,True]
        sites[r['arm']][r['rep']]=split(r)
    assert set(sites['stock'])==set(sites['max'])==set('12345')
    with open(base/'sites.csv','w') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['rep','stock_MiB','max_MiB','saving_pct','stock_load_ms','max_load_ms'])
        rows=[]
        for i in '12345':
            a,b=sites['stock'][i],sites['max'][i]
            row=[a['total'],b['total'],100*(1-b['total']/a['total']),a['load_ms'],b['load_ms']]
            rows.append(row)
            w.writerow([i,*[round(x,3) for x in row]])
        w.writerow(['median',*[round(st.median(x),3) for x in zip(*rows)]])
if (base/'second.jsonl').exists():
    def mem(d):return sum(v['footprint'] for v in d.values())/1048576
    rows=[]
    for r in map(json.loads,(base/'second.jsonl').open()):
        child=r['child']
        assert child['version']==r['version']=='Chrome/159.0.8154.59' and not (set(child['host'])&set(child['before']))
        first=mem(r['before'])
        both=mem(child['host'])+mem(child['before'])
        rows.append([first,mem(child['host']),mem(child['before']),both,both-first,100*(both/first-1)])
    assert len(rows)==5
    with (base/'second.csv').open('w') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['rep','first','during','additional_browser','both','change_MiB','change_pct'])
        for i,row in enumerate(rows,1):w.writerow([i,*[round(x,3) for x in row]])
        w.writerow(['median',*[round(st.median(x),3) for x in zip(*rows)]])
if (base/'shared.jsonl').exists():
    controls=list(map(json.loads,(base/'shared.jsonl').open()))
    assert len(controls)==len(rows)==5
    with (base/'shared.csv').open('w') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['rep','first','shared_21','extra_tab','two_profiles_minus_shared'])
        costs=[]
        for i,(r,pair) in enumerate(zip(controls,rows),1):
            assert r['version']=='Chrome/159.0.8154.59' and int(r['rep'])==i
            first,last=mem(r['before']),mem(r['after'])
            costs.append([first,last,last-first,pair[3]-last])
            w.writerow([i,*[round(x,3) for x in costs[-1]]])
        w.writerow(['median',*[round(st.median(x),3) for x in zip(*costs)]])
