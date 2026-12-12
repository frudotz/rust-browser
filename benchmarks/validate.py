import json,sys
from pathlib import Path
def validate(f):
    mode,rep=f.stem.split('-')
    rows=list(map(json.loads,f.open()))
    assert [r['n'] for r in rows]==[1,5,10,20,50,100],f
    for r in rows:
        assert r['mode']==mode and r['rep']==rep and r['version']=='Chrome/158.0.8127.108',f
        assert r['result']==200 and int(r['pressure'].rstrip('%'))>=20 and r['a'] and r['b'],f
        if mode.startswith('saver'):assert r['setting'][1]==int(mode[-1])
    return rows
if __name__=='__main__':
    if len(sys.argv)>1:validate(Path(sys.argv[1]))
    else:
        rows=[r for m in 'active agent background js webgl media game saver0 saver2'.split()
              for i in range(1,6) for r in validate(Path(f'benchmarks/raw/{m}-{i}.jsonl'))]
        print(len(rows),'records, PID disappeared:',sum(bool(r['a'].keys()-r['b'].keys()) for r in rows))
        print('min pressure %',min(int(r['pressure'][:-1]) for r in rows))
