"""Synthetic process isolation, admission, cancellation and recovery. No network."""
import concurrent.futures as cf, subprocess, json, sys, time, os, tempfile, resource
from pathlib import Path
if len(sys.argv)>1:
    cmd=sys.argv[1]
    if cmd=='crash':os._exit(42)
    if cmd=='cancel':time.sleep(2)
    assert not Path('marker').exists()
    blob=bytearray(4*1024*1024)
    Path('marker').write_text(cmd)
    time.sleep(.025)
    print(json.dumps([Path('marker').read_text(),resource.getrusage(0).ru_maxrss]))
    sys.exit()
def run(i):
    t=time.perf_counter()
    with tempfile.TemporaryDirectory() as d:
        def invoke(arg):
            return subprocess.Popen([sys.executable,os.path.abspath(__file__),arg],cwd=d,stdout=subprocess.PIPE)
        cancelled=False
        if i==0:
            p=invoke('cancel')
            p.terminate()
            p.wait()
            cancelled=p.returncode<0
        recovered=False
        if i==n-1:
            p=invoke('crash')
            assert p.wait()==42
            recovered=True
        p=invoke(str(i))
        token,peak=json.loads(p.communicate(timeout=4)[0])
        assert p.returncode==0 and int(token)==i
        return dict(i=i,start=t-start,end=time.perf_counter()-start,peak=peak,cancel=cancelled,recover=recovered)
for rep in range(5):
    for n in [1,5,10,20]:
        start=time.perf_counter()
        with cf.ThreadPoolExecutor(max_workers=3) as pool:
            rows=list(pool.map(run,range(n)))
        assert sum(x['cancel'] for x in rows)==sum(x['recover'] for x in rows)==1
        assert max(sum(y['start']<=x['start']<y['end'] for y in rows) for x in rows)<=3
        print(json.dumps(dict(n=n,rep=rep,wall=time.perf_counter()-start,rows=rows)))
