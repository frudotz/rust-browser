import ctypes as c, subprocess, sys, json
lib=c.CDLL('/usr/lib/libproc.dylib')
tree={int(p):int(q) for p,q in (x.split() for x in subprocess.check_output(['ps','-axo','pid=,ppid='],text=True).splitlines())}
ids={int(sys.argv[1])}
while True:
 more={p for p,q in tree.items() if q in ids}-ids
 if not more:break
 ids.update(more)
out={}
for p in sorted(ids):
 buf=(c.c_uint64*64)()
 if lib.proc_pid_rusage(p,2,c.byref(buf))==0:
  out[p]=dict(cpu_ticks=buf[2]+buf[3],footprint=buf[9],read=buf[18],write=buf[19])
print(json.dumps(out))
