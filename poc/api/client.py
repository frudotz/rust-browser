"""Discover fixture tools using the installed Codex app-server, no model turn."""
import tempfile, shutil, json, subprocess, sys, pathlib, os, select, time

def smoke():
    codex=shutil.which('codex')
    path=pathlib.Path(__file__).with_name('mcp.py').resolve()
    with tempfile.TemporaryDirectory() as home:
        env=dict(HOME=home,CODEX_HOME=home,PATH='/usr/bin:/bin',TMPDIR=home)
        pathlib.Path(home,'config.toml').write_text(
            '[analytics]\nenabled=false\n[mcp_servers.fixture]\ncommand='+json.dumps(sys.executable)+
            '\nargs='+json.dumps([str(path)])+'\n')
        with subprocess.Popen([codex,'app-server'],cwd=home,env=env,stdin=-1,stdout=-1,
                              stderr=subprocess.DEVNULL,bufsize=0) as proc:
            try:
                def send(method,params,id=None):
                    msg=dict(method=method,params=params)
                    if id is not None: msg['id']=id
                    proc.stdin.write((json.dumps(msg)+'\n').encode())
                    if id is None: return
                    deadline=time.monotonic()+8
                    while select.select([proc.stdout],[],[],max(0,deadline-time.monotonic()))[0]:
                        reply=json.loads(proc.stdout.readline())
                        if reply.get('id')==id: return reply
                    raise TimeoutError
                send('initialize',dict(clientInfo=dict(name='fixturecheck',version='1.0')),1)
                send('initialized',{})
                result=send('mcpServerStatus/list',{},2)
                if 'error' in result: return result['error']['message'][:120]
                return [sorted(s['tools']) for s in result['result']['data'] if s['name']=='fixture']
            finally:
                proc.terminate()
                try: proc.wait(timeout=2)
                except subprocess.TimeoutExpired: proc.kill()
if __name__=='__main__': print(smoke())
