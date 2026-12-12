"""Phase 0, controlled fixtures only. Run with Python 3.9+ without -O."""
import datetime, http.client, json, pathlib, platform, select, socket
import statistics, subprocess, sys, time, urllib.parse
from html.parser import HTMLParser
from client import smoke
from mcp import fields  # definitions only

base=pathlib.Path(__file__).resolve().parent
doc=(base/'doc.html').read_bytes()
expected=dict(title='Örnek',link='[Detay](https://example.invalid/kaynak)',a='Ücret',b='Tarih',
              price='42 ₺',date='2030-01-01',code='x < 2',warning='Uyarı',note='Dipnot')

class Fixture(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows={}
        self.current=None

    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag in ('h1','a','td','th','code','strong','small'):
            assert not self.current and a['id'] not in self.rows
            self.current=(tag,a)
            self.rows[a['id']]=''

    def handle_data(self,data):
        if self.current: self.rows[self.current[1]['id']]+=data

    def handle_endtag(self,tag):
        if self.current and tag==self.current[0]:
            _,a=self.current
            if tag=='a':
                dest=urllib.parse.urljoin('https://example.invalid/',a['href'])
                self.rows[a['id']]='['+self.rows[a['id']]+']('+dest+')'
            self.current=None

def fetch(body):
    with pair() as (client,server):
        client.settimeout(.02)
        client.sendall(b'GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n')
        assert server.recv(4096).startswith(b'GET / ')
        if body is not None:
            server.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n'+body)
            server.shutdown(socket.SHUT_WR)
        with http.client.HTTPResponse(client) as resp:
            resp.begin()
            chunk=resp.read(1025)
            if len(chunk)>1024: raise ValueError('size')
            parser=Fixture()
            parser.feed(chunk.decode(resp.headers.get_content_charset()))
            parser.close()
            return parser.rows

from contextlib import contextmanager
@contextmanager
def pair():
    a,b=socket.socketpair()
    with a,b: yield a,b

def p0():
    rows=fetch(doc)
    assert rows==expected
    md=('# {title}\n{link}\n\n| {a} | {b} |\n|---|---|\n| {price} | {date} |\n'
        '\n```\n{code}\n```\n**{warning}**\n{note}').format(**rows)
    assert all(v in md for v in expected.values())
    blocked=[]
    for body,exception in [(b'x'*1025,ValueError),(None,socket.timeout)]:
        try: fetch(body)
        except exception as e: blocked.append(str(e))
        else: raise AssertionError
    return dict(rows=rows,markdown=md,blocked=blocked,body_bytes=len(doc))

def p4():
    with subprocess.Popen([sys.executable,str(base/'mcp.py')],stdin=-1,stdout=-1,stderr=-1,bufsize=0) as proc:
        def rpc(i,method,**params):
            msg=dict(jsonrpc='2.0',method=method,params=params)
            if i: msg['id']=i
            proc.stdin.write((json.dumps(msg)+'\n').encode())
            if i in (None,9): return
            assert select.select([proc.stdout],[],[],2)[0]
            r=json.loads(proc.stdout.readline())
            assert r['id']==i
            return r['result']
        def call(i,name,**arguments):
            data=rpc(i,'tools/call',name=name,arguments=arguments)
            if data:
                assert data['isError']==(i in (7,8))
                return json.loads(data['content'][0]['text'])
        assert rpc(1,'initialize',protocolVersion='2025-11-25',clientInfo=dict(name='poc',version='1'),capabilities={})['protocolVersion']=='2025-11-25'
        rpc(None,'notifications/initialized')
        assert rpc('private-marker','tools/call',name='private-marker',arguments={})['isError']
        a=call(2,'session_create')
        b=call(3,'session_create')
        assert a!=b
        assert call(4,'navigate',sid=a,url='fixture:doc')=='ok'
        assert call(5,'click',sid=a,ref='button')=='ok'
        first=call(6,'read',sid=a)
        assert call(7,'click',sid=b,ref='button')=='denied'
        assert call(8,'navigate',sid='unknown',url='fixture:doc')=='denied'
        call(9,'navigate',sid=b,url='fixture:wait')
        rpc(None,'notifications/cancelled',requestId=9)
        second=call(10,'read',sid=b)
        assert first==dict(page='doc',clicks=1) and second==dict(page='',clicks=0)
        proc.stdin.close()
        assert proc.wait(timeout=2)==0
        raw=proc.stderr.read().decode()
        assert a not in raw and b not in raw and 'private-marker' not in raw
        audit=list(map(json.loads,raw.splitlines()))
        assert [e['status'] for e in audit[-4:]]==['denied','denied','cancelled','ok']
    found=smoke()
    assert found==[sorted(fields)],found
    return dict(a=first,b=second,audit=audit,codex_tools=found)

def p5():
    results=[]
    for operation,body,can_retry,goal in [
        ('static',doc,False,'ok'), ('static',doc.replace('42 ₺'.encode(),b''),True,'ok'),
        ('static',b'<div></div>',False,'incomplete'), ('js',doc,True,'ok'),
        ('click',doc,True,'unknown_effect')]:
        engines=['fetch'] if operation=='static' else ['mock_browser']
        if operation=='click': status='unknown_effect'
        elif operation=='js': status='ok' if fetch(doc)==expected else 'incomplete'
        elif fetch(body)==expected: status='ok'
        else:
            status='incomplete'
            if can_retry:
                engines.append('mock_browser')
                if fetch(doc)==expected: status='ok'
        assert status==goal and (operation!='click' or len(engines)==1)
        results.append(dict(operation=operation,allow_retry=can_retry,engines=engines,status=status))
    assert sum(len(r['engines'])==2 for r in results)==1
    return results

def p6():
    old=fetch(doc)
    new=fetch(doc.replace(b'42',b'43'))
    diff={k:v for k,v in new.items() if old.get(k)!=v}
    assert diff=={'price':'43 ₺'} and dict(old,**diff)==new
    pages=[]
    pos=0
    while pos<len(new):
        chunk=list(new.items())[pos:pos+3]
        pos+=len(chunk)
        pages.append(dict(rows=dict(chunk),truncated=pos<len(new),next=pos if pos<len(new) else None))
    assert {k:v for p in pages for k,v in p['rows'].items()}==new
    def size(x): return len(json.dumps(x,ensure_ascii=False,separators=(',',':')).encode())
    return dict(delta=diff,pages=pages,json_bytes=[size(x) for x in (old,new,diff,pages)],tokens=None)

assert __debug__
report=dict(timestamp=datetime.datetime.now().astimezone().isoformat(),python=platform.python_version(),
            os=[platform.system(),platform.release(),platform.machine()],
            codex=subprocess.check_output(['codex','--version'],text=True).strip(),cases={})
for experiment in (p0,p4,p5,p6):
    samples=[]
    for i in range(5):
        start=time.perf_counter_ns()
        try: data=dict(ok=True,result=experiment())
        except Exception as e: data=dict(ok=False,error=repr(e))
        samples.append(dict(ms=(time.perf_counter_ns()-start)/1e6,**data))
    times=sorted(s['ms'] for s in samples)
    report['cases'][experiment.__name__]=dict(samples=samples,p50=times[2],p95=times[4],variance_ms2=statistics.variance(times))
    print(experiment.__name__,times,samples[0].get('error'),sum(s['ok'] for s in samples))
print(json.dumps(report,ensure_ascii=False,indent=2),file=(base/'raw.json').open('w'))
sys.exit(any(not s['ok'] for c in report['cases'].values() for s in c['samples']))
