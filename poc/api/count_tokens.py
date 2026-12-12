import hashlib,json,os,sys,tempfile
from pathlib import Path
import tiktoken
from mcp import tools
assert tiktoken.__version__=='0.9.0'
data=Path(sys.argv[1]).read_bytes()
sha=hashlib.sha256(data).hexdigest()
assert sha=='446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d'
url='https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken'
with tempfile.TemporaryDirectory() as cache:
    os.environ['TIKTOKEN_CACHE_DIR']=cache
    Path(cache,hashlib.sha1(url.encode()).hexdigest()).write_bytes(data)
    enc=tiktoken.get_encoding('o200k_base')
def count(x):
    return len(enc.encode(json.dumps(x,separators=(',',':'),ensure_ascii=False)))
cases=json.loads(Path(__file__).with_name('raw.json').read_text())['cases']
schema=tools+[dict(name='extract',inputSchema=dict(type='object',properties={
    'format':dict(enum=['json','delta','page']),'base':dict(type='integer'),'cursor':dict(type='integer')},required=['format']))]
def sequence(pairs):
    req=res=0
    for i,(args,obj) in enumerate(pairs,1):
        req+=count(dict(jsonrpc='2.0',id=i,method='tools/call',params=dict(name='extract',arguments=args)))
        res+=count(dict(jsonrpc='2.0',id=i,result=dict(structuredContent=obj)))
    return dict(schema=count(schema),requests=req,responses=res,total=count(schema)+req+res)
runs=[]
for a,b in zip(cases['p0']['samples'],cases['p6']['samples']):
    old=a['result']['rows']
    pages=b['result']['pages']
    new={k:v for p in pages for k,v in p['rows'].items()}
    diff=b['result']['delta']
    assert dict(old,**diff)==new
    first=[({'format':'json'},old)]
    runs.append(dict(full=sequence(first+[({'format':'json'},new)]),
                     delta=sequence(first+[({'format':'delta','base':1},diff)]),
                     paged=sequence(first+[({'format':'page','cursor':i*3},p) for i,p in enumerate(pages)])))
print(json.dumps(dict(encoding=enc.name,sha256=sha,runs=runs),indent=2))
