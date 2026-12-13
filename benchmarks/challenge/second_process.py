"""Control for optional agent process. Compare one extra document in-process vs separately."""
from pathlib import Path
import subprocess
base=Path(__file__).parent
d=(base/'driver.mjs').read_text().replace("from './prefs.mjs'","from './benchmarks/challenge/prefs.mjs'")
d=d[:d.index(' const prefs=')]+d[d.index(' const fixture='):]
s=d[:d.index(' for(const n of')]+"""
 const n=Number(limit)
"""+d[d.index('  const loads='):d.index('  const a=await')]+"""
 const result=await evaluate(tabs[0].s,'document.querySelectorAll("li").length')
 if(result!==200)throw Error('bad content')
 await sleep(1200)
 const before=await snapshot()
 if(arm==='shared'){
  const {targetId}=await call('Target.createTarget',{url:'about:blank',background:true})
  const {sessionId:s}=await call('Target.attachToTarget',{targetId,flatten:true})
  await call('Page.navigate',{url:'data:text/html;charset=utf-8,'+encodeURIComponent(fixture+'<p id="doc">0</p>')+'#active'},s)
  await sleep(1200)
  if(await evaluate(s,'document.querySelectorAll("li").length')!==200)throw Error('bad control')
  console.log(JSON.stringify({rep,version,before,after:await snapshot()}))
 }else if(arm==='host'){
  const second=spawn('python3',['benchmarks/challenge/second_process.py','child'],{stdio:['pipe','pipe','inherit']})
  const {createInterface}=await import('node:readline')
  const lines=createInterface({input:second.stdout})[Symbol.asyncIterator]()
  const child=JSON.parse((await lines.next()).value)
  child.host=await snapshot()
  second.stdin.end('done\\n')
  if((await once(second,'exit'))[0]!==0)throw Error('child failed')
  console.log(JSON.stringify({rep,version,before,child}))
 }else {
  console.log(JSON.stringify({version,before}))
  await once(process.stdin,'data')
  process.stdin.pause()
 }
"""+d[d.index('}finally{'):]
import sys
if sys.argv[1:]==['child']:
    subprocess.run(['node','--input-type=module','--eval',s,'test','child','0','1'],check=True,timeout=60)
else:
    for i in range(1,6):
        subprocess.run(['node','--input-type=module','--eval',s,'test','shared' if '--shared' in sys.argv else 'host',str(i),'20'],check=True,timeout=90)
