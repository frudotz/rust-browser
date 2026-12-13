"""Paired in-profile CDP mechanism test. No network content or user profile."""
from pathlib import Path
import subprocess,sys
base=Path(__file__).resolve().parent
driver=(base/'driver.mjs').read_text()
driver=driver.replace("from './prefs.mjs'","from './benchmarks/challenge/prefs.mjs'")
driver=driver[:driver.index(' for(const n of')]+"""
 const n=20
"""+driver[driver.index('  const loads='):driver.index('  const a=await')].replace("+'#active'","+'#js'")+"""
 const bg=tabs.slice(1)
 for(const {s} of bg)await evaluate(s,'window.timer=0;setInterval(()=>window.timer++,100);void 0')
 async function ticks(){return Promise.all(bg.map(({s})=>evaluate(s,'window.timer')))}
 async function windowSample(){
   const a=await snapshot()
   await sleep(2000)
   return [a,await snapshot()]
 }
 const phase={}
 const {createInterface}=await import('node:readline')
 const helper=spawn(process.env.GOVERNOR_BIN,[],{stdio:['pipe','pipe','inherit']})
 const lines=createInterface({input:helper.stdout})[Symbol.asyncIterator]()
 async function ask(q){
  helper.stdin.write(q+'\\n')
  return (await lines.next()).value
 }
 if(await ask('pressure 0 visible no')!=='keep'||await ask('pressure 1 hidden yes')!=='keep')throw Error('protected')

 const live=async()=>{phase.liveBefore=await ticks();phase.live=await windowSample();phase.liveAfter=await ticks()}
 const frozen=async()=>{
  phase.freezeBefore=await ticks()
  for(const [i,{s}] of bg.entries()){
   if(await ask('pressure '+(i+1)+' hidden no')!=='freeze '+(i+1))throw Error('decision')
   await call('Page.setWebLifecycleState',{state:'frozen'},s)
  }
  phase.helper=JSON.parse(execFileSync('python3',['benchmarks/sample.py',String(helper.pid)],{encoding:'utf8'}))
  phase.frozen=await windowSample()
  const start=performance.now()
  for(const [i,{s}] of bg.entries()){
   if(await ask('resume '+(i+1))!=='resume '+(i+1))throw Error('resume')
   await call('Page.setWebLifecycleState',{state:'active'},s)
  }
  phase.unfreeze_ms=performance.now()-start
  phase.freezeAfter=await ticks()
 }
 for(const {s} of bg)if(await evaluate(s,'document.visibilityState')!=='hidden')throw Error('visible background')
 await sleep(1000)
 if(+rep%2){await live();await frozen()}else{await frozen();await live()}
 for(const [i,{s}] of tabs.entries()){
   if(!await evaluate(s,'window.marker==='+i+' && document.querySelectorAll("li").length===200'))throw Error('marker lost')
 }
 helper.stdin.end()
 console.log(JSON.stringify({version,rep,n,prefs,phase}))
"""+driver[driver.index('}finally{'):]
warm='--warm' in sys.argv
if warm:driver=driver.replace('await sleep(1000)','await sleep(6500)')
for rep in range(1,7 if warm else 6):
    subprocess.run(['node','--input-type=module','-','stock',str(rep)],input=driver,text=True,check=True,timeout=60)
