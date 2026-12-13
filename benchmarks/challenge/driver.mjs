import {settings} from './prefs.mjs'
import {spawn,execFileSync} from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import {once} from 'node:events'
import {setTimeout as sleep} from 'node:timers/promises'
const dir=fs.mkdtempSync(os.tmpdir()+'/phase0-')
const c=spawn(process.env.TEST_BROWSER||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',['--headless=new','--remote-debugging-pipe','--user-data-dir='+dir,'--no-first-run','--no-default-browser-check','--window-size=1280,800','--mute-audio','about:blank'],{stdio:['ignore','ignore',process.env.TRACE_START?'inherit':'ignore','pipe','pipe']})
const exited=once(c,'exit')
let mapping={}
let pending=new Map(),id=0,buf=''
c.stdio[4].setEncoding('utf8').on('data',data=>{
 const parts=(buf+data).split('\0'); buf=parts.pop()
 for(const p of parts){const m=JSON.parse(p);if(m.method==='Tracing.dataCollected') for(const e of m.params.value)if(e.cat==='blink.user_timing'&&e.name.startsWith('RB-check-'))mapping[e.name.slice(9)]=e.pid
 pending.get(m.id)?.(m);pending.delete(m.id)}
})
function call(method,params={},sessionId){
 return new Promise((resolve,reject)=>{
 if(c.exitCode!==null||c.signalCode)return reject(Error('browser exited'))
 const n=++id,t=setTimeout(()=>reject(Error('timeout '+method)),20000)
 pending.set(n,m=>{clearTimeout(t);m.error?reject(Error(m.error.message)):resolve(m.result)})
 c.stdio[3].write(JSON.stringify({id:n,method,params,sessionId})+'\0')
 })
}
function sample(){return JSON.parse(execFileSync('python3',['benchmarks/sample.py',String(c.pid)],{encoding:'utf8'}))}
try{
 const version=(await call('Browser.getVersion')).product
 const [arm,rep,limit='100']=process.argv.slice(2)
 const optimized=arm==='max'
 if(arm==='brave'){
  const {targetInfos}=await call('Target.getTargets')
  if(!targetInfos.some(t=>t.type==='page'))throw Error('Brave startup failed')
 }
 const prefs=await settings(call,sleep,optimized)
 const values=Object.values(prefs)
 if(values[3]?.[1]!==true||values[4]?.[0]!==values[4]?.[1]||
   (optimized&&!values.slice(0,3).every(x=>x?.[1]===2)))throw Error(JSON.stringify(prefs))
 const fixture=fs.readFileSync('benchmarks/fixtures/load.html','utf8')
 const tabs=[]
 const evaluate=async (s,expression)=>{
  const r=await call('Runtime.evaluate',{expression,returnByValue:true},s)
  if(r.exceptionDetails)throw Error(r.exceptionDetails.text)
  return r.result.value
 }
 async function snapshot(){
  const {processInfo}=await call('SystemInfo.getProcessInfo')
  const stats=sample()
  for(const {id,type} of processInfo)if(stats[id])stats[id].role=type
  return stats
 }
 const idle=await snapshot()
 for(const n of [1,5,10,20,50,100].filter(n=>n<=Number(limit))){
  const loads=[]
  while(tabs.length<n){
   const t=performance.now(),i=tabs.length
   const {targetId}=await call('Target.createTarget',{url:'about:blank',background:i>0})
   const {sessionId:s}=await call('Target.attachToTarget',{targetId,flatten:true})
   await call('Page.navigate',{url:'data:text/html;charset=utf-8,'+encodeURIComponent(fixture+'<p id="doc">'+i+'</p>')+'#active'},s)
   let ready=false
   for(let j=0;j<100&&!ready;j++){await sleep(20);ready=await evaluate(s,'window.ready===true')}
   if(!ready)throw Error('timeout')
   await evaluate(s,'window.marker='+i)
   tabs.push({s,targetId})
   loads.push(performance.now()-t)
  }
  await call('Target.activateTarget',{targetId:tabs[0].targetId})
  await evaluate(tabs[0].s,'window.scrollTo(0,200)')
  const a=await snapshot()
  await sleep(1000)
  const b=await snapshot()
  const checks=[]
  for(const {s} of tabs)checks.push(await evaluate(s,'[document.visibilityState,window.marker,document.querySelectorAll("li").length,document.querySelector("#doc").textContent]'))
  if(!checks.every((x,i)=>x[1]===i&&x[2]===200&&x[3]===String(i)))throw Error('state')
  mapping={}
  await call('Tracing.start',{categories:'blink.user_timing',transferMode:'ReportEvents'})
  await Promise.all(tabs.map(({s},i)=>evaluate(s,`performance.mark('RB-check-${i}');void 0`)))
  await call('Tracing.end')
  for(let j=0;j<30&&Object.keys(mapping).length<n;j++)await sleep(20)
  const frames=tabs.map((_,i)=>[mapping[i]||null,checks[i][0]])
  const pressure=parseInt(execFileSync('memory_pressure',['-Q'],{encoding:'utf8'}).trim().split(' ').pop())
  if(!(pressure>=20))throw Error('pressure')
  console.log(JSON.stringify({version,arm,rep,n,prefs,idle,loads,a,b,frames,pressure}))
 }
}finally{
 if(c.exitCode===null){try{await call('Browser.close')}catch{c.kill()}}
 const guard=setTimeout(()=>c.kill('SIGKILL'),5000)
 await exited
 clearTimeout(guard)
 fs.rmSync(dir,{recursive:true,force:true,maxRetries:3})
}
