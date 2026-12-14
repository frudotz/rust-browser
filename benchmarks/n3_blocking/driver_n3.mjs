// N3 synthetic fixture driver. Adapted from benchmarks/challenge/driver.mjs.
// Opens N tabs on the loopback fixture through the local enforcement proxy,
// records process snapshots, the tab -> renderer mapping, the first-party DOM
// check and the load time, and prints ONE JSON line on stdout.
//
// SYNTHETIC: mechanism check only, never a real-world savings claim.
//
// Usage (normally invoked by run_ab.py):
//   N3_BROWSER=<path> N3_PROXY_SERVER=127.0.0.1:<port> N3_FIXTURE_PORT=<port> \
//     node driver_n3.mjs --tabs <n>
import {spawn,execFileSync} from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {once} from 'node:events'
import {setTimeout as sleep} from 'node:timers/promises'
import {fileURLToPath} from 'node:url'

const HERE=path.dirname(fileURLToPath(import.meta.url))
const SAMPLE=path.resolve(HERE,'..','sample.py')
const arg=name=>{const i=process.argv.indexOf('--'+name);return i<0?null:process.argv[i+1]}
const n=Number(arg('tabs')||process.env.N3_TABS||'1')
const proxy=process.env.N3_PROXY_SERVER
const fixturePort=Number(process.env.N3_FIXTURE_PORT||0)
if(!Number.isInteger(n)||n<1)throw Error('--tabs must be a positive integer')
if(!proxy||!proxy.includes(':'))throw Error('N3_PROXY_SERVER is required')
if(!fixturePort)throw Error('N3_FIXTURE_PORT is required')

const hosts=['publisher.test','ads.example-ads.test','track.example-metrics.test','cdn.example-adnet.test']
const resolver=hosts.map(h=>`MAP ${h} 127.0.0.1:${fixturePort}`).join(',')
const dir=process.env.N3_USER_DATA_DIR||fs.mkdtempSync(path.join(os.tmpdir(),'n3-ab-'))
// A leftover browser from a crashed run would poison snapshots; refuse instead.
if(fs.existsSync(path.join(dir,'SingletonLock')))throw Error('user-data-dir already in use: '+dir)

const c=spawn(process.env.N3_BROWSER||process.env.TEST_BROWSER||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',[
 '--headless=new','--remote-debugging-pipe','--user-data-dir='+dir,'--no-first-run',
 '--no-default-browser-check','--window-size=1280,800','--mute-audio',
 '--proxy-server=http://'+proxy,'--host-resolver-rules='+resolver,
 '--proxy-bypass-list=<-loopback>','about:blank'
],{stdio:['ignore','ignore',process.env.TRACE_START?'inherit':'ignore','pipe','pipe']})
const exited=once(c,'exit')
let mapping={}
let pending=new Map(),id=0,buf=''
c.stdio[4].setEncoding('utf8').on('data',data=>{
 const parts=(buf+data).split('\0'); buf=parts.pop()
 for(const p of parts){const m=JSON.parse(p);if(m.method==='Tracing.dataCollected')for(const e of m.params.value)if(e.cat==='blink.user_timing'&&e.name.startsWith('RB-check-'))mapping[e.name.slice(9)]=e.pid
 pending.get(m.id)?.(m);pending.delete(m.id)}
})
function call(method,params={},sessionId){
 return new Promise((resolve,reject)=>{
  if(c.exitCode!==null||c.signalCode)return reject(Error('browser exited'))
  const k=++id,t=setTimeout(()=>reject(Error('timeout '+method)),20000)
  pending.set(k,m=>{clearTimeout(t);m.error?reject(Error(m.error.message)):resolve(m.result)})
  c.stdio[3].write(JSON.stringify({id:k,method,params,sessionId})+'\0')
 })
}
const sample=()=>JSON.parse(execFileSync('python3',[SAMPLE,String(c.pid)],{encoding:'utf8'}))
const evaluate=(s,expression)=>call('Runtime.evaluate',{expression,returnByValue:true},s).then(r=>{
 if(r.exceptionDetails)throw Error(r.exceptionDetails.text)
 return r.result.value
})
async function snapshot(){
 const {processInfo}=await call('SystemInfo.getProcessInfo')
 const stats=sample()
 for(const {id,type} of processInfo)if(stats[id])stats[id].role=type
 return stats
}
async function readPrefs(){
 let targetId
 try{
  ({targetId}=await call('Target.createTarget',{url:'chrome://settings/performance'}))
  const {sessionId:s}=await call('Target.attachToTarget',{targetId,flatten:true})
  await sleep(1200)
  const r=await call('Runtime.evaluate',{expression:`(async()=>{
   const out={}
   for(const key of ['performance_tuning.high_efficiency_mode.state','net.network_prediction_options','safebrowsing.enabled']){
    try{out[key]=(await chrome.settingsPrivate.getPref(key)).value}catch{out[key]=null}
   }
   return out})()`,awaitPromise:true,returnByValue:true},s)
  return r.result.value||{}
 }catch{return {}}
 finally{if(targetId)try{await call('Target.closeTarget',{targetId})}catch{}}
}

try{
 const version=(await call('Browser.getVersion')).product
 const prefs=await readPrefs()
 const tabs=[]
 const started=performance.now()
 for(let i=0;i<n;i++){
  const {targetId}=await call('Target.createTarget',{url:'about:blank',background:i>0})
  const {sessionId:s}=await call('Target.attachToTarget',{targetId,flatten:true})
  await call('Page.navigate',{url:`http://publisher.test/publisher.html?tab=${i}`},s)
  let ok=false
  for(let j=0;j<150&&!ok;j++){await sleep(20);ok=await evaluate(s,`document.readyState==='complete'&&!!document.querySelector('#doc')&&document.querySelector('#doc').textContent==='${i}'`)}
  if(!ok)throw Error('tab '+i+' never reached the first-party marker')
  tabs.push({s,targetId})
 }
 const load_ms=Math.round(performance.now()-started)
 await call('Target.activateTarget',{targetId:tabs[0].targetId})
 await evaluate(tabs[0].s,'window.scrollTo(0,200)')
 const a=await snapshot()
 await sleep(1000)
 const b=await snapshot()
 const checks=[]
 for(const {s} of tabs)checks.push(await evaluate(s,'[document.visibilityState,document.querySelectorAll("li").length,document.querySelector("#doc").textContent]'))
 const first_party_ok=checks.every((x,i)=>x[1]===200&&x[2]===String(i))
 if(!first_party_ok)throw Error('first-party DOM check failed: '+JSON.stringify(checks))
 mapping={}
 await call('Tracing.start',{categories:'blink.user_timing',transferMode:'ReportEvents'})
 await Promise.all(tabs.map(({s},i)=>evaluate(s,`performance.mark('RB-check-${i}');void 0`)))
 await call('Tracing.end')
 for(let j=0;j<50&&Object.keys(mapping).length<n;j++)await sleep(20)
 const frames=tabs.map((_,i)=>[mapping[i]||null,checks[i][0]])
 const pressure=parseInt(execFileSync('memory_pressure',['-Q'],{encoding:'utf8'}).trim().split(' ').pop(),10)
 if(!(pressure>=20))throw Error('memory pressure gate failed: '+pressure)
 console.log(JSON.stringify({version,prefs,a,b,frames,first_party_ok,load_ms,pressure}))
}finally{
 if(c.exitCode===null){try{await call('Browser.close')}catch{c.kill()}}
 const guard=setTimeout(()=>c.kill('SIGKILL'),5000)
 await exited
 clearTimeout(guard)
 if(!process.env.N3_USER_DATA_DIR)fs.rmSync(dir,{recursive:true,force:true,maxRetries:3})
}
