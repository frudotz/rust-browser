import {spawn,execFileSync} from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import {once} from 'node:events'
import {setTimeout as sleep} from 'node:timers/promises'
const dir=fs.mkdtempSync(os.tmpdir()+'/phase0-')
const c=spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',['--headless=new','--remote-debugging-pipe','--user-data-dir='+dir,'--no-first-run','--no-default-browser-check','--disable-background-networking','--window-size=1280,800','--mute-audio','about:blank'],{stdio:['ignore','ignore','ignore','pipe','pipe']})
const exited=once(c,'exit')
let pending=new Map(),id=0,buf=''
c.stdio[4].setEncoding('utf8').on('data',data=>{
 const parts=(buf+data).split('\0'); buf=parts.pop()
 for(const p of parts){const m=JSON.parse(p);pending.get(m.id)?.(m);pending.delete(m.id)}
})
function call(method,params={},sessionId){
 return new Promise((resolve,reject)=>{
 const n=++id,t=setTimeout(()=>reject(Error('timeout '+method)),12000)
 pending.set(n,m=>{clearTimeout(t);m.error?reject(Error(m.error.message)):resolve(m.result)})
 c.stdio[3].write(JSON.stringify({id:n,method,params,sessionId})+'\0')
 })
}
function sample(){return JSON.parse(execFileSync('python3',['benchmarks/sample.py',String(c.pid)],{encoding:'utf8'}))}
try{
 const version=(await call('Browser.getVersion')).product
 const mode=process.argv[2]||'active', max=Number(process.argv[3]||1)
 const fixture=fs.readFileSync('benchmarks/fixtures/load.html','utf8')
 const tabs=[]
 for(const n of [1,5,10,20,50,100].filter(x=>x<=max)){
 const start=performance.now(),loads=[]
 while(tabs.length<n){
 const t=performance.now()
 const {targetId}=await call('Target.createTarget',{url:'about:blank'})
 const {sessionId:s}=await call('Target.attachToTarget',{targetId,flatten:true})
 const run=async expression=>{const r=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true},s);if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value}
 await call('Page.navigate',{url:'data:text/html;charset=utf-8,'+encodeURIComponent(fixture)+'#'+mode},s)
 let ok=false
 for(let i=0;i<100&&!ok;i++){await sleep(20);ok=await run('window.ready===true')}
 if(!ok)throw Error('fixture failed '+mode)
 loads.push(performance.now()-t);tabs.push({run,targetId})
 }
 if(mode==='background')await call('Target.createTarget',{url:'about:blank'})
 if(mode==='active')await tabs.at(-1).run('document.querySelector("li").click();window.scrollTo(0,200)')
 const a=sample()
 if(mode==='agent')for(let i=0;i<10;i++)await tabs[i%n].run('document.body.innerText')
 
 await sleep(mode==='long'?60000:1000)
 const b=sample()
 const t=performance.now()
 await call('Target.activateTarget',{targetId:tabs[0].targetId})
 const result=await tabs[0].run('document.querySelectorAll("li").length')
 const restore=performance.now()-t
 const pressure=execFileSync('memory_pressure',['-Q'],{encoding:'utf8'}).trim().split(' ').pop()
 console.log(JSON.stringify({version,mode,n,rep:process.argv[4],loads,a,b,restore,result,pressure,elapsed:performance.now()-start}))
 if(parseInt(pressure)<20||result!==200)throw Error('resource or correctness stop')
 }
}finally{
 if(c.exitCode===null){try{await call('Browser.close')}catch{c.kill()}}
 await exited
 fs.rmSync(dir,{recursive:true,force:true,maxRetries:3})
}
