"""Configure only the fresh temporary Chrome profile via its own settings page."""
import subprocess
from pathlib import Path
s=Path('benchmarks/chrome.mjs').read_text()
init="""
 const {targetId:settings}=await call('Target.createTarget',{url:'chrome://settings/performance'})
 const {sessionId:ui}=await call('Target.attachToTarget',{targetId:settings,flatten:true})
 await sleep(1000)
 const state=Number(process.argv[5])
 const check=await call('Runtime.evaluate',{expression:`(async()=>{
 const key='performance_tuning.high_efficiency_mode.state'
 const p=chrome.settingsPrivate
 const before=await p.getPref(key)
 await p.setPref(key,${state},'')
 const after=await p.getPref(key)
 return [before.value,after.value]
 })()`,awaitPromise:true,returnByValue:true},ui)
 if(check.result.value?.[1]!==state)throw Error(JSON.stringify(check))
 await call('Target.closeTarget',{targetId:settings})
"""
s=s.replace(' const tabs=[]',init+' const tabs=[]').replace('{version,mode,n,rep:',"{version,mode:'saver'+state,setting:check.result.value,n,rep:")
for rep in range(1,6):
    for state in ([0,2] if rep%2 else [2,0]):
        with open(f'benchmarks/raw/saver{state}-{rep}.jsonl','w') as out:
            subprocess.run(['node','--input-type=module','-','active','100',str(rep),str(state)],input=s,text=True,stdout=out,check=True)
