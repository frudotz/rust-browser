"""Build short-lived Node experiment from the same CDP pipe driver."""
from pathlib import Path
import subprocess
driver=Path('benchmarks/chrome.mjs').read_text()
prefix=driver[:driver.index(' for(const n of')]
body=driver[driver.index(' while(tabs.length'):driver.index(' if(mode===')]
end=driver[driver.index('}finally{'):]
exp=prefix+"""
 const n=20
 async function populate(n){
"""+body.replace('loads.push(performance.now()-t);','')+"""
 }
 await populate(n)
 await sleep(1000)
 const before=sample()
 const expected=await tabs[0].run('document.body.innerText')
 const start=performance.now()
 for (const tab of tabs.splice(1))await call('Target.closeTarget',{targetId:tab.targetId})
 await sleep(1000)
 const reduced=sample()
 const t=performance.now()
 await populate(2)
 const equal=expected===await tabs[1].run('document.body.innerText')
 const reload=performance.now()-t
 const restored=sample()
 console.log(JSON.stringify({version,n,before,reduced,restored,reload,equal,elapsed:performance.now()-start}))
"""+end
if __name__=='__main__':
  for i in range(5):
    subprocess.run(['node','--input-type=module','-','active','20',str(i)],input=exp,text=True,check=True)
