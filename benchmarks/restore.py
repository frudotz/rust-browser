"""Second study. Every synthetic document has distinct visible text and volatile state."""
from pathlib import Path
import subprocess
from probe import exp,end
exp=exp.replace('encodeURIComponent(fixture)',"encodeURIComponent(fixture+'<p>Document '+tabs.length+'</p>')").replace("const expected=await tabs[0].run('document.body.innerText')","""const expected=[]
 for(const tab of tabs)expected.push(await tab.run('window.volatile=42;document.body.innerText'))""")
exp=exp[:exp.index(' await populate(2)')]+"""
 const delays=[]
 let equal=true,lost=0
 for(let i=1;i<n;i++){
   const began=performance.now()
   await populate(i+1)
   const data=await tabs[i].run('[document.body.innerText,window.volatile,document.readyState]')
   if(data[0]!==expected[i]||data[2]!=='complete')equal=false
   if(data[1]!==42)lost++
   delays.push(performance.now()-began)
 }
 const reload=performance.now()-t
 await sleep(1000)
 const restored=sample()
 console.log(JSON.stringify({version,n,before,reduced,restored,reload,equal,lost,delays}))
"""+end
for i in range(5):
    subprocess.run(['node','--input-type=module','-','active','20',str(i)],input=exp,text=True,check=True)
