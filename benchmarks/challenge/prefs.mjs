export async function settings(call,sleep,optimized) {
 const {targetId}=await call('Target.createTarget',{url:'chrome://settings/performance'})
 const {sessionId:s}=await call('Target.attachToTarget',{targetId,flatten:true})
 await sleep(1200)
 const r=await call('Runtime.evaluate',{expression:`(async()=>{
 const p=chrome.settingsPrivate, out={}
 const keys={'performance_tuning.high_efficiency_mode.state':2,'performance_tuning.high_efficiency_mode.aggressiveness':2,'net.network_prediction_options':2,'safebrowsing.enabled':null,'safebrowsing.enhanced':null}
 for(const [key,value] of Object.entries(keys)){
 try{
 const before=(await p.getPref(key)).value
 if(${optimized} && value!==null)await p.setPref(key,value,'')
 out[key]=[before,(await p.getPref(key)).value]
 }catch{out[key]=null}
 }
 return out
 })()`,awaitPromise:true,returnByValue:true},s)
 await call('Target.closeTarget',{targetId})
 if(!r.result.value)throw Error(JSON.stringify(r))
 return r.result.value
}
