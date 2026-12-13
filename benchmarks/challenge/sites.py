"""Three synthetic HTTP origins. Equal fixtures on both Chrome arms."""
import http.server,threading,subprocess,os,json
from pathlib import Path
base=Path(__file__).resolve().parent
fixture=(base.parent/'fixtures/load.html').read_text()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        value=self.path[1:]
        if not value.isdecimal() or int(value)>=20:
            self.send_error(404)
            return
        i=int(value)
        body=(fixture+f'<p id="doc">{i}</p>'+[
            '<article>'+('<h2>Ölçüm</h2><p>Yalnızca yerel belge</p>'*600)+'</article>',
            '<form><input id="memo"></form><script>memo.value="yerel taslak"</script>',
            '<div id="host"></div><script>host.attachShadow({mode:"open"}).innerHTML="<button>Yenile</button>"</script>'][i%3]).encode()
        self.send_response(200)
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Type','text/html;charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
driver=(base/'driver.mjs').read_text().replace("from './prefs.mjs'","from './benchmarks/challenge/prefs.mjs'")
driver=driver.replace('[1,5,10,20,50,100]','[20]').replace('await sleep(1000)','await sleep(3000)')
start=driver.index("url:'data:")
end=driver.index('},s)',start)
driver=driver[:start]+"""url:'http://'+['article','form','app'][i%3]+'.localhost:'+process.env.SITE_PORT+'/'+i+(i%3===2?'#js':'#active')"""+driver[end:]
driver=driver.replace('  mapping={}',"""  for(const [i,{s}] of tabs.entries()){
   if(!await evaluate(s,['document.querySelectorAll("h2").length===600','memo.value==="yerel taslak"','host.shadowRoot.querySelector("button").textContent==="Yenile"'][i%3]))throw Error('site state')
  }
  mapping={}""")
with http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    os.environ['SITE_PORT']=str(server.server_port)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    for i in range(1,6):
        for arm in (['stock','max'] if i%2 else ['max','stock']):
            subprocess.run(['node','--input-type=module','-',arm,str(i)],input=driver,text=True,check=True,timeout=80)
    server.shutdown()
