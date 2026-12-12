"""Synthetic state only. No browser, filesystem tools or network."""
import sys, json, secrets, itertools
events=itertools.count(1)
sessions, pending = {}, {}
fields = dict(session_create=[], navigate=['sid','url'], read=['sid'], click=['sid','ref'])
tools = [dict(name=k,description='Synthetic '+k,inputSchema=dict(type='object',
         required=v,properties={p:dict(type='string') for p in v},additionalProperties=False))
         for k,v in fields.items()]

def respond(result):
    print(json.dumps(dict(jsonrpc='2.0',id=i,result=result)),flush=True)

def report(data,error=False):
    print(json.dumps(dict(id=next(events),action=name if name in fields else "unknown",status=data if error else 'ok')),file=sys.stderr,flush=True)
    respond(dict(content=[dict(type='text',text=json.dumps(data))],isError=error))

for line in (sys.stdin if __name__=='__main__' else ()):
    r=json.loads(line)
    i,m,p=r.get('id'),r['method'],r.get('params',{})
    if m=='initialize':
        respond(dict(protocolVersion='2025-11-25',capabilities=dict(tools={}),
                     serverInfo=dict(name='fixture',version='0.1')))
    elif m=='tools/list':
        respond(dict(tools=tools))
    elif m=='notifications/cancelled':
        key=p['requestId']
        if key in pending:
            print(json.dumps(dict(id=next(events),action=pending.pop(key),status='cancelled')),file=sys.stderr,flush=True)
    elif m=='tools/call':
        name,a=p['name'],p['arguments']
        sid=a.get('sid')
        if name not in fields or set(a)!=set(fields[name]) or any(type(x)!=str for x in a.values()):
            report('invalid',True)
        elif name=='session_create':
            sid=secrets.token_hex(16)
            sessions[sid]=dict(page='',clicks=0)
            report(sid)
        elif sid not in sessions:
            report('denied',True)
        elif name=='navigate':
            if a['url']=='fixture:wait':
                pending[i]=name
            elif a['url']=='fixture:doc':
                sessions[sid]['page']='doc'
                report('ok')
            else:
                report('denied',True)
        elif name=='read':
            report(sessions[sid])
        elif a['ref']=='button' and sessions[sid]['page']=='doc':
            sessions[sid]['clicks']+=1
            report('ok')
        else:
            report('denied',True)
    elif m=='ping':
        respond({})
    elif i is not None:
        print(json.dumps(dict(jsonrpc='2.0',id=i,error=dict(code=-32601,message='unsupported'))),flush=True)
