import sys,json,signal,time
from superlib import *
from auth_session.context import ACTIVE,SessionPause
from auth_session.session import Session
from integrated_auth.collector import run as collect
from sessionlib import validate_inputs,state

def emit(x):print(json.dumps(x,separators=(',',':')),flush=True)
def main():
 resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824));resource.setrlimit(resource.RLIMIT_FSIZE,(134217728,134217728))
 t,key,c=config(sys.argv[1]);finish_restore(t,key);v=state(t,key,c);began=time.monotonic()
 # All input/code hashing and bootstrap are inside the prepaid worker lease.
 v=validate_inputs(t,key,c);v['phase_seconds']['INPUT-RECHECK-AND-INITIALIZATION']=v['phase_seconds'].get('INPUT-RECHECK-AND-INITIALIZATION',0)+time.monotonic()-began
 session=Session(t,key,c,v);session.save();token=ACTIVE.set(session)
 try:
  emit({'ready':True})
  need(sys.stdin.readline()=='STEP\n','worker command')
  if v['status']=='COMPLETE':
   verify_completion(t,key,c);emit({'result':{'complete':True,'result':'PASS','failure':[]},'terminal_reuse':True});return
  base=Path(c['source']);ck=t/'data/collector.json'
  # One live run: periodic safe journals, not repeated fixed-byte collector calls.
  r=collect(base/'manifest.json',base/'trusted.json',ck,t/'execution.key',source_manifest=base/'sources.json',resume=ck.exists(),new_bytes=2**63-1,seconds=7*24*3600,chunk_bytes=c['chunk_bytes'],progress=session.progress)
  session.account();session.v.update(status='COMPLETE' if r['processing_complete'] else 'PAUSED',stage='ORDERED-COLLECTOR-COMPLETE',result=r);session.save()
  emit({'result':{'complete':r['processing_complete'],'result':'PASS' if not r['failures'] else 'REJECTED','failure':r['failures']}})
 finally:session.close();ACTIVE.reset(token)
if __name__=='__main__':
 def pause(*_):raise SessionPause('graceful session pause')
 signal.signal(signal.SIGTERM,pause);signal.signal(signal.SIGINT,pause)
 try:main()
 except SessionPause:emit({'paused':True})
 except BaseException as e:emit({'error':type(e).__name__+': '+str(e)});sys.exit(2)
