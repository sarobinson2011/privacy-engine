import json,os,pathlib,resource,shutil,sys,tempfile,time
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
import superlib as s
import sessionlib as sl
from launch import launch
began=time.monotonic()
with tempfile.TemporaryDirectory(prefix='4aa-extracted-session-') as td:
 r=pathlib.Path(td);base=r/'input';shutil.copytree(ROOT/'fixtures/CONDITIONAL-NATIVE',base);t=r/'session';sl.create(t,base,64,{'pause_stage':'native-semantic:'},2*10**9);t,key,c=s.config(t);s.grant(t,key,c,30,'fresh-extraction')
 def run():
  launch(t,key,c);end=time.monotonic()+12
  while time.monotonic()<end:
   v=sl.status(t,key,c)
   if not v['running'] and v['active_lease'] is None:return v
   time.sleep(.025)
  raise AssertionError('fresh session deadline')
 v=run();assert v['status']=='PAUSED' and not v['authentication_complete'] and bool(v['semantic_committed']);saved=v
 with s.Lock(t/'CONTROL.LOCK'):b=sl.backup(t,key,c)
 v=run();assert v['status']=='COMPLETE' and v['authentication_complete'];charge=s.budget(t,key,c)['charged_ns']
 with s.Lock(t/'CONTROL.LOCK'):sl.restore(t,key,c,b['path'])
 assert s.budget(t,key,c)['charged_ns']==charge
 v=run();assert v['status']=='COMPLETE';verified=sl.verify_completion(t,key,c);assert verified['failures']==[]
 print(json.dumps({'result':'PASS-FRESH-EXTRACTION-SESSION-RECOVERY','seconds':time.monotonic()-began,'paused_acquisition':saved['acquisition_committed_bytes'],'paused_authentication_prefix':saved['authentication_prefix_committed_bytes'],'paused_semantics':saved['semantic_committed'],'completed_stages':v['completed_stages'],'charged_seconds':v['charged_or_reserved_seconds'],'restored_budget_unchanged':True,'full_stream_processed':False,'actual_admission':False}))
