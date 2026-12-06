"""4Z session bindings and quiescent recovery. Lease accounting remains in superlib."""
import hashlib,json,os,secrets,shutil,time,zipfile
from pathlib import Path

def inventory(base):
 import superlib as s
 base=Path(base).resolve();h=hashlib.sha256();count=total=0
 m=json.loads((base/'manifest.json').read_bytes());derived={}
 for scope,item in m['bundles'].items():
  j={'format':'CP4F-EXACT-BYTE-JOB-1','files':{'outer':m['records']['outer_hex'],**item['files']},'object_sha256':item['object_sha256'],'profile_sha256':m['request']['profile_digest'],'model':m['model'],'contract':m['contract'],'scope':scope,'phase':m['request']['phase'],'canonical_model_sha256':m['canonical_model_sha256']}
  raw=s.core.wire(j);name='.4h-'+scope+'.job.json';derived[name]=raw
  h.update(s.core.wire({'derived_job':name,'sha256':hashlib.sha256(raw).hexdigest()}))
 for directory,dirs,names in os.walk(base):
  dirs.sort();names.sort()
  for n in dirs:s.need(not (Path(directory)/n).is_symlink(),'symlink input directory')
  for name in names:
   p=Path(directory)/name;relative=str(p.relative_to(base))
   if relative in derived:
    s.need(not p.is_symlink(),'derived job symlink')
    with p.open('rb') as f:raw=f.read(len(derived[relative])+1)
    s.need(raw==derived[relative],'derived acquisition job substitution');continue
   s.need(name!='.env' and not p.is_symlink() and p.is_file(),'regular isolated input files required')
   s.need(len(relative.encode())<=4096,'path capability')
   size=p.stat().st_size;digest=s.core.sha(p);h.update(s.core.wire({'path':relative,'bytes':size,'sha256':digest}));count+=1;total+=size
 return {'root':str(base),'files':count,'bytes':total,'directory_sha256':h.hexdigest()}

def create(task,source,interval=64*1048576,test=None,quantum=None):
 import superlib as s
 t=Path(task).resolve();base=Path(source).resolve();s.need(not t.exists(),'new isolated session directory required');s.need('Speak-up-appV3' not in t.parts and '.env' not in t.parts and not t.is_relative_to(base),'isolated state separate from input required')
 s.need(type(interval) is int and 1<=interval<=64*1048576,'checkpoint bytes capability')
 for name in ['manifest.json','trusted.json','sources.json']:s.need((base/name).is_file(),'missing '+name)
 m=json.loads((base/'manifest.json').read_bytes());s.need(m['request']['mode']=='CONDITIONAL-LAB','only conditional sessions enabled')
 s.need(m['canonical_model_sha256']!='dd946419e4fd4c657a0a0d663b145e958ddf3c4957bf006b94b5c3f7ec96e74d','full retained model not enabled by bounded 4Z kit')
 inv=inventory(base);t.mkdir(parents=True,mode=0o700);s.core.keygen(t/'execution.key');key=s.core.keyread(t/'execution.key')
 c={'format':'CP4Z-AUTH-SESSION-1','task':str(t),'nonce':secrets.token_hex(16),'implementation':s.binding(),'input':inv,'source':str(base),'scope':list(m['bundles']),'model':m['model'],'contract':m['contract'],'phase':m['request']['phase'],'interval':interval,'chunk_bytes':65536,'quantum_ns':s.QUANTUM if quantum is None else quantum,'test':test or {},'actual_admission':False}
 s.save(t/'CONFIG.json',c,key);b={'format':'CP4W-BUDGET-1','config_sha256':hashlib.sha256(s.core.wire(c)).hexdigest(),'sequence':0,'authorized_ns':0,'charged_ns':0,'lease':None,'attempts':0,'grants':{},'status':'INITIALIZED-NOT-STARTED','observed_stop_overrun_ns':0};s.save(t/'BUDGET.json',b,key)
 (t/'data').mkdir();s.save(t/'data/STATE.json',{'config_sha256':b['config_sha256'],'status':'PAUSED','stage':'NOT-STARTED','completed':{},'acquisition_committed':{},'authentication_prefix_committed':{},'reconstructed_prefix_bytes':0,'phase_seconds':{},'attempts':[],'result':None},key);return c

def state(t,key,c):
 import superlib as s
 v=s.read(t/'data/STATE.json',key);s.need(v['config_sha256']==hashlib.sha256(s.core.wire(c)).hexdigest(),'session substitution');return v

def validate_inputs(t,key,c):
 import superlib as s
 s.need(s.binding()==c['implementation'],'session implementation/backend/runtime changed')
 s.need(inventory(c['source'])==c['input'],'immutable input byte identity changed')
 return state(t,key,c)

def status(t,key,c):
 import superlib as s
 b=s.budget(t,key,c);v=state(t,key,c);running=False
 try:
  with s.Lock(t/'CONTROL.LOCK'):pass
 except s.core.Error:running=True
 return {'running':running,'status':b['status'],'session_status':v['status'],'stage':v['stage'],'authorized_seconds':b['authorized_ns']/s.NS,'charged_or_reserved_seconds':b['charged_ns']/s.NS,'remaining_budget_seconds':max(0,b['authorized_ns']-b['charged_ns'])/s.NS,'active_lease':b['lease'],'attempts':b['attempts'],'acquisition_committed_bytes':v['acquisition_committed'],'authentication_prefix_committed_bytes':v['authentication_prefix_committed'],'reconstructed_prefix_bytes_recorded':v['reconstructed_prefix_bytes'],'reconstruction_count_is_durable_lower_bound_after_abrupt_crash':True,'semantic_validation_complete':all('native-semantic:'+scope in v['completed'] for scope in c['scope']),'acquisition_and_signature_stages_complete':all(prefix+scope in v['completed'] for scope in c['scope'] for prefix in ('four-file:','pure-ed25519:')),'semantic_committed':v.get('semantic_committed',{}),'completed_stages':list(v['completed']),'phase_seconds_recorded':v['phase_seconds'],'authentication_complete':v['status']=='COMPLETE' and not v['result']['failures'],'actual_admission':False}

def verify_completion(t,key,c):
 import superlib as s
 v=validate_inputs(t,key,c);s.need(v['status']=='COMPLETE' and v['result'] is not None,'session not complete')
 for label,e in v['completed'].items():
  path=t/'data'/e['receipt'];s.need(s.core.sha(path)==e['sha256'],'stage receipt substitution');r=s.read(path,key);s.need(r['config_sha256']==v['config_sha256'] and r['complete'],'incomplete/incompatible stage receipt')
 s.need(not v['result']['profile_admitted'] and not v['result']['actual_qualification_established'],'qualification restriction')
 return {'result':'VERIFIED-CONDITIONAL-SESSION','failures':v['result']['failures'],'completed_stages':list(v['completed']),'input_identity':c['input'],'qualification_established':False,'actual_admission':False}

def backup(t,key,c):
 import superlib as s
 b=s.budget(t,key,c);s.need(b['lease'] is None,'settle interrupted lease first');validate_inputs(t,key,c)
 entries=[]
 for p in sorted((t/'data').rglob('*')):
  if p.is_file():
   s.need(not p.is_symlink(),'backup symlink');entries.append({'path':str(p.relative_to(t/'data')),'bytes':p.stat().st_size,'sha256':s.core.sha(p)})
 s.need(sum(x['bytes'] for x in entries)<=128*1048576,'bounded recovery archive capability')
 meta={'config_sha256':b['config_sha256'],'budget_sequence':b['sequence'],'charged_ns':b['charged_ns'],'authorized_ns':b['authorized_ns'],'files':entries};out=t/'backup.tmp';s.need(not out.exists(),'preserve existing unfinished backup')
 with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
  z.writestr('BACKUP.json',s.core.seal(meta,key))
  for e in entries:z.write(t/'data'/e['path'],e['path'])
 with out.open('rb') as f:os.fsync(f.fileno())
 (t/'backup-1.zip').unlink(missing_ok=True)
 if (t/'backup-0.zip').exists():os.replace(t/'backup-0.zip',t/'backup-1.zip')
 os.replace(out,t/'backup-0.zip');s.core.fsyncdir(t)
 return {'result':'PASS-QUIESCENT-BACKUP','path':str(t/'backup-0.zip'),'sha256':s.core.sha(t/'backup-0.zip'),'budget_restored_on_recovery':False}

def finish_restore(t,key):
 import superlib as s
 if not (t/'RESTORE.json').exists():return
 m=s.read(t/'RESTORE.json',key);tmp=t/'restore.tmp';data=t/'data';old=t/'previous-data'
 if tmp.exists():
  s.need(s.core.sha(tmp/'STATE.json')==m['state_sha256'],'restore state mutation')
  if data.exists():s.need(not old.exists(),'ambiguous restore');os.replace(data,old);s.core.fsyncdir(t)
  os.replace(tmp,data);s.core.fsyncdir(t)
 else:s.need(data.exists() and s.core.sha(data/'STATE.json')==m['state_sha256'],'incomplete restore')
 (t/'RESTORE.json').unlink();s.core.fsyncdir(t)

def restore(t,key,c,archive):
 import superlib as s
 import hmac
 b=s.budget(t,key,c);s.need(b['lease'] is None,'settle first');s.need(inventory(c['source'])==c['input'],'input mutation')
 tmp=t/'restore.tmp';s.need(not tmp.exists() and not (t/'previous-data').exists(),'preserve previous recovery directories')
 with zipfile.ZipFile(archive) as z:
  names=z.namelist();s.need(len(names)==len(set(names)) and 'BACKUP.json' in names,'archive membership');s.need(z.getinfo('BACKUP.json').file_size<=1048576,'archive metadata bound')
  d=json.loads(z.read('BACKUP.json'));s.need(hmac.compare_digest(d['mac'],hmac.new(key,s.core.wire(d['payload']),hashlib.sha256).hexdigest()),'backup MAC');m=d['payload']
  s.need(m['config_sha256']==b['config_sha256'] and b['sequence']>=m['budget_sequence'] and b['charged_ns']>=m['charged_ns'] and b['authorized_ns']>=m['authorized_ns'],'backup/budget rollback or substitution')
  s.need(set(names)=={'BACKUP.json'}|{e['path'] for e in m['files']} and sum(e['bytes'] for e in m['files'])<=128*1048576,'archive membership/size')
  tmp.mkdir()
  for e in m['files']:
   p=tmp/e['path'];s.need(not Path(e['path']).is_absolute() and '..' not in Path(e['path']).parts and z.getinfo(e['path']).file_size==e['bytes'],'archive path/size')
   p.parent.mkdir(parents=True,exist_ok=True)
   with z.open(e['path']) as src,p.open('xb') as out:shutil.copyfileobj(src,out,65536);out.flush();os.fsync(out.fileno())
   s.need(s.core.sha(p)==e['sha256'],'archive corruption')
  s.need(s.read(tmp/'STATE.json',key)['config_sha256']==b['config_sha256'],'state binding')
 s.save(t/'RESTORE.json',{'state_sha256':s.core.sha(tmp/'STATE.json')},key);finish_restore(t,key)
 return {'result':'RESTORED-EXPLICITLY','budget_charged_ns_unchanged':b['charged_ns'],'old_data_preserved':str(t/'previous-data'),'actual_admission':False}
