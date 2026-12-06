"""4W local supervision. No qualification, authentication or admission authority."""
import ctypes,fcntl,hashlib,json,os,resource,secrets,signal,subprocess,sys,time,zipfile,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'kernel'))
from retained4V.adapter import core
NS=10**9; QUANTUM=120*NS; LOG_CAP=1048576
LIBC=ctypes.CDLL(None,use_errno=True)
def now():return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
def boot():return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
def need(x,msg):core.need(x,msg)
def save(p,obj,key):
 data=core.seal(obj,key);need(len(data)<=1048576,'bounded supervisor metadata');core.atom(p,data)
def read(p,key):
 import hmac
 d=core.load_json(p,1048576);need(set(d)=={'payload','mac'},'state envelope');need(hmac.compare_digest(d['mac'],hmac.new(key,core.wire(d['payload']),hashlib.sha256).hexdigest()),'corrupt state or wrong key');return d['payload']
def binding():
 from pure_auth.controller import identity
 names=['superlib.py','worker.py','supervisor.py','launch.py','sessionlib.py']
 paths=[ROOT/n for n in names]+sorted((ROOT/'kernel').rglob('*.py'))
 return {'code':{str(p.relative_to(ROOT)):core.sha(p) for p in paths},'backend':identity(),'emitter':core.sha(ROOT/'kernel/retained4V/native/emitter_service'),'semantic_native':core.code_identity(),'package_path':str(ROOT),'python':sys.version,'python_executable_sha256':core.sha(Path(sys.executable).resolve()),'shared_libraries':core.runtime(),'platform':'Linux pidfd + prctl PDEATHSIG + CLOCK_BOOTTIME'}
def death(parent,limits=False):
 if LIBC.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'prctl')
 if os.getppid()!=parent:os._exit(91)
 if limits:
  resource.setrlimit(resource.RLIMIT_AS,(1610612736,1610612736));resource.setrlimit(resource.RLIMIT_FSIZE,(core.LIMIT,core.LIMIT));resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
def spawn(args,**kw):
 parent=os.getpid();return subprocess.Popen(args,preexec_fn=lambda:death(parent),**kw)
def killfd(fd,sig=signal.SIGKILL):
 try:signal.pidfd_send_signal(fd,sig)
 except ProcessLookupError:pass
class Lock:
 def __init__(self,p):
  self.fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
  try:fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BaseException:os.close(self.fd);raise core.Error('another writer/launch holds the task lock')
 def close(self):os.close(self.fd)
 def __enter__(self):return self
 def __exit__(self,*a):self.close()
def config(task):
 t=Path(task).resolve();key=core.keyread(t/'execution.key');c=read(t/'CONFIG.json',key)
 need(c['task']==str(t),'cross-task substitution');return t,key,c
def budget(t,key,c):
 b=read(t/'BUDGET.json',key);need(b['config_sha256']==hashlib.sha256(core.wire(c)).hexdigest(),'budget/job substitution');need(0<=b['charged_ns'] and 0<=b['authorized_ns'],'budget integer domain');return b
def bsave(t,key,b):b['sequence']+=1;save(t/'BUDGET.json',b,key)
def grant(t,key,c,seconds,gid):
 b=budget(t,key,c);need(b['lease'] is None,'pause before granting budget');need(0<seconds<=7*24*3600 and len(gid)<=64 and gid,'grant bounds');amount=int(seconds*NS)
 if gid in b['grants']:need(b['grants'][gid]==amount,'grant id reused with different amount');return b
 need(len(b['grants'])<128,'grant catalog capability');b['grants'][gid]=amount;b['authorized_ns']+=amount;bsave(t,key,b);return b
def reserve(t,key,c):
 b=budget(t,key,c)
 if b['lease'] is not None:
  # Unsettled attempt is conservatively fully charged; no refund on uncertainty.
  b['lease']=None;b['status']='RECOVERED-UNCERTAIN-LEASE-FULLY-CHARGED';bsave(t,key,b)
 remaining=b['authorized_ns']-b['charged_ns'];need(remaining>0,'aggregate budget exhausted; explicit additional grant required')
 n=min(c['quantum_ns'],remaining);start=now();b['attempts']+=1;b['charged_ns']+=n;b['lease']={'id':secrets.token_hex(16),'start_ns':start,'deadline_ns':start+n,'reserved_ns':n,'boot_id':boot()};b['status']='RUNNING';bsave(t,key,b);return b

def renew(t,key,c,b):
 lease=b['lease'];remaining=b['authorized_ns']-b['charged_ns'];n=min(c['quantum_ns'],remaining)
 if n<=0 or now()>=lease['deadline_ns']:return False
 before=now();old_deadline=lease['deadline_ns'];lease['deadline_ns']+=n;lease['reserved_ns']+=n;b['charged_ns']+=n;bsave(t,key,b);after=now()
 log(t,{'event':'LEASE-RENEWED','sequence':b['sequence'],'lead_before_seconds':(old_deadline-before)/NS,'publication_seconds':(after-before)/NS,'new_deadline_ns':lease['deadline_ns'],'authorized_seconds':b['authorized_ns']/NS,'charged_or_reserved_seconds':b['charged_ns']/NS});return True

def settle(t,key,b,status,detail=None):
 lease=b['lease'];end=now()
 if lease:
  elapsed=max(0,end-lease['start_ns']);unused=max(0,lease['reserved_ns']-elapsed);over=max(0,elapsed-lease['reserved_ns']);b['charged_ns']+=over-unused;b['observed_stop_overrun_ns']+=over;b['last_attempt']={'lease_id':lease['id'],'elapsed_ns':elapsed,'unused_refunded_ns':unused,'stop_overrun_ns':over};b['lease']=None
 b['status']=status;b['detail']=detail;bsave(t,key,b)

def log(t,event):
 d=core.wire({'utc_ns':time.time_ns(),**event});need(len(d)<16384,'log record cap');p=t/'progress.log'
 if p.exists() and p.stat().st_size+len(d)>LOG_CAP:
  (t/'progress.log.2').unlink(missing_ok=True)
  if (t/'progress.log.1').exists():os.replace(t/'progress.log.1',t/'progress.log.2')
  os.replace(p,t/'progress.log.1')
 with p.open('ab') as f:f.write(d);f.flush()


from sessionlib import status,backup,restore,finish_restore,create,verify_completion
