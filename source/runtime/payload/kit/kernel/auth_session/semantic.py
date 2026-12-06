"""Source-grounded durable semantic validation; unchanged 4V parser and byte state.
Local MAC state is trusted execution evidence, never an authority appointment.
"""
import hashlib,os,resource,subprocess,time
from pathlib import Path
from retained4V.adapter import core
from recovery_schedule.native import descriptor
from v4_ingest.records import require,canonical,digest,ValidationError
from auth_session.context import child_guard

class Service(core.Service):
 def __init__(self,args):
  self.buf=b'';guard=child_guard()
  def limits():
   if guard:guard()
   for kind,cap in [(resource.RLIMIT_AS,1073741824),(resource.RLIMIT_FSIZE,67108864),(resource.RLIMIT_NOFILE,64)]:
    soft,hard=resource.getrlimit(kind)
    if hard!=resource.RLIM_INFINITY:cap=min(cap,hard)
    resource.setrlimit(kind,(cap,cap))
  self.p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limits)
  try:self.ready=self.read(55);core.need(self.ready.get('ready'),'native service startup')
  except BaseException:self.close();raise

class Job(core.Job):
 def __init__(self,path,key,registry,entry):
  self.registry=registry;self.entry=entry
  registry.check_entry(entry);self.provider=registry.doc['entries'][entry['path']]['provider']
  super().__init__(path,key)
 def services(self,which):
  if which=='emit' and self.emitter is None:
   d=self.provider['descriptor'];p=self.registry.safe(d['path']);core.check_file(dict(d,path=str(p)))
   self.emitter=Service([str(core.ROOT/'native/emitter_service'),str(p),d['sha256']]);self.ready['emitter']=self.emitter.ready
  if which=='validate' and self.validator is None:
   m=self.manifest;self.validator=Service([str(core.ROOT/'native/validator_service'),m['descriptor']['path'],m['descriptor']['sha256'],str(m['expected']['bytes']),m['expected']['sha256']]);self.ready['validator']=self.validator.ready
 def produce(self,cursor,offset):
  self.registry.check_entry(self.entry)
  if self.provider['kind']=='retained-4V-emitter':return super().produce(cursor,offset)
  # Fragment identities are checked in full (at most 64 KiB each). Seek by the
  # exact catalog offsets, not prefix regeneration or symbolic value lookup.
  part=self.job/'spool.part';core.need(not part.is_symlink(),'spool symlink');part.unlink(missing_ok=True)
  began=time.monotonic();h=hashlib.sha256();n=0;position=0;cap=self.identity['spool_cap']
  with part.open('xb') as out:
   for e in self.provider['parts']:
    end=position+e['bytes']
    if end>offset and n<cap:
     p=self.registry.safe(e['path']);core.need(not p.is_symlink(),'fragment symlink')
     with p.open('rb') as f:b=f.read(65537)
     core.need(len(b)==e['bytes'] and hashlib.sha256(b).hexdigest()==e['sha256'],'fragment mutation')
     b=b[max(0,offset-position):][:cap-n];out.write(b);h.update(b);n+=len(b)
    position=end
   out.flush();os.fsync(out.fileno())
  core.need(n>0 or offset==self.entry['bytes'],'fragment source stalled')
  os.replace(part,self.job/'spool.bin');core.fsyncdir(self.job)
  return {'start':offset,'end':offset+n,'bytes':n,'sha256':h.hexdigest(),'cursor_hex':'-','eof':offset+n==self.entry['bytes'],'seconds':time.monotonic()-began,'rss_kib':None}

def validate(adapter,scope,scoped,request,values):
 session=adapter.session;root=session.t/'data';label='native-semantic:'+scope
 desc=root/(scope+'.semantic-descriptor');proof=descriptor(scoped,desc,request['phase'],values)
 e=adapter.m['bundles'][scope]['files']['links.tsv'];sources=adapter.sources
 require(sources is not None and sources.has(e),'replayable native semantic source capability',category='INCOMPLETE-EVIDENCE-UNIVERSE')
 sources.check_entry(e)
 prerequisites={name:session.v['completed'].get(name) for name in ['four-file:'+scope,'pure-ed25519:'+scope]}
 # Pending/failed authentication never becomes PASS by way of a semantic receipt.
 # Validation remains independently executable and the collector collects failures.
 binding={'scope':scope,'request':request,'proof':proof,'input':e,'sources':sources.binding,'prerequisites':prerequisites,'session':session.v['config_sha256'],'native':core.code_identity()}
 job=root/(scope+'.semantic-job');binding_path=root/(scope+'.semantic-binding.json')
 def work():
  def entry(path):return {'path':str(path.resolve()),'bytes':path.stat().st_size,'sha256':core.sha(path)}
  m={'format':'CP4V-BYTE-SOURCE-1','model':entry(adapter.base/adapter.m['model']['path']),'contract':entry(adapter.base/adapter.m['contract']['path']),'descriptor':entry(desc),'source':{'kind':'deterministic-laboratory-emitter'},'expected':{k:e[k] for k in ('bytes','sha256')},'serialization':'S90-FCR-S70-STATIC-LINKS-TSV','laboratory_only':True}
  if binding_path.exists():
   require(session.s.read(binding_path,session.key)==binding,'changed semantic prerequisites or cross-session state',category='INVALID-ACTION-CONTEXT')
  else:
   require(not job.exists(),'orphan semantic state; no silent reset',category='INVALID-EVIDENCE-DIGEST');session.s.save(binding_path,binding,session.key)
  if not job.exists():core.initialize(job,adapter.key_path,m,min(session.interval,67108864))
  with Job(job,adapter.key_path,sources,e) as j:
   require(j.manifest==m,'semantic input/descriptor substitution',category='INVALID-EVIDENCE-DIGEST')
   while True:
    adapter.remaining();r=dict(j.step(chunk_bytes=adapter.chunk))
    r['source_kind']='deterministic-laboratory-emitter' if j.provider['kind']=='retained-4V-emitter' else 'exact-laboratory-fragments'
    session.v.setdefault('semantic_committed',{})[scope]={'offset':r['offset'],'rows':r['rows'],'structural':r['structural'],'potential':r['potential'],'pending_bytes':r['pending_bytes'],'complete':r['complete'],'semantic_prefix_reread_bytes':0,'whole_stream_sha256':r['whole_stream_sha256'],'authentication_prerequisites_complete':all(prerequisites.values()),'native_peak_rss_kib':r['rss_kib'],'ready':j.ready,'spool_peak_job_bytes':j.peak_disk}
    session.progress({'phase':'committed-semantic','consumed':r['offset']})
    if r['complete'] or r['result']=='REJECTED':break
   require(r['result']!='REJECTED',(r.get('failure') or {}).get('detail','semantic rejection'),category=(r.get('failure') or {}).get('code','INVALID-PROFILE-SCHEMA'))
   require(r['structural']==proof['structural'] and r['potential']==proof['potential'],'separate scoped completeness',category='INCOMPLETE-EVIDENCE-UNIVERSE')
   require(r['whole_stream_sha256']==e['sha256'],'exact consumed stream identity',category='INVALID-EVIDENCE-DIGEST')
   return dict(r,structural_rows=r['structural'],potential_rows=r['potential'],complete_stream_sha256=r['whole_stream_sha256'],authentication_prerequisites_complete=all(prerequisites.values()))
 try:return session.stage(label,binding,work,lambda r:r['complete'])
 except core.Error as e:raise ValidationError(str(e),category='INVALID-EVIDENCE-DIGEST') from e
