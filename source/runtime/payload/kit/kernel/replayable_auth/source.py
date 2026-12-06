"""Exact bounded replay readers. Seeking reconstructs from byte zero, never a digest.

Catalogs are local transport descriptions, not authoritative source objects.
Retained semantic collector still establishes source/model/scope correspondence.
"""
import contextlib,fcntl,hashlib,os,tempfile,resource,subprocess,time
from pathlib import Path
from v4_ingest.records import parse,canonical
from link_recovery.cli import RecoveryError
CAP=65536
SPOOL_CAP=64*1024*1024
META=1048576

class SourceError(RecoveryError,ValueError):
    category='INVALID-EVIDENCE-DIGEST'

def need(v,s):
    if not v:raise SourceError(s)
def sha(path,tick=None):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        while b:=f.read(CAP):
            if tick:tick()
            h.update(b)
    return h.hexdigest()
def read_meta(path):
    with Path(path).open('rb') as f:b=f.read(META+1)
    need(len(b)<=META,'source catalog capability');return b

def identity():
    root=Path(__file__).resolve().parents[1]
    names=['replayable_auth/source.py','replayable_auth/__init__.py','retained4V/adapter/core.py','retained4V/native/emitter_service','retained4V/native/emitter_service.cpp']
    return {n:sha(root/n) for n in names}

class Registry:
    def __init__(self,path,base,model=None,contract=None):
        self.path=Path(path).resolve();self.base=Path(base).resolve();self.raw=read_meta(self.path);self.doc=parse(self.raw)
        d=self.doc
        need(set(d)=={'format','model','contract','entries','laboratory_only'},'exact source catalog fields')
        need(d['format']=='CP4Y-REPLAYABLE-SOURCES-1' and d['laboratory_only'] is True,'conditional catalog only')
        need(isinstance(d['entries'],dict) and 0<len(d['entries'])<=64,'source directory capability')
        if model is not None:need(d['model']==model and d['contract']==contract,'source model/contract substitution')
        for name,e in d['entries'].items():
            self.safe(name)
            need(set(e)=={'expected','provider'},'source entry fields')
            x=e['expected'];need(set(x)=={'bytes','sha256'} and type(x['bytes']) is int and 0<=x['bytes']<2**64,'source U64 byte length')
            need(isinstance(x['sha256'],str) and len(x['sha256'])==64 and all(c in '0123456789abcdef' for c in x['sha256']),'source digest')
            p=e['provider'];need(p.get('kind') in ('fragment-files','retained-4V-emitter'),'supported replayable provider')
            if p['kind']=='fragment-files':
                need(set(p)=={'kind','parts'} and 0<len(p['parts'])<=4096,'fragment directory capability')
                for part in p['parts']:
                    need(set(part)=={'path','bytes','sha256'} and type(part['bytes']) is int and 0<=part['bytes']<=CAP,'bounded fragment')
                    self.safe(part['path'])
                need(sum(q['bytes'] for q in p['parts'])==x['bytes'],'fragment length coverage')
            else:
                need(set(p)=={'kind','descriptor','serialization'},'emitter descriptor fields')
                need(p['serialization']=='S90-FCR-S70-STATIC-LINKS-TSV','emitter serialization')
                need(set(p['descriptor'])=={'path','bytes','sha256'},'exact descriptor identity');self.safe(p['descriptor']['path'])
        self.binding={'catalog_path':str(self.path),'catalog_sha256':hashlib.sha256(self.raw).hexdigest(),'base':str(self.base),'model':d['model'],'contract':d['contract'],'implementation':identity()}
        self.deadline=None;self.service_pool=None
        self.metrics={'delivered_bytes':0,'regenerated_bytes':0,'spool_peak_bytes':0,'open_readers':0,'peak_readers':0}
    def tick(self):
        if self.deadline is not None:need(time.monotonic()<self.deadline,'source deadline; durable checkpoint unchanged')
    def safe(self,name):
        p=Path(name);need(isinstance(name,str) and name and not p.is_absolute() and '..' not in p.parts and '.env' not in p.parts,'contained source path')
        q=self.base/p;need(q.resolve().is_relative_to(self.base),'source path escape');return q
    def recheck(self):
        self.tick();need(read_meta(self.path)==self.raw,'source catalog mutation')
    def has(self,e):return e['path'] in self.doc['entries']
    def check_entry(self,e):
        self.recheck();need(self.has(e),'source unavailable')
        need({k:e[k] for k in ('bytes','sha256')}==self.doc['entries'][e['path']]['expected'],'source entry identity substitution')
    def open(self,e):self.check_entry(e);return Reader(self,e)
    def chunks(self,e,n):
        need(type(n) is int and 1<=n<=1048576,'chunk capability')
        if not self.has(e):
            from integrated_auth.adapters import chunks
            yield from chunks(self.base,e,n);return
        with self.open(e) as f:
            while b:=f.read(n):yield b
    def small(self,e,limit):
        need(e['bytes']<=limit,'small source capability')
        out=bytearray()
        for b in self.chunks(e,min(CAP,limit or 1)):
            out.extend(b);need(len(out)<=limit,'small source overflow')
        return bytes(out)
    def signed_message(self,m,base,n):
        from v4_ingest.wire import SIGN_DOMAIN,FILES
        from large_auth.core import validate_manifest
        need(Path(base).resolve()==self.base,'source base substitution');validate_manifest(m,self.base)
        need(m['model']==self.doc['model'] and m['contract']==self.doc['contract'],'signed source model/contract substitution')
        yield SIGN_DOMAIN
        for name in FILES[:3]:yield from self.chunks(m['files'][name],n)
        self.recheck()
    def produce(self,e):
        self.check_entry(e);p=self.doc['entries'][e['path']]['provider']
        if p['kind']=='fragment-files':
            for part in p['parts']:
                path=self.safe(part['path']);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
                with os.fdopen(fd,'rb') as f:
                    b=f.read(CAP+1)
                need(len(b)==part['bytes'] and hashlib.sha256(b).hexdigest()==part['sha256'],'fragment byte mutation/truncation')
                yield b
        else:
            from retained4V.adapter.core import Service
            descriptor=p['descriptor'];path=self.safe(descriptor['path'])
            need(path.stat().st_size==descriptor['bytes'] and sha(path,self.tick)==descriptor['sha256'],'emitter descriptor mutation')
            binary=Path(__file__).resolve().parents[1]/'retained4V/native/emitter_service'
            # The provider's own code is pinned in every checkpoint, never a source appointment.
            registry=self
            class BoundedService(Service):
                def read(self,seconds):
                    registry.tick()
                    if registry.deadline is not None:seconds=min(seconds,max(.001,registry.deadline-time.monotonic()))
                    return super().read(seconds)
                def __init__(self,args):
                    self.buf=b''
                    from auth_session.context import child_guard
                    guard=child_guard()
                    def limits():
                        if guard:guard()
                        for kind,cap in ((resource.RLIMIT_AS,1073741824),(resource.RLIMIT_FSIZE,SPOOL_CAP),(resource.RLIMIT_NOFILE,64)):
                            soft,hard=resource.getrlimit(kind)
                            if hard!=resource.RLIM_INFINITY:cap=min(cap,hard)
                            if soft!=resource.RLIM_INFINITY:cap=min(cap,soft)
                            resource.setrlimit(kind,(cap,cap))
                    self.p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limits)
                    try:self.ready=self.read(55);need(self.ready.get('ready') is True,'worker not ready')
                    except BaseException:self.close();raise
            poolkey=(str(path),descriptor['sha256'])
            try:
                if self.service_pool is not None and poolkey in self.service_pool:
                    service=self.service_pool[poolkey];self.metrics['index_reuses']=self.metrics.get('index_reuses',0)+1
                else:
                    if self.service_pool is not None:need(len(self.service_pool)<3,'persistent emitter index capability: at most three distinct descriptors')
                    service=BoundedService([str(binary),str(path),descriptor['sha256']]);self.metrics['index_startups']=self.metrics.get('index_startups',0)+1
                    if self.service_pool is not None:self.service_pool[poolkey]=service
            except Exception as exc:raise SourceError('native emitter unavailable or rejected descriptor: '+str(exc)) from exc
            try:
                with tempfile.TemporaryDirectory(prefix='4y-spool-') as td:
                    spool=Path(td)/'part';cursor='-';offset=0
                    while True:
                        spool.unlink(missing_ok=True)
                        v=service.ask(f'EMIT {SPOOL_CAP} 50 {cursor} {str(spool).encode().hex()}')
                        self.metrics['native_peak_rss_kib']=max(self.metrics.get('native_peak_rss_kib',0),v['rss_kib'])
                        need(v['start']==offset and 0<=v['bytes']<=SPOOL_CAP and v['end']==offset+v['bytes'],'emitter cursor/length')
                        need(spool.stat().st_size==v['bytes'],'spool size')
                        need(sha(spool,self.tick)==v['sha256'],'spool digest')
                        self.metrics['spool_peak_bytes']=max(self.metrics['spool_peak_bytes'],v['bytes'])
                        offset=v['end'];need(offset<=e['bytes'],'source overrun')
                        cursor=v['cursor_hex']
                        with spool.open('rb') as f:
                            while b:=f.read(CAP):
                                self.tick();yield b
                        if v['eof']:break
                        need(v['bytes']>0,'emitter stalled')
            except Exception as exc:
                if isinstance(exc,(SourceError,OSError)):raise
                raise SourceError('native byte-source failure: '+str(exc)) from exc
            finally:
                if self.service_pool is None:service.close()
        self.recheck()

class Reader:
    def __init__(self,registry,entry):
        self.r=registry;self.e=entry;self.closed=False;self.reset()
        self.r.metrics['open_readers']+=1;self.r.metrics['peak_readers']=max(self.r.metrics['peak_readers'],self.r.metrics['open_readers'])
    def reset(self):
        if hasattr(self,'it'):self.it.close()
        self.it=self.r.produce(self.e);self.pending=b'';self.pos=0;self.h=hashlib.sha256();self.eof=False
    def read(self,n):
        self.r.tick()
        need(not self.closed and type(n) is int and 0<=n<=1048576,'bounded source read')
        if n==0:return b''
        while not self.pending and not self.eof:
            try:self.pending=next(self.it)
            except StopIteration:
                self.eof=True;need(self.pos==self.e['bytes'] and self.h.hexdigest()==self.e['sha256'],'complete consumed source identity mismatch')
        b=self.pending[:n];self.pending=self.pending[n:];self.pos+=len(b);self.h.update(b)
        need(self.pos<=self.e['bytes'],'source length overflow');self.r.metrics['delivered_bytes']+=len(b)
        return b
    def seek(self,offset):
        need(type(offset) is int and 0<=offset<=self.e['bytes'],'source seek range')
        if offset<self.pos:self.reset()
        while self.pos<offset:
            b=self.read(min(CAP,offset-self.pos));need(bool(b),'truncated seek prefix');self.r.metrics['regenerated_bytes']+=len(b)
        return offset
    def close(self):
        if not self.closed:self.it.close();self.closed=True;self.r.metrics['open_readers']-=1
    def __enter__(self):return self
    def __exit__(self,*a):self.close()

class Access:
    """Explicit file or replay handle used by the unchanged hash state machine."""
    def __init__(self,base,entry,registry=None):
        self.registry=registry;self.entry=entry;self.virtual=registry is not None and registry.has(entry)
        if self.virtual:self.fd=registry.open(entry);self.initial=None
        else:
            from large_auth.core import mark
            self.fd=os.open(Path(base)/entry['path'],os.O_RDONLY|os.O_NOFOLLOW)
            try:
                fcntl.flock(self.fd,fcntl.LOCK_SH|fcntl.LOCK_NB);self.initial=mark(self.fd)
                need(self.initial[2]==entry['bytes'],'input size changed')
            except BaseException:os.close(self.fd);raise
    def read(self,n):return self.fd.read(n) if self.virtual else os.read(self.fd,n)
    def seek(self,n):return self.fd.seek(n) if self.virtual else os.lseek(self.fd,n,os.SEEK_SET)
    def recheck(self):
        if self.virtual:self.registry.check_entry(self.entry)
        else:
            from large_auth.core import mark
            need(mark(self.fd)==self.initial,'input changed during processing')
    def close(self):self.fd.close() if self.virtual else os.close(self.fd)
