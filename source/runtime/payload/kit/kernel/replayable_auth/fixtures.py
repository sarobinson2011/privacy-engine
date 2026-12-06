"""Independent literal wire oracle and signing via established cryptography/OpenSSL.
Keys are public deterministic laboratory keys; never production appointments.
"""
import hashlib,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from fixtures.construct import dataset,wire,sha
from fixtures.integrated import export

def transport(base,m,entries,fragment=997):
    d={'format':'CP4Y-REPLAYABLE-SOURCES-1','model':m['model'],'contract':m['contract'],'entries':{},'laboratory_only':True}
    for label,e in entries:
        old=base/e['path'];raw=old.read_bytes();virtual='virtual/'+label
        parts=[]
        for off in range(0,len(raw),fragment):
            b=raw[off:off+fragment];p='pieces/'+sha((label+str(off)).encode());out=base/p;out.parent.mkdir(exist_ok=True);out.write_bytes(b)
            parts.append({'path':p,'bytes':len(b),'sha256':sha(b)})
        if not parts:
            p='pieces/empty';(base/p).write_bytes(b'');parts=[{'path':p,'bytes':0,'sha256':sha(b'')}]
        d['entries'][virtual]={'expected':{'bytes':len(raw),'sha256':sha(raw)},'provider':{'kind':'fragment-files','parts':parts}}
        e['path']=virtual;old.unlink()
    p=base/'sources.json';p.write_bytes(wire(d));return p

def standalone(base):
    base=Path(base);base.mkdir(parents=True,exist_ok=True)
    def put(n,b):
        (base/n).write_bytes(b);return {'path':n,'bytes':len(b),'sha256':sha(b)}
    # Oracle constructs its own framing without importing kernel V2 encoders.
    length=lambda b:len(b).to_bytes(8,'big')+b
    outer=b'PE-TSE-IMMUTABLE-PROFILE-V1\n'+b''.join(length(n)+length(b) for n,b in [(b'SOURCE-OWNED-BODY',b'{"lab":true}\n'),(b'EXPRESSION-PROGRAM',b'{"program":[]}\n'),(b'PRIVACY',b'{"privacy":"conditional"}\n')])
    files={'evidence.tsv':b'field\tvalue\nLAB\tPASS\n','tokens.tsv':b'token\nalpha\nbeta\n','links.tsv':b'from\tto\nalpha\tbeta\n'}
    message=b'PE-TSE-PRIVACY-EVIDENCE-V2\n'+b''.join(files.values())
    key=Ed25519PrivateKey.from_private_bytes(bytes(range(32)));sig=key.sign(message);pub=key.public_key();pub.verify(sig,message)
    files['signature.txt']=b'LAB-AUTH '+sig.hex().encode()+b'\n'
    obj=b'PE-TSE-PRIVACY-EVIDENCE-OBJECT-V2\n'+b''.join(length(v) for v in files.values())
    m={'format':'CP4F-EXACT-BYTE-JOB-1','files':{'outer':put('outer',outer),**{n:put(n,b) for n,b in files.items()}},'object_sha256':sha(obj),'profile_sha256':sha(outer),'model':put('model.json',b'{"lab":"tiny"}\n'),'contract':put('contract.json',b'{"conditional":true}\n'),'scope':'ROOT-ELIGIBLE','phase':'STATIC-ADMISSION','canonical_model_sha256':sha(b'{"lab":"tiny"}\n')}
    sources=transport(base,m,list(m['files'].items()),fragment=7)
    job=base/'job.json';job.write_bytes(wire(m))
    oracle={'object_sha256':sha(obj),'outer_sha256':sha(outer),'message_sha256':sha(message),'public_key':pub.public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),'message_hex':message.hex(),'signature_hex':sig.hex(),'file_sha256':{n:sha(b) for n,b in {'outer':outer,**files}.items()}}
    (base/'oracle.json').write_bytes(wire(oracle));return job,sources,oracle

def integrated(base,family='GAMMA',native=False):
    base=Path(base);q,t=dataset(family);manifest,trusted=export(base,q,t);m=json.loads(manifest.read_bytes())
    entries=[('outer',m['records']['outer_hex'])]
    for scope,bundle in m['bundles'].items():
        for name,e in bundle['files'].items():entries.append((scope+'/'+name,e))
    sources=transport(base,m,entries)
    if native:
        if family!='GAMMA':raise ValueError('native integrated fixture is the explicit four-token GAMMA oracle')
        # Literal independently authored complete unit descriptor; full model is never expanded here.
        desc=b'LINKS 4 2 0\nG-N0\nG-N1\nG-N2\nG-N3\n0 1 1 SOURCE\n2 3 1 SOURCE\n'
        (base/'descriptor.txt').write_bytes(desc);catalog=json.loads(sources.read_bytes())
        for scope in m['bundles']:
            path=m['bundles'][scope]['files']['links.tsv']['path']
            catalog['entries'][path]['provider']={'kind':'retained-4V-emitter','descriptor':{'path':'descriptor.txt','bytes':len(desc),'sha256':sha(desc)},'serialization':'S90-FCR-S70-STATIC-LINKS-TSV'}
        sources.write_bytes(wire(catalog))
    manifest.write_bytes(wire(m))
    return manifest,trusted,sources
