"""Independently serialize a small signed V2 job; no production hash constructor."""
import json
from pathlib import Path
from fixtures.construct import dataset,wire,sha,l64

def make(path,scope="NOT-APPLICABLE"):
    path=Path(path);path.mkdir(parents=True,exist_ok=False);q,t=dataset();files={k:bytes.fromhex(v) for k,v in q['bundles'][scope]['files'].items()}
    def put(name,b):
        (path/name).write_bytes(b);return {'path':name,'bytes':len(b),'sha256':sha(b)}
    m=t['model'];names='\n'.join(x['id'] for x in m['tokens'])
    desc=(f'LINKS {len(m["tokens"])} {len(m["structural_edges"])} 0\n'+names+'\n'+''.join(f'{a} {b} {r} {k}\n' for a,b,r,k in m['structural_edges'])).encode()
    entries={'outer':put('outer.bin',bytes.fromhex(q['outer_hex']))}
    entries.update({name:put(name,b) for name,b in files.items()})
    job={'format':'CP4F-EXACT-BYTE-JOB-1','files':entries,'profile_sha256':q['profile_digest'],
        'object_sha256':sha(b'PE-TSE-PRIVACY-EVIDENCE-OBJECT-V2\n'+b''.join(l64(files[n]) for n in ('evidence.tsv','tokens.tsv','links.tsv','signature.txt'))),
        'model':put('model.txt',desc),'contract':put('contract.json',wire({'finite_contract':'small signed CP4F laboratory job; not source qualification'})),
        'scope':scope,'phase':'STATIC-ADMISSION','canonical_model_sha256':sha(wire(m))}
    (path/'job.json').write_bytes(wire(job));(path/'external-appointment.json').write_bytes(wire(t['appointment']));return path/'job.json'

if __name__=='__main__':make(Path(__file__).resolve().parent/'auth-small')
