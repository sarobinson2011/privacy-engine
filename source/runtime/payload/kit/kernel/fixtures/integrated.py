"""Export independently authored/signed GAMMA or DELTA into a file carrier."""
import copy
from pathlib import Path
from fixtures.construct import dataset,wire,sha
from integrated_auth.collector import VERSION

def export(path,q,t):
    path=Path(path);path.mkdir(parents=True,exist_ok=True)
    def put(name,b):
        p=path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        return {'path':name,'bytes':len(b),'sha256':sha(b)}
    request=copy.deepcopy(q);records={}
    for name in ('outer_hex','security_records_hex'):
        records[name]=put(name+'.bin',bytes.fromhex(request[name]));request[name]=None
    maps={}
    for name in ('materials','source_objects'):
        maps[name]={h:put(name+'/'+h,bytes.fromhex(b)) for h,b in request[name].items()};request[name]={}
    bundles={}
    for scope,item in request['bundles'].items():
        bundles[scope]={'files':{n:put(scope+'/'+n,bytes.fromhex(b)) for n,b in item['files'].items()},'object_sha256':item['object_sha256']}
    request['bundles']={scope:{} for scope in bundles}
    m={'format':VERSION,'request':request,'records':records,**maps,'bundles':bundles,'model':put('model.json',wire(t['model'])),
       'contract':put('contract.json',wire(t['evidence_contract'])),'canonical_model_sha256':sha(wire(t['model']))}
    (path/'manifest.json').write_bytes(wire(m));(path/'trusted.json').write_bytes(wire(t));return path/'manifest.json',path/'trusted.json'

def make(path,name='GAMMA',**kw):return export(path,*dataset(name,**kw))
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('directory',type=Path);p.add_argument('--family',default='GAMMA');a=p.parse_args();print(*make(a.directory,a.family),sep='\n')
