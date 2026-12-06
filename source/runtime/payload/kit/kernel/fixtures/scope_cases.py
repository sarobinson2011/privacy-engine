"""Independent small exhaustive fixture oracle; does not import scope_auth."""
import copy,json
from pathlib import Path
from .construct import dataset,wire,sha,model_literal

def disconnected():
    surfaces=[{'node_id':'LAB:'+s,'declared_exposure':'CONFIDENTIAL','reuse':'GENERATION-CONSTANT'} for s in ('root','used','unrelated')]
    slots=[('C-N'+str(i),surfaces[i%3]['node_id'],'SYMBOLIC-U-ONE' if i<3 else 'SYMBOLIC-U-TWO') for i in range(6)]
    pairs=[(0,3),(1,4),(2,5)]
    model=model_literal(surfaces,slots,[],pairs)
    for t in model['tokens']:
        t['reuse']='GENERATION-CONSTANT';t['arbitrary']=False;t['symbolic_digest']=sha(('CONSTANT:'+t['surface']).encode())
    return dataset('GAMMA',model_override=(model,pairs))

def change_material(q,t,ref,fn):
    obj=json.loads(bytes.fromhex(q['materials'][ref['material_sha256']]))
    fn(obj['payload']);raw=wire(obj);ref['material_sha256']=sha(raw);q['materials'][sha(raw)]=raw.hex();t['anchors'][ref['source_anchor']]=sha(raw)

def export(q,t,path):
    path=Path(path);path.mkdir(parents=True,exist_ok=False);objects=[]
    request={k:v for k,v in q.items() if k not in ('materials','source_objects','bundles')}
    def put(name,b):
        p=path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        return {'path':name,'bytes':len(b),'sha256':sha(b)}
    for directory in ('materials','source_objects'):
        for h,v in q[directory].items():objects.append({'directory':directory,'digest':h,'blob':put('objects/'+directory+'/'+h,bytes.fromhex(v))})
    bundles={scope:{'object_sha256':b['object_sha256'],'files':{n:put('bundles/'+scope+'/'+n,bytes.fromhex(v)) for n,v in b['files'].items()}} for scope,b in q['bundles'].items()}
    (path/'acquisition.json').write_bytes(wire({'format':'CP4E-FILE-ACQUISITION-V1','request':request,'objects':objects,'bundles':bundles}))
    (path/'lab-contract.json').write_bytes(wire(t))
    return path/'acquisition.json'

if __name__=='__main__':
    root=Path(__file__).resolve().parent
    for name,data in [('connected',dataset()),('disconnected',disconnected())]:export(*data,root/('scope-'+name))
