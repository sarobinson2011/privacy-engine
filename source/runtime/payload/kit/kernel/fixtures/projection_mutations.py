"""Adversarial source-carrier substitutions, never modifying signed token bytes."""
import copy,json
from fixtures.construct import wire,sha

def standalone(q,t,oracle,name='P-N1'):
 oldref=t['occurrence_bindings'][name];obj=json.loads(bytes.fromhex(q['materials'][oldref['material_sha256']]))
 p=obj['payload'];obj['payload']={'format':'CP4L-OWNING-VALUE-1','binding':p['binding'],'token_id':name,'codec':p['codec'],'type_id':p['type_id'],'encoded_hex':oracle['values_hex'][name]};obj['dependencies']=[]
 raw=wire(obj);h=sha(raw);q['materials'][h]=raw.hex();ref=dict(oldref,material_sha256=h);t['anchors'][ref['source_anchor']]=h;t['occurrence_bindings'][name]=ref;q['occurrence_bindings'][name]=copy.deepcopy(ref)
 root=t['occurrence_source_ref'];d=json.loads(bytes.fromhex(q['materials'][root['material_sha256']]))
 for row in d['payload']['assignments']:
  if row['token_id']==name:row['value_ref']=ref
 d['dependencies']=[h if x==oldref['material_sha256'] else x for x in d['dependencies']]
 raw=wire(d);h=sha(raw);q['materials'][h]=raw.hex();root['material_sha256']=h;t['anchors'][root['source_anchor']]=h
