"""Independent occurrence fixtures/oracle. No occurrence adapter/index imported."""
import copy,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .construct import dataset,wire,sha,tsv,l64,TOKEN_HEADER,LINK_HEADER,EVIDENCE_HEADER

def tse_bytes(body):
 name=b'PE-TSE-BYTES';return b'TSEV1'+len(name).to_bytes(4,'big')+name+b'\1'+l64(body)

def make_data(phase='E',family='GAMMA',disconnected=False,value_bytes=3,codec='TSEV1',semantic_documents=0):
 if disconnected:
  from .scope_cases import disconnected as separate
  q,t=separate()
 else:q,t=dataset(family,semantic_documents=semantic_documents)
 def material(anchor,payload,dependencies=None):
  raw=wire({'format':'CP3-LAB-MATERIAL-V1','payload':payload,'dependencies':dependencies or []});h=sha(raw);q['materials'][h]=raw.hex();t['anchors'][anchor]=h
  return {'owner_source_id':t['source_id'],'source_sha256':t['source_sha256'],'source_anchor':anchor,'material_sha256':h}
 def payload(ref):return json.loads(bytes.fromhex(q['materials'][ref['material_sha256']]))['payload']
 model=t['model'];q['phase']=phase
 security=json.loads(bytes.fromhex(q['security_records_hex']));security['phase']=phase
 t['applicability_dependencies']['phase']=phase
 for a in security['records']['POLICY-APPLICABILITY']['instances']:
  a['stage']=phase;a['dependency_evidence']=material('occurrence-dependencies',t['applicability_dependencies'])
 q['security_records_hex']=wire(security).hex()
 binding={'source_id':t['source_id'],'source_sha256':t['source_sha256'],'model_sha256':sha(wire(model)),'profile_sha256':q['profile_digest'],'contract_sha256':sha(wire(t['evidence_contract'])),'phase':phase,'attempt':q['attempt'],'mapping_digest':q['mapping_digest']}
 values={};assignments=[]
 for i,token in enumerate(model['tokens']):
  # Exact equality groups are independently authored. Distinct occurrences stay
  # distinct even when values equal. Disconnected constants match by surface.
  group=i%3 if disconnected else i%2
  body=bytes([65+group])*value_bytes
  raw=tse_bytes(body) if codec=='TSEV1' else wire(body.hex())
  values[token['id']]=raw;typ='PE-TSE-BYTES' if codec=='TSEV1' else 'BYTES'
  ref=material('owning-value-'+str(i),{'format':'CP4L-OWNING-VALUE-1','binding':binding,'token_id':token['id'],'codec':codec,'type_id':typ,'encoded_hex':raw.hex()})
  q['occurrence_bindings'][token['id']]=ref;t['occurrence_bindings'][token['id']]=copy.deepcopy(ref)
  assignments.append({'token_id':token['id'],'surface_id':token['surface'],'context':token['context'],'record':token['record'],'codec':codec,'type_id':typ,'value_ref':ref})
 t['occurrence_source_ref']=material('complete-owning-occurrences',{'format':'CP4L-OWNING-OCCURRENCES-1','binding':binding,'types':[],'assignments':assignments},[r['value_ref']['material_sha256'] for r in assignments])
 # Exhaustive tiny oracle compares original full byte strings, never hashes or
 # the implementation's equality/group/index/closure logic.
 linkrows={(model['tokens'][a]['id'],model['tokens'][b]['id'],f'{order:06}',kind) for a,b,order,kind in model['structural_edges']}
 for i,left in enumerate(model['tokens']):
  for right in model['tokens'][i+1:]:
   if values[left['id']]==values[right['id']]:linkrows.add((left['id'],right['id'],'000000','EQUALS'))
 scope_source=payload(t['scope_source_ref']);adj={x['id']:set() for x in model['tokens']}
 for a,b,_,_ in linkrows:adj[a].add(b);adj[b].add(a)
 key=Ed25519PrivateKey.from_private_bytes(sha(('PUBLIC CP3 UNIT FIXTURE KEY '+family).encode()).encode()[:32])
 oracle={}
 for scope in ('ROOT-ELIGIBLE','SCOPED-USED','NOT-APPLICABLE'):
  chosen=set(adj) if scope=='NOT-APPLICABLE' else set(scope_source['seeds'][scope]);old=None
  while old!=chosen:
   old=set(chosen)
   for x in old:chosen.update(adj[x])
  indices=[x['index'] for x in model['tokens'] if x['id'] in chosen]
  tokens=tsv(TOKEN_HEADER,[[f'{j+1:06}',x['surface'],x['context'],x['id'],sha(values[x['id']]),x['exposure'],x['reuse']] for j,x in enumerate(x for x in model['tokens'] if x['id'] in chosen)])
  selected=sorted(r for r in linkrows if r[0] in chosen and r[1] in chosen)
  links=tsv(LINK_HEADER,[[f'{i+1:06}',*r] for i,r in enumerate(selected)])
  prior=payload(t['scope_binding_refs'][scope]);prior.update(phase=phase,closure_node_indices=indices,security_records_sha256=sha(bytes.fromhex(q['security_records_hex'])))
  oldev=bytes.fromhex(q['bundles'][scope]['files']['evidence.tsv']).decode().splitlines()[1].split('\t');row=dict(zip(EVIDENCE_HEADER,oldev));kind='COMPOSITION' if scope=='NOT-APPLICABLE' else 'COMPONENT'
  row.update(evidence_kind=kind,evidence_id=row['profile_id']+'#'+kind+'-'+('ALL' if scope=='NOT-APPLICABLE' else scope),scope_id=row['profile_id']+'#OCCURRENCE-SET-'+sha(tokens),tokens_sha256=sha(tokens),links_sha256=sha(links))
  ev=tsv(EVIDENCE_HEADER,[[row[k] for k in EVIDENCE_HEADER]]);signature=key.sign(b'PE-TSE-PRIVACY-EVIDENCE-V2\n'+ev+tokens+links)
  files={'evidence.tsv':ev,'tokens.tsv':tokens,'links.tsv':links,'signature.txt':(t['appointment']['authority_id']+' '+signature.hex()+'\n').encode()}
  obj=sha(b'PE-TSE-PRIVACY-EVIDENCE-OBJECT-V2\n'+b''.join(l64(files[n]) for n in ('evidence.tsv','tokens.tsv','links.tsv','signature.txt')))
  q['bundles'][scope]={'files':{n:b.hex() for n,b in files.items()},'object_sha256':obj};prior.update(bundle_object_sha256=obj,file_identities={n:{'bytes':len(b),'sha256':sha(b)} for n,b in files.items()})
  t['scope_binding_refs'][scope]=material('occurrence-scope-'+scope,prior)
  oracle[scope]={'indices':indices,'tokens_sha256':sha(tokens),'links_sha256':sha(links),'structural':sum(r[2]!='000000' for r in selected),'potential':sum(r[2]=='000000' for r in selected)}
 return q,t,oracle

def export(path,**kw):
 from .integrated import export as files
 q,t,oracle=make_data(**kw);m,tp=files(path,q,t);(Path(path)/'oracle.json').write_bytes(wire(oracle));return m,tp
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('directory');p.add_argument('--phase',default='E');p.add_argument('--value-bytes',type=int,default=3);p.add_argument('--codec',default='TSEV1');p.add_argument('--disconnected',action='store_true');a=p.parse_args();print(*export(a.directory,phase=a.phase,value_bytes=a.value_bytes,codec=a.codec,disconnected=a.disconnected),sep='\n')
