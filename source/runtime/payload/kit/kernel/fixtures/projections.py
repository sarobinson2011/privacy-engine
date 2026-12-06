"""Independent JSON-value projection and exhaustive small-link oracles.
Does not import the projection implementation or occurrence equality index.
"""
import copy,json,csv
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .construct import dataset,wire,sha,tsv,l64,TOKEN_HEADER,LINK_HEADER,EVIDENCE_HEADER,model_literal

FORMS=[('SECURITY:ASSESSOR-EVENT.input_bytes','G-EVENT-COLLISION-0'),
 ('SECURITY:ASSESSOR-EVENT.input_bytes','G-EVENT-COLLISION-1'),
 ('SECURITY:ASSESSOR-EVENT.output_bytes','G-EVENT-COLLISION-0'),
 ('SECURITY:ASSESSOR-EVENT.$record','G-EVENT-COLLISION-0'),
 ('SECURITY-FRAME:ASSESSOR-EVENT.present:input_bytes','G-EVENT-COLLISION-0'),
 ('SECURITY-FRAME:ASSESSOR-EVENT.present:input_bytes','G-EVENT-COLLISION-1'),
 ('SECURITY-FRAME:ROOT.format','CP2-DIRECTORY-ROOT'),
 ('SECURITY-FRAME:ROOT.phase','CP2-DIRECTORY-ROOT'),
 ('SECURITY-FRAME:ROOT.profile_digest','CP2-DIRECTORY-ROOT'),
 ('SECURITY-FRAME:ROOT.schema_directory','CP2-DIRECTORY-ROOT'),
 ('SECURITY-FRAME:ASSESSOR-EVENT.status','CP2-DIRECTORY-ASSESSOR-EVENT'),
 ('SECURITY-FRAME:ASSESSOR-EVENT.justification','CP2-DIRECTORY-ASSESSOR-EVENT'),
 ('SECURITY-FRAME:ASSESSOR-EVENT.instance_count','CP2-DIRECTORY-ASSESSOR-EVENT'),
 ('SECURITY-FRAME:ASSESSOR-EVENT.record_directory','CP2-DIRECTORY-ASSESSOR-EVENT'),
 ('CP2-REF-PARSER:ASSESSOR-EVENT.owner.source_anchor','G-EVENT-COLLISION-0:REF:owner:000001'),
 ('CP2-REF-PARSER:OBSERVER.member_role_refs.material_sha256','G-COALITION:REF:member_role_refs:000001')]

def model_data():
 surfaces=[{'node_id':s,'declared_exposure':'CONFIDENTIAL','reuse':'NONE'} for s in dict.fromkeys(s for s,r in FORMS)]
 slots=[('P-N'+str(i),s,c) for i,(c,(s,r)) in enumerate((c,f) for c in ('SYMBOLIC-U-ONE','SYMBOLIC-U-TWO') for f in FORMS)]
 pairs=[(i,j) for i in range(len(slots)) for j in range(i+1,len(slots))]
 model=model_literal(surfaces,slots,[],pairs)
 for i,t in enumerate(model['tokens']):t['record']=FORMS[i%len(FORMS)][1]
 # One structural source edge in each context, in addition to actual equality.
 model['structural_edges']=[[0,1,1,'SOURCE'],[len(FORMS),len(FORMS)+1,1,'SOURCE']]
 model['relations'][0]['to_node']=model['tokens'][1]['surface']
 return model,pairs

def make_data(phase='E',read_null=True,semantic_documents=0):
 family='GAMMA';q,t=dataset(family,model_override=model_data(),semantic_documents=semantic_documents)
 def material(anchor,payload,dependencies=None):
  raw=wire({'format':'CP3-LAB-MATERIAL-V1','payload':payload,'dependencies':dependencies or []});h=sha(raw);q['materials'][h]=raw.hex();t['anchors'][anchor]=h
  return {'owner_source_id':t['source_id'],'source_sha256':t['source_sha256'],'source_anchor':anchor,'material_sha256':h}
 def payload(ref):return json.loads(bytes.fromhex(q['materials'][ref['material_sha256']]))['payload']
 model=t['model'];q['phase']=phase
 security=json.loads(bytes.fromhex(q['security_records_hex']));security['phase']=phase
 t['applicability_dependencies']['phase']=phase
 for a in security['records']['POLICY-APPLICABILITY']['instances']:
  a['stage']=phase;a['dependency_evidence']=material('occurrence-dependencies',t['applicability_dependencies'])
 if read_null:
  for e in security['records']['ASSESSOR-EVENT']['instances']:
   if e['event_kind']=='READ':e['input_bytes']=None
  for aid,ref in list(t['trace_refs'].items()):
   trace=payload(ref)
   for e in trace:
    if e['event_kind']=='READ':e['input_bytes']=None
   t['trace_refs'][aid]=material('projection-trace-'+aid,trace)
 q['security_records_hex']=wire(security).hex()
 binding={'source_id':t['source_id'],'source_sha256':t['source_sha256'],'model_sha256':sha(wire(model)),'profile_sha256':q['profile_digest'],'contract_sha256':sha(wire(t['evidence_contract'])),'phase':phase,'attempt':q['attempt'],'mapping_digest':q['mapping_digest']}
 t['projection_rules_ref']=material('projection-rules',{'format':'CP4O-S90-SOURCE-RULES-1','binding':binding,'presence':'NONNULL-TYPED-VALUE','record_ids':'EXACT-S90-IDENTITY','directory_ids':'CP2-DIRECTORY-SCHEMA'})
 container=material('projection-container',{'format':'CP4O-S90-CONTAINER-1','binding':binding,'encoded_hex':q['security_records_hex'],'rules_ref':t['projection_rules_ref']},[t['projection_rules_ref']['material_sha256']])
 from v4_ingest.records import SPEC,IDENTITY
 with (Path(__file__).resolve().parents[1]/'accepted/definition-completion/security-framing-fields.tsv').open() as stream:
  frames={r['surface_id']:r for r in csv.DictReader(stream,delimiter='\t')}
 values={};assignments=[]
 for i,token in enumerate(model['tokens']):
  surface=token['surface'];rid=None
  if surface.startswith('CP2-REF-PARSER:'):
   schema,field,part=surface[15:].split('.');rid=token['record'].split(':REF:')[0]
   rec=next(r for r in security['records'][schema]['instances'] if r[IDENTITY[schema]]==rid)
   ref=rec[field][0] if SPEC[schema][field]=='LIST-SOURCE-REF' else rec[field];val=ref[part];typ='DIGEST' if part.endswith('sha256') else 'ID'
  elif surface.startswith('SECURITY:'):
   schema,field=surface[9:].split('.',1);rid=token['record'];rec=next(r for r in security['records'][schema]['instances'] if r[IDENTITY[schema]]==rid)
   val=rec if field=='$record' else rec[field];typ='RECORD:'+schema if field=='$record' else SPEC[schema][field]
  else:
   f=frames[surface];schema,field,typ=f['schema'],f['field'],f['type']
   if schema=='ROOT':val=sorted(security['records']) if field=='schema_directory' else security[field]
   else:
    d=security['records'][schema]
    if field.startswith('present:'):
     rid=token['record'];rec=next(r for r in d['instances'] if r[IDENTITY[schema]]==rid);val=rec[field[8:]] is not None
    elif field=='instance_count':val=len(d['instances'])
    elif field=='record_directory':val=[r[IDENTITY[schema]] for r in d['instances']]
    else:val=d[field]
  values[token['id']]=wire(val)
  obj={'format':'CP4O-S90-PROJECTION-1','binding':binding,'token_id':token['id'],'surface_id':surface,'context':token['context'],'record':token['record'],'codec':'S90-JSON-LF','type_id':typ,'container_ref':container,'record_id':rid}
  ref=material('projection-'+str(i),obj,[container['material_sha256']]);q['occurrence_bindings'][token['id']]=ref;t['occurrence_bindings'][token['id']]=copy.deepcopy(ref)
  assignments.append({'token_id':token['id'],'surface_id':surface,'context':token['context'],'record':token['record'],'codec':'S90-JSON-LF','type_id':typ,'value_ref':ref})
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
 oracle['values_hex']={k:v.hex() for k,v in values.items()};oracle['binding']=binding
 return q,t,oracle

def export(path,**kw):
 from .integrated import export as files
 from .catalogs import externalize
 q,t,oracle=make_data(**kw);m,tp=externalize(*files(path,q,t));(Path(path)/'oracle.json').write_bytes(wire(oracle));return m,tp
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('directory');p.add_argument('--phase',default='E');p.add_argument('--documents',type=int,default=0);a=p.parse_args();print(*export(a.directory,phase=a.phase,semantic_documents=a.documents),sep='\n')
