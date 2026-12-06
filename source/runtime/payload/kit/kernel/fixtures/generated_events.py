"""Independent complete generated-event and byte-equality fixture oracle.
No generated adapter imported. Public deterministic signing keys are tests only.
"""
import copy,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .construct import dataset,wire,sha,tsv,l64,TOKEN_HEADER,LINK_HEADER,EVIDENCE_HEADER,model_literal
ROOT=Path(__file__).resolve().parents[1]
PARSER=('schema_id','record_id','input_record','output_record','result_kind','phase','attempt_ordinal','owner_reference','grammar_reference','parent_invocation')
MATERIAL=('exact_bytes','lookup_status','owning_reference')
TYPES=dict(schema_id='ID',record_id='ID',input_record='BYTES',output_record='BYTES',result_kind='ENUM-CP2-PARSER-BRANCH',phase='ENUM-STAGE',attempt_ordinal='UINT',owner_reference='SOURCE-REF',grammar_reference='SOURCE-REF',parent_invocation='ID',exact_bytes='BYTES',lookup_status='ENUM-CP2-LOOKUP-STATUS',owning_reference='SOURCE-REF')
FORMS=[('CP2-RECORD-PARSER:'+f,schema+':'+rid+':PARSE:'+f'{n:06}') for schema,rid in [('OBSERVER','G-COALITION'),('ALGORITHM','G-ALGORITHM')] for n in (1,2) for f in PARSER]+[('CP2-REFERENCE-MATERIAL:'+f,schema+':'+rid+':REF:'+field+':000001') for schema,rid,field in [('OBSERVER','G-COALITION','member_role_refs'),('ALGORITHM','G-ALGORITHM','algorithm_source')] for f in MATERIAL]+[('SECURITY:OBSERVER.$record','G-COALITION'),('SECURITY-FRAME:ROOT.phase','CP2-DIRECTORY-ROOT')]

def model_data():
 surfaces=[{'node_id':s,'declared_exposure':'CONFIDENTIAL','reuse':'NONE'} for s in dict.fromkeys(s for s,r in FORMS)]
 slots=[('P-N'+str(i),s,c) for i,(c,(s,r)) in enumerate((c,f) for c in ('SYMBOLIC-U-ONE','SYMBOLIC-U-TWO') for f in FORMS)]
 pairs=[(i,j) for i in range(len(slots)) for j in range(i+1,len(slots))]
 m=model_literal(surfaces,slots,[[0,1,1,'SOURCE'],[len(FORMS),len(FORMS)+1,1,'SOURCE']],pairs)
 for i,t in enumerate(m['tokens']):t['record']=FORMS[i%len(FORMS)][1]
 return m,pairs

def make_data(phase='E',semantic_documents=0):
 family='GAMMA';q,t=dataset(family,model_override=model_data(),semantic_documents=semantic_documents)
 def material(anchor,v,dependencies=None):
  raw=wire({'format':'CP3-LAB-MATERIAL-V1','payload':v,'dependencies':dependencies or []});h=sha(raw);q['materials'][h]=raw.hex();t['anchors'][anchor]=h
  return dict(owner_source_id=t['source_id'],source_sha256=t['source_sha256'],source_anchor=anchor,material_sha256=h)
 def payload(ref):return json.loads(bytes.fromhex(q['materials'][ref['material_sha256']]))['payload']
 model=t['model'];q['phase']=phase;security=json.loads(bytes.fromhex(q['security_records_hex']));security['phase']=phase
 t['applicability_dependencies']['phase']=phase
 for a in security['records']['POLICY-APPLICABILITY']['instances']:
  a['stage']=phase;a['dependency_evidence']=material('event-dependencies',t['applicability_dependencies'])
 q['security_records_hex']=wire(security).hex()
 binding=dict(source_id=t['source_id'],source_sha256=t['source_sha256'],model_sha256=sha(wire(model)),profile_sha256=q['profile_digest'],contract_sha256=sha(wire(t['evidence_contract'])),phase=phase,attempt=q['attempt'],mapping_digest=q['mapping_digest'])
 t['projection_rules_ref']=material('projection-rules',dict(format='CP4O-S90-SOURCE-RULES-1',binding=binding,presence='NONNULL-TYPED-VALUE',record_ids='EXACT-S90-IDENTITY',directory_ids='CP2-DIRECTORY-SCHEMA'))
 container=material('projection-container',dict(format='CP4O-S90-CONTAINER-1',binding=binding,encoded_hex=q['security_records_hex'],rules_ref=t['projection_rules_ref']),[t['projection_rules_ref']['material_sha256']])
 rules={'format':'CP4P-GENERATED-RULES-1','binding':binding,'selected_contract_sha256':sha((ROOT/'rebinding/selected-contract.json').read_bytes()),'parser_code':'v4_ingest.records.ingest_record','code_sha256':{n:sha((ROOT/n).read_bytes()) for n in ('v4_ingest/records.py','occurrence_values/generated.py')},'grammar_sha256':sha((ROOT/'v4_ingest/data/security-fields.tsv').read_bytes()),'amendment_sha256':sha((ROOT/'amendments/PE-G4-FIELD-CLASS-REF-AMENDMENT-001/v1.0.0/BINDING.json').read_bytes()),'unavailable':'ABSENT-IN-CAPTURED-LOOKUP','inapplicable':'SOURCE-GUARDED-NO-INVOCATION','material_grammar':'CP3-LAB-MATERIAL-V1','nullable_bytes':'ONLY-DECLARED-EVENT-OUTCOMES'}
 t['generated_rules_ref']=material('generated-rules',rules)
 event_refs={};event_values={}
 for context in ('SYMBOLIC-U-ONE','SYMBOLIC-U-TWO'):
  for schema,rid,branches in [('OBSERVER','G-COALITION',('VALID-LOCAL','INVALID-LOCAL')),('ALGORITHM','G-ALGORITHM',('UNAVAILABLE','INAPPLICABLE'))]:
   invocation='PARENT-'+context+'-'+schema;events=[];rec=security['records'][schema]['instances'][0]
   for n,branch in enumerate(branches,1):
    inp=wire(rec).hex() if branch=='VALID-LOCAL' else b'{"bad":0}\n'.hex() if branch=='INVALID-LOCAL' else None
    fields=dict(schema_id=schema,record_id=rid,input_record=inp,output_record=inp if branch=='VALID-LOCAL' else None,result_kind=branch,phase=phase,attempt_ordinal=n,owner_reference=container,grammar_reference=t['generated_rules_ref'],parent_invocation=invocation)
    just=None
    if branch in ('UNAVAILABLE','INAPPLICABLE'):
     just=material('guard-'+context+'-'+schema+'-'+str(n),dict(format='CP4P-PARSER-GUARD-1',binding=binding,context=context,schema_id=schema,record_id=rid,attempt_ordinal=n,parent_invocation=invocation,result_kind=branch))
    events.append({'fields':fields,'justification_ref':just})
    event_values[context+'|'+schema+':'+rid+':PARSE:'+f'{n:06}']=fields
   key=context+'|PARSER|'+schema+':'+rid
   event_refs[key]=material('parser-'+context+'-'+schema,dict(format='CP4P-GENERATED-EVENTS-1',binding=binding,rules_ref=t['generated_rules_ref'],container_ref=container,context=context,kind='PARSER',schema_id=schema,record_id=rid,invocation_id=invocation,events=events),[container['material_sha256'],t['generated_rules_ref']['material_sha256']]+[e['justification_ref']['material_sha256'] for e in events if e['justification_ref']])
  for schema,rid,field in [('OBSERVER','G-COALITION','member_role_refs'),('ALGORITHM','G-ALGORITHM','algorithm_source')]:
   rec=security['records'][schema]['instances'][0];ref=rec[field][0] if isinstance(rec[field],list) else rec[field]
   fields={'lookup_status':'PRESENT','exact_bytes':q['materials'][ref['material_sha256']],'owning_reference':ref}
   occurrence=schema+':'+rid+':REF:'+field+':000001';key=context+'|MATERIAL|'+occurrence
   event_values[context+'|'+occurrence]=fields
   event_refs[key]=material('material-'+context+'-'+schema,dict(format='CP4P-GENERATED-EVENTS-1',binding=binding,rules_ref=t['generated_rules_ref'],container_ref=container,context=context,kind='MATERIAL',schema_id=schema,record_id=rid,invocation_id='LOOKUP-'+context+'-'+schema,events=[{'field':field,'ordinal':1,'fields':fields}]),[container['material_sha256'],t['generated_rules_ref']['material_sha256']])
 t['generated_source_ref']=material('complete-generated-events',dict(format='CP4P-GENERATED-DIRECTORY-1',binding=binding,rules_ref=t['generated_rules_ref'],events=[{'key':k,'event_ref':v} for k,v in sorted(event_refs.items())]),[v['material_sha256'] for v in event_refs.values()])
 values={};assignments=[]
 for i,token in enumerate(model['tokens']):
  surface=token['surface'];rid=token['record'];context=token['context']
  if surface.startswith('CP2-'):
   field=surface.split(':',1)[1];typ=TYPES[field];values[token['id']]=wire(event_values[context+'|'+rid][field])
   key=context+'|PARSER|'+rid.rsplit(':PARSE:',1)[0] if surface.startswith('CP2-RECORD') else context+'|MATERIAL|'+rid
   obj=dict(format='CP4P-GENERATED-PROJECTION-1',binding=binding,token_id=token['id'],surface_id=surface,context=context,record=rid,codec='S90-JSON-LF',type_id=typ,event_ref=event_refs[key]);deps=[event_refs[key]['material_sha256']]
  else:
   val=security['records']['OBSERVER']['instances'][0] if surface.startswith('SECURITY:') else phase;typ='RECORD:OBSERVER' if isinstance(val,dict) else 'ENUM-STAGE';values[token['id']]=wire(val)
   obj=dict(format='CP4O-S90-PROJECTION-1',binding=binding,token_id=token['id'],surface_id=surface,context=context,record=rid,codec='S90-JSON-LF',type_id=typ,container_ref=container,record_id=rid if surface.startswith('SECURITY:') else None);deps=[container['material_sha256']]
  ref=material('generated-value-'+str(i),obj,deps);q['occurrence_bindings'][token['id']]=ref;t['occurrence_bindings'][token['id']]=copy.deepcopy(ref)
  assignments.append(dict(token_id=token['id'],surface_id=surface,context=context,record=rid,codec='S90-JSON-LF',type_id=typ,value_ref=ref))
 t['occurrence_source_ref']=material('complete-owning-occurrences',dict(format='CP4L-OWNING-OCCURRENCES-1',binding=binding,types=[],assignments=assignments),[r['value_ref']['material_sha256'] for r in assignments])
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
 q,t,o=make_data(**kw);m,tr=externalize(*files(path,q,t));(Path(path)/'oracle.json').write_bytes(wire(o));return m,tr
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('directory');p.add_argument('--phase',default='E');p.add_argument('--documents',type=int,default=0);a=p.parse_args();print(*export(a.directory,phase=a.phase,semantic_documents=a.documents),sep='\n')
