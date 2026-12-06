# Modification notice. This historical 4AA file contains changes relative to
# the following earlier 4P source at commit fdd0c87a41040918283648d9f90d43746f1452d1:
# docs/privacy-engine/generation-004/implementation/engineering-288-through-4W/4P/v4_ingest/wire.py
# Original project-owned precursor portions: Copyright (c) 2026 sarobinson2011, Apache-2.0.
# Additional content retains its separate scope. See notices/SCOPED-CONTRIBUTIONS.md.
# Historical reconstruction target: runtime/payload/kit/kernel/fixtures/construct.py.
"""Two independently specified small data families; no expansion module imported.

These are binding/admission unit datasets, never a complete S90 producer witness.
Preimages, TSVs, rational results and literal pair lists are authored separately
from the kernel implementation. Public deterministic keys are LAB fixtures only.
"""
from v4_ingest.definition import ACTIVE, SOURCE_ID, SOURCE_SHA256
import copy
import hashlib
import json
from collections import Counter
from fractions import Fraction as F
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ['ALGORITHM','ARGUMENT','ARTIFACT','ASSESSMENT','ASSESSOR-EVENT','ASSUMPTION','COMPOSITION','ENVELOPE','EXPERIMENT','FIELD-LABEL','LEAKAGE','OBLIGATION','OBSERVER','POLICY','POLICY-APPLICABILITY','QUALIFICATION']
TOKEN_HEADER = 'token_order surface_id action_context_id token_id token_sha256 exposure permitted_reuse_class'.split()
LINK_HEADER = 'link_order from_token_id to_token_id relation_order relation_class'.split()
EVIDENCE_HEADER = 'evidence_id evidence_kind profile_id profile_sha256 scope_id component_id surface_template_sha256 relation_template_sha256 tokens_sha256 links_sha256 correlation_result uniqueness_result actor_reconstruction_result issued_by algorithm'.split()
KINDS = ['ACTOR-INFORMATION','COLLISION','CROSS-ACTION-TRACKING']


def wire(v): return (json.dumps(v, sort_keys=True, separators=(',',':'), ensure_ascii=True)+'\n').encode('ascii')
def sha(v): return hashlib.sha256(v).hexdigest()
def l64(v): return len(v).to_bytes(8,'big')+v
def rational(v): return [v.numerator,v.denominator]
def tsv(h,rows): return ('\t'.join(h)+'\n'+''.join('\t'.join(map(str,r))+'\n' for r in rows)).encode()


def gamma_model():
    surfaces=[{'node_id':'LAB:payload','declared_exposure':'CONFIDENTIAL','reuse':'NONE'},
              {'node_id':'LAB:metadata','declared_exposure':'CONFIDENTIAL','reuse':'NONE'}]
    # Explicit complete unit dataset, not an expanded CP2 model.
    slots=[('G-N0','LAB:payload','SYMBOLIC-U-ONE'),('G-N1','LAB:metadata','SYMBOLIC-U-ONE'),
           ('G-N2','LAB:payload','SYMBOLIC-U-TWO'),('G-N3','LAB:metadata','SYMBOLIC-U-TWO')]
    pairs=[(0,1),(0,2),(0,3),(1,2),(1,3),(2,3)]
    return model_literal(surfaces,slots,[[0,1,1,'SOURCE'],[2,3,1,'SOURCE']],pairs),pairs


def delta_model():
    surfaces=[{'node_id':'LAB:view','declared_exposure':'CONFIDENTIAL','reuse':'NONE'},
              {'node_id':'LAB:owner','declared_exposure':'CONFIDENTIAL','reuse':'NONE'},
              {'node_id':'LAB:cache','declared_exposure':'CONFIDENTIAL','reuse':'NONE'}]
    slots=[('D-N0','LAB:view','SYMBOLIC-U-ONE'),('D-N1','LAB:owner','SYMBOLIC-U-ONE'),('D-N2','LAB:cache','SYMBOLIC-U-ONE'),
           ('D-N3','LAB:view','SYMBOLIC-U-TWO'),('D-N4','LAB:owner','SYMBOLIC-U-TWO'),('D-N5','LAB:cache','SYMBOLIC-U-TWO')]
    pairs=[(0,1),(0,2),(0,3),(0,4),(0,5),(1,2),(1,3),(1,4),(1,5),(2,3),(2,4),(2,5),(3,4),(3,5),(4,5)]
    return model_literal(surfaces,slots,[[0,1,1,'SOURCE'],[3,4,1,'SOURCE']],pairs),pairs


def model_literal(surfaces,slots,edges,pairs):
    relation={'from_node':surfaces[0]['node_id'],'to_node':surfaces[1]['node_id'],'relation':'SOURCE'}
    tokens=[{'index':i,'id':name,'surface':surface,'context':context,'record':'UNIT-RECORD',
             'exposure':'CONFIDENTIAL','reuse':'NONE','arbitrary':True,'symbolic_digest':sha(b'ARBITRARY')}
            for i,(name,surface,context) in enumerate(slots)]
    raw=b'PE-G4-POTENTIAL-EQUALITY-PAIRS-V1\n'+b''.join(i.to_bytes(4,'big')+j.to_bytes(4,'big') for i,j in pairs)
    return {'surfaces':surfaces,'relations':[relation],'tokens':tokens,'structural_edges':edges,
            'equality_stream':{'format':'PE-G4-POTENTIAL-EQUALITY-PAIRS-V1','row_encoding':'U32-BE left index; U32-BE right index','ordering':'lexicographic index pairs, i<j','predicate':'left.arbitrary OR right.arbitrary OR equal symbolic_digest','rows':len(pairs),'bytes':len(raw),'sha256':sha(raw)},
            'actor_graph_policy':'ALL structural and equality edges; no visibility/permission filtering'}


def dataset(name='GAMMA', *, invalid_certificate=False, unavailable=False, degenerate=False,
            maximum=None, multiplicity=1, theorem=False, static_cycle=False, observation=None, model_override=None, profile_serial=None, semantic_outcomes=0, observation_bytes=256, semantic_documents=0):
    require_name = name in ('GAMMA','DELTA')
    if not require_name: raise ValueError('Independent fixture family')
    model,pairs=gamma_model() if name=='GAMMA' else delta_model()
    if model_override is not None:model,pairs=copy.deepcopy(model_override)
    prefix='G' if name=='GAMMA' else 'D'
    profile_id=f'PE-G4-TSE-PROFILE-{profile_serial or (501 if name=="GAMMA" else 502):06}-V0001'
    source=b'CP3 independently authored finite '+name.encode()+b' source language; exact-byte material and finite whole-view laws. NOT ACTUAL QUALIFICATION.\n'
    source_id='CP3-LAB-'+name
    materials,anchors={},{}
    def ref(anchor,payload,dependencies=None):
        raw=wire({'format':'CP3-LAB-MATERIAL-V1','payload':payload,'dependencies':dependencies or []})
        d=sha(raw);materials[d]=raw.hex();anchors[anchor]=d
        return {'owner_source_id':source_id,'source_sha256':sha(source),'source_anchor':anchor,'material_sha256':d}
    fragments=[]
    for i in range(semantic_documents):
        r=ref('fragment-'+str(i),{'kind':'finite-source-observation','ordinal':i,'canonical_observation':i.to_bytes(4,'big').hex()})
        fragments.append(r['material_sha256'])
    # Two source-owned branches share every required observation fragment.
    branches=[ref('branch-'+str(j),{'kind':'complete-observation-directory','branch':j},fragments)['material_sha256'] for j in range(2)] if fragments else []
    generic=ref('generic',{'scope':name,'law':'finite conditional source data only'},branches)
    mechanism={'identity':'CP3-FINITE-LAB-ASSESSOR-'+name,'checker_sha256':sha((ROOT/'admission_kernel/sources.py').read_bytes()),
               'invocation_codec':'NAMED-L64-V1' if name=='GAMMA' else 'CANONICAL-JSON-V1'}
    policy_ref=ref('governing-policy',{'policy':prefix+'-POLICY','governance':'LAB hypothesis','maximum_source_owned':maximum or [2,3]})
    qid=prefix+'-QUAL';aid=prefix+'-ALGORITHM';env_id=prefix+'-ENVELOPE';leak_id=prefix+'-LEAK';coal=prefix+'-COALITION';target=prefix+'-TARGET'
    premise=ref('premise',{'premise_id':prefix+'-PREMISE','statement':'Finite source/function/view correspondence is assumed within declared local tests.'})
    assumptions=[{'assumption_id':prefix+'-HYPOTHESIS','policy_id':prefix+'-POLICY','statement':generic,'experiment_ids':[prefix+'-EXP-'+k for k in KINDS],
                  'envelope_id':env_id,'qualification_id':qid,'evidence_ref':generic,'approved_bound':[0,1],'premise_ids':[prefix+'-PREMISE']}]
    experiments,artifacts,worlds,checker_results=[],[],{},{}
    for kind in KINDS:
        xid=prefix+'-EXP-'+kind
        if kind=='COLLISION': left_rows=[['00','aa'],['01','ab'],['02','ac']];right_rows=copy.deepcopy(left_rows)
        elif name=='GAMMA': left_rows=[['00',[1,2]],['01',[1,2]]];right_rows=[['00',[1,2]],['01',[1,2]]]
        else: left_rows=[['0000',[3,4]],['0101',[1,4]]];right_rows=[['0000',[1,2]],['0101',[1,2]]]
        if semantic_outcomes and kind!='COLLISION':
            if name!='GAMMA':raise ValueError('large exact-equal complete supports fixture uses GAMMA')
            # Every distinct observation is a real finite-support outcome used by
            # certificate/world equality, normalization and exact distance checks.
            left_rows=[[i.to_bytes(observation_bytes,'big').hex(),[1,semantic_outcomes]] for i in range(semantic_outcomes)]
            right_rows=copy.deepcopy(left_rows)
        left={'world_id':prefix+'-LEFT-'+kind,'protected_alternative':'ALTERNATIVE-0','distribution':left_rows,'schedule':'complete declared finite transcript',
              'leakage':'matched declared finite leakage','target':target,'coalition':coal,'occurrences':2}
        right=dict(left,world_id=prefix+'-RIGHT-'+kind,protected_alternative='ALTERNATIVE-0' if degenerate else 'ALTERNATIVE-1',distribution=right_rows)
        lref,rref=ref('left-'+kind,left),ref('right-'+kind,right)
        experiments.append({'experiment_id':xid,'policy_id':prefix+'-POLICY','kind':kind,'coalition_id':coal,'target_id':target,'algorithm_ids':[aid],
                            'left_world':lref,'right_world':rref,'observation_rule':generic,'envelope_id':env_id,'leakage_id':leak_id,'maximum':maximum or [2,3]})
        cert={'format':'UNSUPPORTED' if unavailable else 'CP3-FINITE-DISTRIBUTION-CERTIFICATE-V1','experiment_id':'WRONG' if invalid_certificate else xid,
              'left_world':left,'right_world':right,'premise_ids':[prefix+'-PREMISE']}
        raw=wire(cert);artid=prefix+'-ART-'+kind
        artifacts.append({'artifact_id':artid,'algorithm_id':aid,'owner':generic,'format_source':generic,'exact_bytes':raw.hex(),'digest':sha(raw),'correspondence_evidence_ref':generic})
        if invalid_certificate: result={'status':'INVALID','bound':None,'reason':'certificate experiment/premise mismatch'}
        elif degenerate: result={'status':'INVALID','bound':None,'reason':'NV2 degenerate/mismatched source scope'}
        elif unavailable: result={'status':'UNAVAILABLE','bound':None,'reason':'unsupported exact finite certificate'}
        else:
            if kind=='COLLISION': bound=F(0)
            else:
                ld={key:F(*p) for key,p in left_rows};rd={key:F(*p) for key,p in right_rows}
                bound=sum((abs(ld.get(k,F())-rd.get(k,F())) for k in set(ld)|set(rd)),F())/2
            result={'status':'VALID','bound':rational(bound),'reason':'exact finite whole-view distribution; no primitive-security claim'}
        checker_results[kind]=result
    algorithms=[{'algorithm_id':aid,'policy_id':prefix+'-POLICY','algorithm_source':generic,'field_source':generic,'parameters_source':generic,
                 'encoding_source':generic,'domain_source':generic,'relation_source':generic,'artifact_ids':[a['artifact_id'] for a in artifacts]}]
    qualifications=[{'qualification_id':qid,'policy_id':prefix+'-POLICY','authority_source':generic,'assessor_identity':generic,
                     'accepted_grammar':generic,'semantic_checker':ref('checker',mechanism),'competence_evidence':generic,'soundness_basis':generic,
                     'result_schema':generic,'unavailable_rule':generic}]
    observers=[{'coalition_id':coal,'policy_id':prefix+'-POLICY','member_role_refs':[generic],'protected_target_refs':[generic],'observation_evidence_refs':[generic]}]
    labels=[{'field_label_id':prefix+'-LABEL-'+str(i),'policy_id':prefix+'-POLICY','surface_id':s['node_id'],'exposure':'CONFIDENTIAL',
             'owner':generic,'coalition_ids':[coal],'visibility_evidence':ref('visibility-'+str(i),{'surface':s['node_id'],'coalitions':[coal],'state':'ESTABLISHED'})}
            for i,s in enumerate(model['surfaces'])]
    labels.sort(key=lambda r:r['field_label_id'])
    policy={'policy_id':prefix+'-POLICY','policy_source':policy_ref,'policy_digest':policy_ref['material_sha256'],'approved_by_source':generic,'profile_id':profile_id,
            'experiment_ids':[e['experiment_id'] for e in experiments],'coalition_ids':[coal],'target_ids':[target],
            'assumption_ids':[a['assumption_id'] for a in assumptions],'qualification_ids':[qid],'envelope_id':env_id,'leakage_id':leak_id,
            'composition_id':prefix+'-RULE-DIRECTORY','field_label_ids':[l['field_label_id'] for l in labels]}
    envelope={'envelope_id':env_id,'policy_id':policy['policy_id'],'computation_model':generic,'capabilities':generic,'resource_limits':generic,
              'occurrence_limit':2,'comparison_limit':100,'attempt_limit':3,'query_limits':generic,'validity_scope':generic,'secret_distribution':generic,'state_distribution':generic}
    if static_cycle: envelope['state_distribution']=ref('hidden-self-digest',{'requires_final_profile':True})
    leakage={'leakage_id':leak_id,'policy_id':policy['policy_id'],'source_refs':[generic],'relationship_ids':['PUBLIC-ROOT','PUBLIC-ACTION','SAME-A-N-DUPLICATE'],
             'authorized_outcome_refs':[generic],'schedule_rule':generic,'auxiliary_knowledge_rule':generic}
    obligations=[{'obligation_id':prefix+'-OB-'+e['kind'],'kind':'COMPUTATIONAL','target_ids':[target],'coalition_id':coal,
                  'node_ids':[t['id'] for t in model['tokens']],'edge_ids':['G4-EQUALITY-PAIR-'+str(i)+'-'+str(j) for i,j in pairs],'experiment_id':e['experiment_id']} for e in experiments]
    obligations.append({'obligation_id':prefix+'-OB-EXACT','kind':'EXACT','target_ids':[target],'coalition_id':coal,'node_ids':[t['id'] for t in model['tokens']],
                        'edge_ids':['G4-STRUCTURAL-EDGE-'+str(i+1) for i in range(len(model['structural_edges']))],'experiment_id':None})
    rules=[{'composition_id':prefix+'-RULE-'+e['kind'],'policy_id':policy['policy_id'],'experiment_id':e['experiment_id'],
            'method':'SOURCE-QUALIFIED-THEOREM' if theorem else 'UNION','theorem_ref':ref('joint-theorem',{'method':'SINGLE-JOINT-CLAIM-V1'}) if theorem else None,'qualification_id':qid} for e in experiments]
    defhash={'contract_sha256':sha((ACTIVE/'ACCEPTANCE-CONTRACT.txt').read_bytes()),
             'schema_sha256':sha((ACTIVE/'security-fields.tsv').read_bytes()),
             'qualification_interface_sha256':sha((ACTIVE/'qualification-interface.tsv').read_bytes())}
    security={**defhash,'policy':{'record':policy,'algorithms':algorithms,'artifacts':artifacts,'observers':observers,'field_labels':labels},
              'experiments':experiments,'assumptions':assumptions,'qualification_contracts':qualifications,'operating_envelope':envelope,'leakage':leakage,
              'obligations':sorted(obligations,key=lambda o:o['obligation_id']),'composition_rules':{'directory_id':policy['composition_id'],'records':rules}}
    key=Ed25519PrivateKey.from_private_bytes(sha(('PUBLIC CP3 UNIT FIXTURE KEY '+name).encode()).encode()[:32])
    pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    appointment={'authority_id':prefix+'-LAB-EVIDENCE','algorithm':'ED25519-RFC8032','public_key':pub.hex(),'key_fingerprint_sha256':sha(pub),'owner_source_id':source_id,'owner_anchor':'laboratory-only'}
    components=[{'id':'ROOT-ELIGIBLE','mode':'CANONICAL-VALUE','canonical_type':'PE-TSE-BOOL3','necessity':'PREDICATE-INPUT','privacy':'CONFIDENTIAL'},
                {'id':'SCOPED-USED','mode':'CANONICAL-VALUE','canonical_type':'PE-TSE-BOOL3','necessity':'PREDICATE-INPUT','privacy':'CONFIDENTIAL'}]
    body,program=wire({'fixture_body':name}),wire({'fixture_program':name})
    inputs={'CP3-LAB-SOURCE':sha(source),SOURCE_ID:SOURCE_SHA256};procedures={n:sha((ROOT/n).read_bytes()) for n in ('admission_kernel/sources.py','v4_ingest/records.py','v4_ingest/definition.py','v4_ingest/data/v4_record_grammar.py')}
    evcontract={'signature_domain':'PE-TSE-PRIVACY-EVIDENCE-V2\n','object_digest_domain':'PE-TSE-PRIVACY-EVIDENCE-OBJECT-V2\n',
                'appointment_comparison':'EXACT-EXTERNAL-SOURCE-APPOINTMENT','bundles':['ROOT-ELIGIBLE','SCOPED-USED','NOT-APPLICABLE'],'kinds':['ADMISSION-COMPONENT','ADMISSION-COMPOSITION'],'admission_gate':'FULL-INDEPENDENT-SOURCE-EVIDENCE-AND-MODEL-VALIDATION-REQUIRED'}
    profile={'format':'PE-G4-PRIVACY-PROFILE-V4','profile_id':profile_id,'format_source':SOURCE_ID,
             'format_source_sha256':SOURCE_SHA256,'policy_sources':['PE-G4-SOURCE-S83','PE-G4-SOURCE-S84','PE-G4-SOURCE-S86','PE-G4-SOURCE-S87','PE-G4-SOURCE-S89','PE-G4-SOURCE-S90',SOURCE_ID],
             'components':components,'public_output':False,'declaration_input_sha256':inputs,'procedures_sha256':procedures,'model':model,'evidence_contract':evcontract,
             'appointment':appointment,'security_contract':security}
    outer=b'PE-TSE-IMMUTABLE-PROFILE-V1\n'+b''.join(l64(n.encode())+l64(b) for n,b in [('SOURCE-OWNED-BODY',body),('EXPRESSION-PROGRAM',program),('PRIVACY',wire(profile))])
    pd,md=sha(outer),sha(wire(model));mapping=sha(('independent mapping '+name).encode())
    args,assessments,events,trace_refs=[],[],[],{}
    premises={prefix+'-PREMISE':premise}
    def references(v):
        if isinstance(v,dict):
            if set(v)=={'owner_source_id','source_sha256','source_anchor','material_sha256'}:yield v
            else:
                for val in v.values():yield from references(val)
        elif isinstance(v,list):
            for val in v:yield from references(val)
    for kind in KINDS:
        argid=prefix+'-ARG-'+kind;assessmentid=prefix+'-ASSESS-'+kind
        checked=checker_results[kind]
        arg={'argument_id':argid,'policy_id':policy['policy_id'],'profile_digest':pd,'model_digest':md,'obligation_ids':[prefix+'-OB-'+kind],
             'experiment_id':prefix+'-EXP-'+kind,'assumption_ids':policy['assumption_ids'],'premise_ids':[prefix+'-PREMISE'],'certificate_artifact_ids':[prefix+'-ART-'+kind],
             'qualification_id':qid,'reduction_source':generic,'claimed_bound':checked['bound'] if checked['status']=='VALID' else [0,1],
             'envelope_id':env_id,'composition_id':prefix+'-RULE-'+kind}
        consumed={sha(source):source.hex()}
        for r in list(references([arg,security]))+[premise]:consumed[r['material_sha256']]=materials[r['material_sha256']]
        # Independently assemble the complete exact invocation closure.
        pending=list(consumed);seen=set()
        while pending:
            dep=pending.pop()
            if dep in seen or dep==sha(source):continue
            seen.add(dep);consumed[dep]=materials[dep]
            pending.extend(json.loads(bytes.fromhex(materials[dep]))['dependencies'])
        parts=[('argument',wire(arg)),('security',wire(security)),('model-digest',md.encode()),('consumed-source-bytes',wire(consumed)),('premise-directory',wire(premises))]
        inp=b'CP3-LAB-ASSESSMENT-A\n'+b''.join(l64(n.encode())+l64(b) for n,b in parts) if name=='GAMMA' else wire({'mechanism':'CP3-LAB-ASSESSMENT-B','inputs':{n:b.hex() for n,b in parts}})
        assertion=ref('assertion-'+kind,{'mechanism':mechanism,'input_sha256':sha(inp),'result':checked})
        assessment={'assessment_id':assessmentid,'argument_id':argid,'qualification_id':qid,'invocation_source':ref('invocation-'+kind,{'mechanism':mechanism,'input_sha256':sha(inp)}),
                    'exact_input_digest':sha(inp),'complete_result':checked['status'],'validated_bound':checked['bound'],'artifact_ids':arg['certificate_artifact_ids'],
                    'assumption_ids':arg['assumption_ids'],'source_assertion_evidence':assertion}
        trace=[]
        for index,kind_event in enumerate(['READ','CALL','ERROR','RETRY','CACHE','RETURN']):
            eventid=prefix+'-EVENT-'+kind+'-'+str(index)
            trace.append({'event_id':eventid,'assessment_id':assessmentid,'event_kind':kind_event,
                          'input_bytes':inp.hex() if kind_event in ('CALL','CACHE','RETURN') else '' if kind_event=='READ' else None,
                          'output_bytes':wire(checked).hex() if kind_event in ('CACHE','RETURN') else wire({'error':'LAB transient'}).hex() if kind_event=='ERROR' else None,
                          'predecessor_ids':[] if index==0 else [trace[-1]['event_id']],'control_source':generic,'owner':generic,'attempt_ordinal':1 if index<3 else 2})
        trace_refs[assessmentid]=ref('trace-'+kind,trace)
        args.append(arg);assessments.append(assessment);events.extend(trace)
    external_obligations=[]
    for o in security['obligations']:
        is_exact=o['kind']=='EXACT';kind=o['experiment_id'][len(prefix+'-EXP-'):] if not is_exact else None
        er=[ref('exact-duty',{'obligation_id':o['obligation_id'],'model_digest':md,'result':'EXACT-SATISFIED'})] if is_exact else []
        external_obligations.append(dict(o,profile_digest=pd,model_digest=md,disposition='EXACT-SATISFIED' if is_exact else 'COMPUTATIONALLY-BOUNDED' if checker_results[kind]['status']=='VALID' else 'NOT-ESTABLISHED',argument_ids=[] if is_exact else [prefix+'-ARG-'+kind],exact_evidence_refs=er))
    compositions,coverage=[],{}
    for rule,kind in zip(rules,KINDS):
        bounds=checker_results[kind]['bound'];q=min(F(1),F(*bounds)*multiplicity) if bounds else F()
        compositions.append(dict(rule,argument_ids=[prefix+'-ARG-'+kind],multiplicities=[multiplicity],composed_bound=rational(q)))
        coverage[rule['composition_id']]={'argument_ids':[prefix+'-ARG-'+kind],'multiplicities':[multiplicity]}
    context={'scope':name,'extra_material_predicates':[],'extra_ordering':[],'extra_effects':[]}
    deps={'consumed_source_materials':[premise['material_sha256']],'phase':'STATIC-ADMISSION','attempt':1}
    applicability=[{'applicability_id':prefix+'-APPLICABILITY','policy_id':policy['policy_id'],'profile_digest':pd,'mapping_digest':mapping,
                    'context_source':ref('applicability-context',context),'envelope_id':env_id,'source_status_evidence':ref('source-status',{'status':'VALID-FOR-DECLARED-LAB-SCOPE'}),
                    'dependency_evidence':ref('dependencies',deps),'stage':'STATIC-ADMISSION','attempt_ordinal':1}]
    arrays={'POLICY':[policy],'ENVELOPE':[envelope],'LEAKAGE':[leakage],'ALGORITHM':algorithms,'ARTIFACT':artifacts,'EXPERIMENT':experiments,'ASSUMPTION':assumptions,
            'QUALIFICATION':qualifications,'OBSERVER':observers,'FIELD-LABEL':labels,'ARGUMENT':args,'ASSESSMENT':assessments,'ASSESSOR-EVENT':events,
            'OBLIGATION':external_obligations,'COMPOSITION':compositions,'POLICY-APPLICABILITY':applicability}
    evidence={'format':'PE-G4-SECURITY-RECORDS-V4','profile_digest':pd,'phase':'STATIC-ADMISSION',
              'records':{n:{'status':'PRESENT','justification':None,'instances':sorted(arrays[n],key=lambda r:next(iter(r.values())))} for n in SCHEMAS}}
    tokens=tsv(TOKEN_HEADER,[[f'{i+1:06}',t['surface'],t['context'],t['id'],t['symbolic_digest'],t['exposure'],t['reuse']] for i,t in enumerate(model['tokens'])])
    linkrows={(model['tokens'][i]['id'],model['tokens'][j]['id'],f'{r:06}',k) for i,j,r,k in model['structural_edges']}
    linkrows.update((model['tokens'][i]['id'],model['tokens'][j]['id'],'000000','EQUALS') for i,j in pairs)
    links=tsv(LINK_HEADER,[[f'{i+1:06}',*row] for i,row in enumerate(sorted(linkrows))])
    bundles={}
    for scope in ['ROOT-ELIGIBLE','SCOPED-USED','NOT-APPLICABLE']:
        kind='ADMISSION-COMPOSITION' if scope=='NOT-APPLICABLE' else 'ADMISSION-COMPONENT'
        eid=profile_id+'#'+kind+'-'+('ALL' if scope=='NOT-APPLICABLE' else scope)
        ev=tsv(EVIDENCE_HEADER,[[eid,kind,profile_id,pd,profile_id+'#ADMISSION-V1',scope,sha(wire(model['surfaces'])),sha(wire(model['relations'])),sha(tokens),sha(links),'PASS','PASS','PASS',appointment['authority_id'],'ED25519-RFC8032']])
        sig=key.sign(b'PE-TSE-PRIVACY-EVIDENCE-V2\n'+ev+tokens+links)
        files={'evidence.tsv':ev,'tokens.tsv':tokens,'links.tsv':links,'signature.txt':(appointment['authority_id']+' '+sig.hex()+'\n').encode()}
        obj=sha(b'PE-TSE-PRIVACY-EVIDENCE-OBJECT-V2\n'+b''.join(l64(files[n]) for n in ['evidence.tsv','tokens.tsv','links.tsv','signature.txt']))
        bundles[scope]={'files':{n:b.hex() for n,b in files.items()},'object_sha256':obj}
    roles=['policy-governance','assessor-competence','observer-completeness','model-ledger-classification','composition-decomposition','source-producer-correspondence','proof-soundness','profile-adequacy','applicability','evidence-authority','non-vacuity']
    hypotheses={r:ref('role-'+r,{'role':r,'scope':'FINITE-CONDITIONAL','statement':'Independent qualification is explicitly assumed for these local tests only.'}) for r in roles}
    # Independent finite fixture-source law, not a production ledger constructor.
    # Explicitly binds all model nodes/edges and whole experiment scope. These
    # mechanism metadata are external source material, not added V4 fields.
    source_ledger={'format':'CP4D-FINITE-LEDGER-SOURCE-V1','model_digest':md,'policy_id':policy['policy_id'],
        'target_ids':[target],'coalition_ids':[coal],'obligations':security['obligations'],
        'duty_assignments':[{'duty':d,'obligation_ids':[prefix+'-OB-EXACT']} for d in
           ['SOURCE-OWNERSHIP','DECLARATION-RECORD-JOINS','EXPOSURE','COALITION-VISIBILITY',
            'SOURCE-ESTABLISHED-LINKAGE','CANONICAL-ENCODING','PROTECTED-ACTOR-INFORMATION','OBSERVED-COUNTEREXAMPLES']],
        'coverage':[{'obligation_id':o['obligation_id'],'nodes':[[0,len(model['tokens'])]],
                     'structural':[[1,len(model['structural_edges'])+1]] if model['structural_edges'] else [],
                     'potential_left':[] if o['kind']=='EXACT' else [[0,len(model['tokens'])-1]]} for o in security['obligations']],
        'compositions':{r['composition_id']:{'template':r,'argument_ids':coverage[r['composition_id']]['argument_ids'],
            'multiplicities':coverage[r['composition_id']]['multiplicities'],
            'multiplicity_units':['COMPARISONS'],'repetition_indices':[[[0,multiplicity]]],
            'obligation_ids':[prefix+'-OB-'+e['kind']],
            'experiment_sha256':sha(wire(e)),'envelope_sha256':sha(wire(envelope))} for r,e in zip(rules,experiments)},
        'nv_input_sha256':sha(wire({'policy':security['policy'],'experiments':experiments,'envelope':envelope,'leakage':leakage,
                                  'qualification_contracts':qualifications,'model_digest':md})),
        'whole_view_experiments':[e['experiment_id'] for e in experiments]}
    ledger_source_ref=ref('complete-ledger-construction',source_ledger)
    observations=observation or {'nodes':[],'edges':[],'visibility':{}}
    obsref=ref('exact-observations',observations)
    trusted={'format':'CP3-FINITE-LAB-SOURCE-CONTRACT-V1','scope':'CONDITIONAL-LOCAL-BINDING-TESTS-ONLY','source_id':source_id,'source_sha256':sha(source),
             'anchors':dict(sorted(anchors.items())),'laboratory_assumptions':hypotheses,'mechanism':mechanism,'premises':premises,'appointment':appointment,
             'body_hex':body.hex(),'program_hex':program.hex(),'profile_digest':pd,'model':model,'security_digest':sha(wire(security)),
             'declaration_input_sha256':inputs,'procedures_sha256':procedures,'components':components,'definition_hashes':defhash,
             'target_ids':[target],'coalition_ids':[coal],'ledger':security['obligations'],'ledger_source_ref':ledger_source_ref,'coverage_terms':coverage,'trace_refs':trace_refs,
             'mapping_digest':mapping,'applicability_context':context,'applicability_dependencies':deps,'occurrence_bindings':{},'evidence_contract':evcontract}
    request={'format':'CP3-ADMISSION-REQUEST-V1','mode':'CONDITIONAL-LAB','outer_hex':outer.hex(),'profile_digest':pd,'security_records_hex':wire(evidence).hex(),
             'materials':materials,'source_objects':{sha(source):source.hex()},'bundles':bundles,'mapping_digest':mapping,'phase':'STATIC-ADMISSION','attempt':1,
             'observations_ref':obsref,'occurrence_bindings':{}}
    # Independently authored small scope source: component seeds are exact owning
    # surface occurrences. Exhaustive adjacency is fixture-only (4 or 6 nodes).
    seed_map={scope:[t['id'] for t in model['tokens'] if t['surface']==model['surfaces'][j]['node_id']]
              for j,scope in enumerate(['ROOT-ELIGIBLE','SCOPED-USED'])}
    views=[{'experiment_id':x['experiment_id'],'target_id':x['target_id'],'coalition_id':x['coalition_id'],
            'qualification_id':r['qualification_id'],'composition_id':r['composition_id'],
            'obligation_ids':[o['obligation_id'] for o in security['obligations'] if o['experiment_id']==x['experiment_id']],
            'coverage':'WHOLE-EXPERIMENT-VIEW'} for x,r in zip(experiments,rules)]
    scopes=['ROOT-ELIGIBLE','SCOPED-USED','NOT-APPLICABLE']
    source_scope={'format':'CP4E-FINITE-SCOPE-SOURCE-V1','model_digest':md,'security_digest':sha(wire(security)),
                  'body_sha256':sha(body),'program_sha256':sha(program),
                  'validator_sha256':{n:sha((ROOT/n).read_bytes()) for n in ('ledger_kernel/construct.py','occurrence_values/generated.py','occurrence_values/projection.py','link_stream/validator.py','occurrence_values/acquire.py','occurrence_values/index.py','occurrence_values/codec.py','recovery_schedule/state.py','recovery_schedule/native.py','recovery_schedule/index.py','recovery_schedule/runner.py','link_recovery/cli.py','link_recovery/worker.cpp','link_recovery/worker','semantic_stream/storage.py','semantic_stream/provider.py','scope_auth/auth.py','scope_auth/closure.py','scope_auth/scopes.py','scope_auth/material.py','scope_auth/acquisition.py','admission_kernel/admission.py','v4_ingest/wire.py','integrated_auth/adapters.py','integrated_auth/backend.py','integrated_auth/collector.py','pure_auth/controller.py','large_auth/core.py','large_auth/message.py','crypto_backend/BUILD-MANIFEST.json','v4_ingest/records.py','v4_ingest/definition.py','amendments/PE-G4-FIELD-CLASS-REF-AMENDMENT-001/v1.0.0/BINDING.json')},'seeds':seed_map,
                  'required_views':{scope:copy.deepcopy(views) for scope in scopes}}
    trusted['scope_source_ref']=ref('complete-scope-source',source_scope)
    trusted['scope_binding_refs']={}
    adjacency={t['id']:set() for t in model['tokens']}
    for a,b,_,_ in linkrows:adjacency[a].add(b);adjacency[b].add(a)
    for scope in scopes:
        selected=set(adjacency) if scope=='NOT-APPLICABLE' else set(seed_map[scope])
        todo=list(selected)
        while todo:
            for other in adjacency[todo.pop()]:
                if other not in selected:selected.add(other);todo.append(other)
        indices=[i for i,t in enumerate(model['tokens']) if t['id'] in selected]
        scoped_tokens=tsv(TOKEN_HEADER,[[f'{j+1:06}',t['surface'],t['context'],t['id'],t['symbolic_digest'],t['exposure'],t['reuse']]
                          for j,t in enumerate(t for t in model['tokens'] if t['id'] in selected)])
        scoped_links=tsv(LINK_HEADER,[[f'{j+1:06}',*row] for j,row in enumerate(sorted(r for r in linkrows if r[0] in selected and r[1] in selected))])
        kind='ADMISSION-COMPOSITION' if scope=='NOT-APPLICABLE' else 'ADMISSION-COMPONENT'
        eid=profile_id+'#'+kind+'-'+('ALL' if scope=='NOT-APPLICABLE' else scope)
        ev=tsv(EVIDENCE_HEADER,[[eid,kind,profile_id,pd,profile_id+'#ADMISSION-V1',scope,sha(wire(model['surfaces'])),sha(wire(model['relations'])),sha(scoped_tokens),sha(scoped_links),'PASS','PASS','PASS',appointment['authority_id'],'ED25519-RFC8032']])
        sig=key.sign(b'PE-TSE-PRIVACY-EVIDENCE-V2\n'+ev+scoped_tokens+scoped_links)
        files={'evidence.tsv':ev,'tokens.tsv':scoped_tokens,'links.tsv':scoped_links,'signature.txt':(appointment['authority_id']+' '+sig.hex()+'\n').encode()}
        obj=sha(b'PE-TSE-PRIVACY-EVIDENCE-OBJECT-V2\n'+b''.join(l64(files[n]) for n in ['evidence.tsv','tokens.tsv','links.tsv','signature.txt']))
        bundles[scope]={'files':{n:b.hex() for n,b in files.items()},'object_sha256':obj}
        trusted['scope_binding_refs'][scope]=ref('scope-binding-'+scope,{'format':'CP4E-FINITE-SCOPE-BINDING-V1','scope':scope,
            'source_scope_ref':trusted['scope_source_ref'],'profile_digest':pd,'model_digest':md,'phase':'STATIC-ADMISSION',
            'bundle_object_sha256':obj,'file_identities':{n:{'bytes':len(b),'sha256':sha(b)} for n,b in files.items()},
            'security_records_sha256':sha(wire(evidence)),'ledger_source_ref':ledger_source_ref,'closure_node_indices':indices,'views':copy.deepcopy(views)})
    trusted['anchors']=dict(sorted(anchors.items()))
    return request,trusted


if __name__=='__main__':
    for name in ['GAMMA','DELTA']:
        request,trusted=dataset(name)
        (ROOT/'fixtures'/(''+name.lower()+'-request.json')).write_bytes(wire(request))
        (ROOT/'fixtures'/(''+name.lower()+'-lab-contract.json')).write_bytes(wire(trusted))
    print('Constructed independent GAMMA and DELTA local binding datasets; no model expansion or large pair enumeration.')
