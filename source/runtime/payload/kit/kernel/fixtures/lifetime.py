"""Many required shared source dependencies, independent signed complete ledger."""
from pathlib import Path
from .occurrence import make_data
from .integrated import export as carrier
from .catalogs import externalize
from .construct import wire,sha

def export(path,count=768,family='GAMMA',phase='E'):
 q,t,oracle=make_data(phase=phase,family=family,semantic_documents=count)
 # Independent constructor outputs include exact invocation/trace bytes; record
 # their identities without calling the new parser/provider/index implementation.
 import json
 security=json.loads(bytes.fromhex(q['security_records_hex']))
 calls={r['assessment_id']:sha(bytes.fromhex(r['input_bytes'])) for r in security['records']['ASSESSOR-EVENT']['instances'] if r['event_kind']=='CALL'}
 m,tp=externalize(*carrier(path,q,t));p=Path(path)
 (p/'oracle.json').write_bytes(wire({'scopes':oracle,'calls':calls,'required_shared_fragments':count,'fragment_materials':{n:h for n,h in t['anchors'].items() if n.startswith('fragment-')},'full_model_witness':False}))
 return m,tp
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('directory');p.add_argument('--documents',type=int,default=768);p.add_argument('--family',default='GAMMA');a=p.parse_args();print(*export(a.directory,a.documents,a.family),sep='\n')
