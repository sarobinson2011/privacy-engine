import sys,time,json,tempfile,unittest,resource,hashlib,copy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'kernel'))
import superlib as s
import sessionlib as sl
from launch import launch
from replayable_auth.fixtures import integrated
from v4_ingest.records import canonical
class NativeSessions(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.r=Path(self.tmp.name);self.base=self.r/'input';integrated(self.base,native=True);self.t=self.r/'task'
 def tearDown(self):self.tmp.cleanup()
 def init(self,test=None,seconds=25,interval=64):
  sl.create(self.t,self.base,interval,test,2*10**9);self.t,self.key,self.c=s.config(self.t);s.grant(self.t,self.key,self.c,seconds,'initial');return self
 def start(self):
  launch(self.t,self.key,self.c);end=time.monotonic()+15
  while time.monotonic()<end:
   v=sl.status(self.t,self.key,self.c)
   if not v['running'] and v['active_lease'] is None:return v
   time.sleep(.025)
  self.fail('timeout '+json.dumps(v))
 def done(self):
  v=self.start();self.assertEqual(v['status'],'COMPLETE', (self.t/'progress.log').read_text()[-4000:]);self.assertEqual(sl.verify_completion(self.t,self.key,self.c)['failures'],[]);self.assertEqual(len(v['completed_stages']),9)
  for x in v['semantic_committed'].values():self.assertTrue(x['complete']);self.assertEqual(x['semantic_prefix_reread_bytes'],0)
  return v
 def semantic_results(self):
  return {k:{n:v for n,v in s.read(self.t/'data'/e['receipt'],self.key)['result'].items() if n not in ('seconds','rss_kib')}  for k,e in sl.state(self.t,self.key,self.c)['completed'].items() if k.startswith('native-semantic:')}
 def test_success_oracle_terminal(self):
  self.init();v=self.done();results=self.semantic_results()
  # Independent Python retained parser is the small uninterrupted semantic oracle.
  from link_stream.validator import State,ModelIndex
  from replayable_auth.source import Registry
  m=json.loads((self.base/'manifest.json').read_bytes());reg=Registry(self.base/'sources.json',self.base,m['model'],m['contract'])
  rows=[(f'G-N{i}',f'G-N{j}','000000','EQUALS') for i in range(4) for j in range(i+1,4)]+[('G-N0','G-N1','000001','SOURCE'),('G-N2','G-N3','000001','SOURCE')]
  oracle=b'link_order\tfrom_token_id\tto_token_id\trelation_order\trelation_class\n'+b''.join((f'{i:06d}\t'+'\t'.join(row)+'\n').encode() for i,row in enumerate(sorted(rows),1))
  for label,r in results.items():
   e=m['bundles'][label.split(':')[1]]['files']['links.tsv'];raw=b''.join(reg.chunks(e,7));self.assertEqual(raw,oracle);self.assertEqual(hashlib.sha256(raw).hexdigest(),r['whole_stream_sha256']);self.assertEqual(len(raw),r['offset']);self.assertEqual(len(raw.splitlines())-1,r['rows'])
  before=v['charged_or_reserved_seconds'];again=self.done();self.assertGreater(again['charged_or_reserved_seconds'],before);self.assertEqual(results,self.semantic_results())
  (ROOT/'results/NATIVE-RESOURCE-SAMPLE.json').write_text(json.dumps({'status':v,'state':sl.state(self.t,self.key,self.c),'actual_admission':False},indent=2)+'\n')
 def test_interruption_repeated_resume(self):
  self.init({'pause_stage':'native-semantic:'});v=self.start();self.assertEqual(v['status'],'PAUSED');self.assertTrue(v['semantic_committed']);self.assertFalse(v['authentication_complete']);self.done();first=self.semantic_results();self.done();self.assertEqual(first,self.semantic_results())
 def test_worker_failure(self):
  self.init({'pause_stage':'native-semantic:','action':'crash'});v=self.start();self.assertEqual(v['status'],'WORKER-FAILED');charged=v['charged_or_reserved_seconds'];v=self.done();self.assertGreater(v['charged_or_reserved_seconds'],charged)
 def test_corrupt_native_state(self):
  self.init({'pause_stage':'native-semantic:'});self.start();p=next((self.t/'data').glob('*.semantic-job/STATE.json'));p.write_bytes(p.read_bytes()+b'x');v=self.start();self.assertFalse(v['authentication_complete']);self.assertFalse(v['authentication_complete'])
 def test_changed_prerequisite(self):
  self.init({'pause_stage':'native-semantic:'});self.start();state=sl.state(self.t,self.key,self.c);label='pure-ed25519:ROOT-ELIGIBLE';e=state['completed'][label];p=self.t/'data'/e['receipt'];r=s.read(p,self.key);r['binding']['authority']['public_key']='00'*32;s.save(p,r,self.key);e['sha256']=s.core.sha(p);s.save(self.t/'data/STATE.json',state,self.key);v=self.start();self.assertFalse(v['authentication_complete'])
 def test_exhausted_budget(self):
  self.init({'pause_stage':'native-semantic:'});self.start();b=s.budget(self.t,self.key,self.c);b['charged_ns']=b['authorized_ns'];s.bsave(self.t,self.key,b)
  with self.assertRaises(Exception):launch(self.t,self.key,self.c)
  charge=b['charged_ns'];s.grant(self.t,self.key,self.c,20,'continuation');self.assertEqual(s.budget(self.t,self.key,self.c)['charged_ns'],charge);self.done()
 def test_failed_authentication_separate(self):
  p=self.base/'trusted.json';x=json.loads(p.read_bytes());x['appointment']['public_key']='00'*32;p.write_bytes(canonical(x));self.init();v=self.start();self.assertFalse(v['authentication_complete']);state=sl.state(self.t,self.key,self.c);self.assertTrue(set(state['result']['failures']) & {'INVALID-EVIDENCE-AUTHENTICATION','INVALID-EVIDENCE-AUTHORITY'});self.assertTrue(v['semantic_committed']);self.assertTrue(all(not x['authentication_prerequisites_complete'] for x in v['semantic_committed'].values()))
 def test_fragment_provider(self):
  import shutil
  shutil.rmtree(self.base);integrated(self.base,native=False);self.init({'pause_stage':'native-semantic:'});self.assertEqual(self.start()['status'],'PAUSED');self.done()
 def test_cross_scope_state(self):
  self.init({'pause_stage':'native-semantic:'});self.start();p=next((self.t/'data').glob('*.semantic-job/STATE.json'));x=s.core.unseal(p,self.key);x['identity_sha256']='00'*32;s.core.atom(p,s.core.seal(x,self.key));v=self.start();self.assertFalse(v['authentication_complete']);self.assertNotIn('native-semantic:ROOT-ELIGIBLE',v['completed_stages'])
 def test_uninterrupted_matches_recovered(self):
  self.init({'pause_stage':'native-semantic:'});self.start();self.done();recovered=self.semantic_results();self.t=self.r/'uninterrupted';self.init();self.done();self.assertEqual(recovered,self.semantic_results())
 def test_backup_resume(self):
  self.init({'pause_stage':'native-semantic:'});self.start()
  with s.Lock(self.t/'CONTROL.LOCK'):b=sl.backup(self.t,self.key,self.c)
  self.done();first=self.semantic_results();charge=s.budget(self.t,self.key,self.c)['charged_ns']
  with s.Lock(self.t/'CONTROL.LOCK'):sl.restore(self.t,self.key,self.c,b['path'])
  self.assertEqual(s.budget(self.t,self.key,self.c)['charged_ns'],charge);self.done();self.assertEqual(first,self.semantic_results())
if __name__=='__main__':
 start=time.monotonic();r=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(NativeSessions));out={'result':'PASS' if r.wasSuccessful() else 'FAIL','tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'seconds':time.monotonic()-start,'parent_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'child_peak_rss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,'full_stream_processed':False,'actual_admission':False};(ROOT/'results/4AA-TESTS.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out));sys.exit(not r.wasSuccessful())
