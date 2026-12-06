import copy,hashlib,json,os,shutil,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from replayable_auth.fixtures import standalone,integrated
from replayable_auth.source import Registry,SourceError
from fixtures.construct import wire,sha
from link_recovery.cli import create_key,RecoveryError,atomic_save
from large_auth.core import execute
from pure_auth.controller import verify_job
from integrated_auth.collector import run

class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.r=Path(self.tmp.name);self.key=self.r/'key';create_key(self.key)
        self.job,self.sources,self.oracle=standalone(self.r/'input');self.reg=Registry(self.sources,self.job.parent);self.pub=bytes.fromhex(self.oracle['public_key'])
    def tearDown(self):self.tmp.cleanup()
    def hashing(self,**kw):return execute(self.job,self.r/'hash',self.key,sources=self.reg,seconds=5,**kw)
    def crypto(self,**kw):return verify_job(self.job,self.r/'sig',self.key,self.pub,sources=self.reg,seconds=5,**kw)
    def mutate(self,name='virtual/links.tsv',mode='flip'):
        d=json.loads(self.sources.read_bytes());p=self.job.parent/d['entries'][name]['provider']['parts'][0]['path'];b=p.read_bytes();p.write_bytes(b[:-1] if mode=='truncate' else bytes([b[0]^1])+b[1:]);return p
    def test_exact_preimage_oracles(self):
        h=self.hashing(chunk_bytes=1);s=self.crypto(chunk_bytes=3)
        self.assertEqual(h['complete_object_sha256'],self.oracle['object_sha256']);self.assertEqual(h['complete_outer_profile_sha256'],self.oracle['outer_sha256']);self.assertEqual(s['complete_message_sha256'],self.oracle['message_sha256']);self.assertTrue(s['cryptographic_signature_verified']);self.assertFalse(s['profile_admitted']);self.assertEqual(h['consumed_sha256'],self.oracle['file_sha256']);self.assertEqual(self.reg.metrics['open_readers'],0)
    def test_repeated_recovery_rebuilds_original_message(self):
        self.assertFalse(self.hashing(new_bytes=1)['complete']);self.assertFalse(self.crypto(new_bytes=1)['cryptographic_signature_verified'])
        for n in (7,19,53):
            self.hashing(new_bytes=n,resume=True,chunk_bytes=7);v=self.crypto(new_bytes=n,resume=True,chunk_bytes=5)
            if not v['cryptographic_signature_verified']:self.assertIsNone(v['complete_message_sha256'])
        h=self.hashing(new_bytes=100000,resume=True);s=self.crypto(new_bytes=100000,resume=True)
        self.assertEqual(h['complete_object_sha256'],self.oracle['object_sha256']);self.assertEqual(s['complete_message_sha256'],self.oracle['message_sha256']);self.assertGreater(s['replayed_bytes'],0)
    def test_mutation_cannot_authenticate(self):
        self.mutate()
        with self.assertRaises(RecoveryError):self.hashing()
        with self.assertRaises(RecoveryError):self.crypto()
    def test_truncation(self):
        self.mutate(mode='truncate')
        with self.assertRaises(RecoveryError):self.crypto()
    def test_wrong_key(self):
        self.pub=b'\x01'*32
        with self.assertRaises(RecoveryError):self.crypto()
    def test_digest_signature_is_not_original_message(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        sig=Ed25519PrivateKey.from_private_bytes(bytes(range(32))).sign(hashlib.sha256(bytes.fromhex(self.oracle['message_hex'])).digest())
        self.replace_signature(sig)
        with self.assertRaises(RecoveryError):self.crypto()
    def replace_signature(self,sig):
        m=json.loads(self.job.read_bytes());d=json.loads(self.sources.read_bytes());b=b'LAB-AUTH '+sig.hex().encode()+b'\n';p=self.job.parent/'pieces/replacement';p.write_bytes(b)
        e={'path':'pieces/replacement','bytes':len(b),'sha256':sha(b)};d['entries']['virtual/signature.txt']['provider']['parts']=[e];d['entries']['virtual/signature.txt']['expected']={k:e[k] for k in ('bytes','sha256')};m['files']['signature.txt'].update(bytes=len(b),sha256=sha(b));self.sources.write_bytes(wire(d));self.job.write_bytes(wire(m));self.reg=Registry(self.sources,self.job.parent)
    def test_wrong_signature(self):
        sig=bytearray.fromhex(self.oracle['signature_hex']);sig[10]^=1;self.replace_signature(bytes(sig))
        with self.assertRaises(RecoveryError):self.crypto()
    def test_catalog_substitution_resume(self):
        self.crypto(new_bytes=3);d=json.loads(self.sources.read_bytes());d['entries']['virtual/links.tsv']['provider']['parts'].reverse();self.sources.write_bytes(wire(d));self.reg=Registry(self.sources,self.job.parent)
        with self.assertRaises(RecoveryError):self.crypto(resume=True)
    def test_wrong_model_binding(self):
        m=json.loads(self.job.read_bytes());m['model']['sha256']='0'*64;self.job.write_bytes(wire(m))
        with self.assertRaises((RecoveryError,ValueError)):self.hashing()
        with self.assertRaises((RecoveryError,ValueError)):self.crypto()
    def test_corrupt_and_cross_job_journals(self):
        self.crypto(new_bytes=3);p=self.r/'sig';prior=p.read_bytes();p.write_bytes(prior.replace(b'PAUSED',b'BROKEN'))
        with self.assertRaises(RecoveryError):self.crypto(resume=True)
        p.write_bytes(prior);j,s,o=standalone(self.r/'other');reg=Registry(s,j.parent)
        with self.assertRaises(RecoveryError):verify_job(j,p,self.key,self.pub,sources=reg,resume=True,seconds=5)
    def test_interrupted_checkpoint_preserves_prior(self):
        self.crypto(new_bytes=3);p=self.r/'sig';prior=p.read_bytes()
        def fault(stage):
            if stage=='after_file_fsync':raise OSError('injected interruption')
        with self.assertRaises(OSError):self.crypto(resume=True,new_bytes=5,fault=fault)
        self.assertEqual(p.read_bytes(),prior);self.assertTrue(self.crypto(resume=True)['cryptographic_signature_verified'])
    def test_terminal_recheck_rejects_mutation(self):
        self.hashing();self.crypto();self.mutate()
        with self.assertRaises(RecoveryError):self.hashing(resume=True)
        with self.assertRaises(RecoveryError):self.crypto(resume=True)
    def test_cap_and_no_virtual_file_fallback(self):
        d=json.loads(self.sources.read_bytes());d['entries']['virtual/links.tsv']['provider']['parts'][0]['bytes']=65537;self.sources.write_bytes(wire(d))
        with self.assertRaises(RecoveryError):Registry(self.sources,self.job.parent)
        self.assertFalse((self.job.parent/'virtual/links.tsv').exists())
    def collect_fixture(self,name='GAMMA'):
        m,t,s=integrated(self.r/name,name);return m,t,s
    def go(self,m,t,s,ck='collector',**kw):return run(m,t,self.r/ck,self.key,source_manifest=s,seconds=15,**kw)
    def test_integrated_three_scopes_two_independent_families(self):
        for family in ('GAMMA','DELTA'):
            m,t,s=self.collect_fixture(family);v=self.go(m,t,s,ck=family+'.journal')
            self.assertEqual(v['failures'],[]);self.assertTrue(v['bindings']['scope_validation']['conditional_checks_pass']);self.assertFalse(v['profile_admitted']);self.assertFalse(v['actual_qualification_established'])
            for report in v['bindings']['bundle_authentication'].values():self.assertTrue(report['complete']);self.assertTrue(report['signature_valid']);self.assertTrue(report['four_file_identity'])
            self.assertEqual(v['replayable_acquisition']['metrics']['open_readers'],0)
    def test_collector_repeated_pause_resume(self):
        m,t,s=self.collect_fixture();v=self.go(m,t,s,new_bytes=73,chunk_bytes=7);self.assertEqual(v['result'],'PAUSED')
        v=self.go(m,t,s,resume=True,new_bytes=107,chunk_bytes=13);self.assertEqual(v['result'],'PAUSED')
        v=self.go(m,t,s,resume=True,new_bytes=10**7);self.assertEqual(v['failures'],[])
        v2=self.go(m,t,s,ck='fresh');self.assertEqual(v['bindings']['scope_validation']['conditional_checks_pass'],v2['bindings']['scope_validation']['conditional_checks_pass'])
        for scope,record in v['bindings']['scope_validation']['scopes'].items():
            for field in ('structural_rows','potential_rows','complete_stream_sha256'):
                self.assertEqual(record['link_validation'][field],v2['bindings']['scope_validation']['scopes'][scope]['link_validation'][field])
        for scope in v['bindings']['bundle_authentication']:
            a=v['bindings']['bundle_authentication'][scope];b=v2['bindings']['bundle_authentication'][scope];self.assertEqual(a['crypto_stage']['complete_message_sha256'],b['crypto_stage']['complete_message_sha256'])
    def test_collector_mutation_and_missing_qualification_collect_independently(self):
        m,t,s=self.collect_fixture();d=json.loads(s.read_bytes());p=m.parent/d['entries']['virtual/ROOT-ELIGIBLE/links.tsv']['provider']['parts'][0]['path'];p.write_bytes(p.read_bytes()[:-1]);trusted=json.loads(t.read_bytes());trusted['laboratory_assumptions'].pop('proof-soundness');t.write_bytes(wire(trusted))
        v=self.go(m,t,s);self.assertIn('INVALID-EVIDENCE-DIGEST',v['failures']);self.assertIn('INVALID-EVIDENCE-AUTHENTICATION',v['failures']);self.assertIn('INVALID-EVIDENCE-AUTHORITY',v['failures']);self.assertFalse(v['profile_admitted'])
    def test_collector_wrong_scope_substitution(self):
        m,t,s=self.collect_fixture();d=json.loads(m.read_bytes());d['bundles']['ROOT-ELIGIBLE']=copy.deepcopy(d['bundles']['NOT-APPLICABLE']);m.write_bytes(wire(d));v=self.go(m,t,s);self.assertIn('INVALID-ACTION-CONTEXT',v['failures']);self.assertFalse(v['bindings']['scope_validation']['ready'])
    def test_missing_appointment(self):
        m,t,s=self.collect_fixture();d=json.loads(t.read_bytes());d.pop('appointment');t.write_bytes(wire(d));v=self.go(m,t,s);self.assertIn('INVALID-EVIDENCE-AUTHORITY',v['failures']);self.assertFalse(v['profile_admitted'])
    def test_existing_regular_file_path_compatibility(self):
        m=json.loads(self.job.read_bytes())
        for e in m['files'].values():
            raw=b''.join(self.reg.chunks(e,17));p=self.job.parent/e['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        h=execute(self.job,self.r/'regular-hash',self.key,seconds=5)
        v=verify_job(self.job,self.r/'regular-sig',self.key,self.pub,seconds=5)
        self.assertEqual(h['complete_object_sha256'],self.oracle['object_sha256']);self.assertEqual(v['complete_message_sha256'],self.oracle['message_sha256'])
    def test_deadline_preserves_previous_signature_checkpoint(self):
        self.crypto(new_bytes=3);p=self.r/'sig';prior=p.read_bytes()
        with self.assertRaises(RecoveryError):verify_job(self.job,p,self.key,self.pub,sources=self.reg,resume=True,seconds=1e-9)
        self.assertEqual(p.read_bytes(),prior);self.assertTrue(self.crypto(resume=True)['cryptographic_signature_verified'])
    def test_native_emitter_integrated_authenticated_scopes(self):
        m,t,s=integrated(self.r/'native-integrated',native=True);v=self.go(m,t,s)
        self.assertEqual(v['failures'],[])
        for scope,a in v['bindings']['bundle_authentication'].items():
            self.assertTrue(a['complete']);self.assertTrue(v['bindings']['scope_validation']['scopes'][scope]['link_validation']['complete'])
        self.assertGreater(v['replayable_acquisition']['metrics']['spool_peak_bytes'],0)
        self.assertFalse(v['actual_qualification_established'])
    def test_wrong_object_and_outer_binding(self):
        m=json.loads(self.job.read_bytes());m['object_sha256']='1'*64;self.job.write_bytes(wire(m))
        with self.assertRaises(RecoveryError):self.hashing()
        m['profile_sha256']='2'*64;self.job.write_bytes(wire(m))
        with self.assertRaises(ValueError):self.hashing()
    def test_native_emitter_exact_byte_oracle(self):
        f=Path(__file__).resolve().parents[2]/'fixtures/native-small';b=(f/'complete.tsv').read_bytes();m=json.loads(self.job.read_bytes());d=json.loads(self.sources.read_bytes());descriptor=self.job.parent/'descriptor.txt';shutil.copyfile(f/'descriptor.txt',descriptor)
        entry={'path':'virtual/native-links','bytes':len(b),'sha256':sha(b)};d['entries'][entry['path']]={'expected':{'bytes':len(b),'sha256':sha(b)},'provider':{'kind':'retained-4V-emitter','descriptor':{'path':descriptor.name,'bytes':descriptor.stat().st_size,'sha256':sha(descriptor.read_bytes())},'serialization':'S90-FCR-S70-STATIC-LINKS-TSV'}};self.sources.write_bytes(wire(d));reg=Registry(self.sources,self.job.parent)
        self.assertEqual(b''.join(reg.chunks(entry,3)),b)
        with reg.open(entry) as reader:
            self.assertEqual(reader.read(7),b[:7]);reader.seek(0);self.assertEqual(reader.read(5),b[:5])
        self.assertLessEqual(reg.metrics['spool_peak_bytes'],65536);self.assertEqual(reg.metrics['open_readers'],0)

if __name__=='__main__':unittest.main(verbosity=2)
