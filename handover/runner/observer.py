"""Observe the actual CLI and smoke child. Read signed data with the ephemeral session key."""
import hashlib
import hmac
from importlib import metadata
import json
import os
from pathlib import Path
import sys
import time
import zipfile
import checks

ROOT=Path('/work/kit-review')
KIT=ROOT/'payload/kit'
WRAPPER=str(ROOT/'review_example.py')
SMOKE=str(KIT/'tools/fresh_check.py')
SESSION=str(KIT/'sessionlib.py')
OUT=Path('/out')
SIGNED=OUT/'signed'
SCOPES={'ROOT-ELIGIBLE','SCOPED-USED','NOT-APPLICABLE'}
STAGES={k+':'+s for k in ('four-file','pure-ed25519','native-semantic') for s in SCOPES}
def sha(b):return hashlib.sha256(b).hexdigest()
def wire(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()
def auth(raw,key):
    def unique(pairs):
        d=dict(pairs)
        assert len(d)==len(pairs)
        return d
    envelope=json.loads(raw,object_pairs_hook=unique)
    assert set(envelope)=={'payload','mac'}
    data=envelope['payload']
    assert hmac.compare_digest(envelope['mac'],hmac.digest(key,wire(data),'sha256').hex())
    return data
def save(name,data):
    (OUT/name).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
def append(name,record):
    with (OUT/name).open('a') as f:
        f.write(json.dumps({'pid':os.getpid(),'monotonic_ns':time.monotonic_ns(),**record},sort_keys=True)+'\n')
def trace_wrapper():
    phases=[]
    def profile(frame,event,value):
        if frame.f_code.co_filename!=WRAPPER or event!='return':return
        what=frame.f_code.co_name
        if what=='verify_sources':
            assert isinstance(value,set) and len(value)==247
            phases.append('sources_verified')
            append('guard-order.jsonl',{'event':phases[-1],'unresolved':len(value)})
        if what=='check_environment':
            versions={name:metadata.version(name) for name in ('cryptography','cffi','pycparser')}
            assert phases==['sources_verified'] and versions=={'cryptography':'50.0.1','cffi':'2.0.0','pycparser':'2.23'}
            assert sys.version_info[:3]==(3,12,14)
            phases.append('dependencies_verified')
            append('guard-order.jsonl',{'event':phases[-1],'versions':versions})
    def audit(event,args):
        if event=='exec' and str(getattr(args[0],'co_filename','')).startswith(str(KIT)+'/'):
            raise AssertionError('payload was executed in the guard process')
        if event=='subprocess.Popen':
            assert phases==['sources_verified','dependencies_verified']
            assert list(args[1])==[sys.executable,'-I','-B',SMOKE]
            phases.append('smoke_started')
            append('guard-order.jsonl',{'event':phases[-1],'argv':args[1]})
    sys.addaudithook(audit)
    sys.setprofile(profile)

def load_fixture():
    base=KIT/'fixtures/CONDITIONAL-NATIVE'
    read=lambda n:json.loads((base/n).read_bytes())
    m=read('manifest.json'); t=read('trusted.json'); s=read('sources.json'); contract=read('contract.json')
    def matches(b,r):return len(b)==r['bytes'] and sha(b)==r['sha256']
    piece_data=[p.read_bytes() for p in (base/'pieces').iterdir()]
    stream={}
    for n,e in s['entries'].items():
        provider=e['provider']
        if provider['kind']=='fragment-files':
            parts=[]
            for part in provider['parts']:
                b=(base/part['path']).read_bytes();assert matches(b,part)
                parts.append(b)
            data=b''.join(parts)
        else:
            assert provider['kind']=='retained-4V-emitter'
            candidates={b for b in piece_data if matches(b,e['expected'])}
            assert len(candidates)==1;data=candidates.pop()
        assert matches(data,e['expected']);stream[n]=data
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    public=bytes.fromhex(t['appointment']['public_key'])
    key=Ed25519PublicKey.from_public_bytes(public)
    proof={}
    for scope,v in m['bundles'].items():
        bodies=[]
        for n in ('evidence.tsv','tokens.tsv','links.tsv','signature.txt'):
            r=v['files'][n];b=stream[r['path']];assert matches(b,r);bodies.append(b)
        issuer,sig=bodies[3].decode().strip().split()
        assert issuer==t['appointment']['authority_id']
        message=contract['signature_domain'].encode()+b''.join(bodies[:3])
        obj=contract['object_digest_domain'].encode()+b''.join(len(b).to_bytes(8,'big')+b for b in bodies)
        assert sha(obj)==v['object_sha256'];key.verify(bytes.fromhex(sig),message)
        proof[scope]={'message_sha256':sha(message),'message_bytes':len(message),'signature':sig,'object_sha256':sha(obj),'links_sha256':sha(bodies[2])}
    assert set(proof)==SCOPES
    checks.fixture(base,(m,t,proof))
    return m,t,proof

def verify_stages(task,state,config,config_id,key,phase,fixture):
    manifest,trust,proof=fixture
    assert set(state['completed'])==STAGES and state['config_sha256']==config_id
    end=state['result']
    assert end['mode']=='CONDITIONAL-LAB' and not end['failures'] and end['processing_complete'] is True
    assert all(end[k] is False for k in ('profile_admitted','actual_qualification_established','full_model_integration_witness','runtime_effect_performed'))
    assert set(config['scope'])==SCOPES and config['input']['files']==89 and config['actual_admission'] is False
    dest=SIGNED/phase;dest.mkdir()
    rows={}
    for label,entry in sorted(state['completed'].items()):
        kind,scope=label.split(':');unit=proof[scope]
        assert entry['receipt']=='stage-'+sha(label.encode())+'.json'
        raw=(task/'data'/entry['receipt']).read_bytes()
        assert sha(raw)==entry['sha256']
        stage=auth(raw,key);binding=stage['binding'];job=binding['job'];result=stage['result']
        assert stage['config_sha256']==binding['config_sha256']==config_id and stage['complete'] is True
        assert job['scope']==scope
        if kind=='native-semantic':
            assert job['session']==config_id and binding['authority'] is None
            assert job['prerequisites']=={s+':'+scope:state['completed'][s+':'+scope] for s in ('four-file','pure-ed25519')}
            assert job['input']==manifest['bundles'][scope]['files']['links.tsv']
            assert result['complete'] is True and result['authentication_prerequisites_complete'] is True
            assert result['complete_stream_sha256']==result['whole_stream_sha256']==unit['links_sha256']
        else:
            assert job['files']=={'outer':manifest['records']['outer_hex'],**manifest['bundles'][scope]['files']}
            assert job['object_sha256']==unit['object_sha256'] and job['profile_sha256']==manifest['request']['profile_digest']
            if kind=='four-file':
                assert binding['authority'] is None and result['complete'] is True
                assert result['complete_object_sha256']==unit['object_sha256'] and result['complete_outer_profile_sha256']==job['profile_sha256']
            else:
                assert binding['authority']==trust['appointment'] and result['cryptographic_signature_verified'] is True
                assert result['public_key']==trust['appointment']['public_key'] and result['signature']==unit['signature']
                assert result['complete_message_sha256']==unit['message_sha256'] and result['total']==result['offset']==unit['message_bytes']
                assert result['backend_sha256']==config['implementation']['backend']['binary_sha256']
        checks.receipt(label,stage,state,config)
        (dest/entry['receipt']).write_bytes(raw)
        rows[label]={'file':phase+'/'+entry['receipt'],'sha256':sha(raw),'config_sha256':config_id,'mac_verified':True,'result_sha256':sha(wire(result))}
    return rows

def trace_smoke():
    sequence=[json.loads(l)['event'] for l in (OUT/'guard-order.jsonl').read_text().splitlines()]
    assert sequence==['sources_verified','dependencies_verified','smoke_started']
    append('guard-order.jsonl',{'event':'smoke_child_observed','path':SMOKE})
    # This extra static signature comparison runs after the CLI has checked both sources and dependencies.
    fixture=load_fixture()
    events=[];observed={};budget_before=None;backup_state=None;session_id=None
    def profile(frame,event,value):
        nonlocal budget_before,backup_state,session_id
        code=frame.f_code;fn=code.co_name
        if code.co_filename==SMOKE and fn=='run' and event=='return':
            assert isinstance(value,dict) and value['status'] in ('PAUSED','COMPLETE') and value['running'] is False and value['active_lease'] is None
            if value['status']=='PAUSED':
                assert value['authentication_complete'] is False and value['semantic_committed']
            else:assert value['authentication_complete'] is True and set(value['completed_stages'])==STAGES
            events.append('run_return_'+value['status'])
            return
        if code.co_filename!=SESSION or fn not in ('backup','restore','verify_completion') or frame.f_back is None or frame.f_back.f_code.co_filename!=SMOKE:return
        if event!='return' and not (fn=='restore' and event=='call'):return
        task=frame.f_locals['t'];key=frame.f_locals['key']
        config_raw=(task/'CONFIG.json').read_bytes();config=auth(config_raw,key)
        assert config==frame.f_locals['c'];config_id=sha(wire(config))
        if session_id is None:
            session_id=config_id
            checks.config(config)
            if os.environ.get('PE_RETURN_TEST_KEY')=='1':
                key_destination=Path('/review-test-key')
                assert len(key)==32 and key_destination.stat().st_mode & 0o777 == 0o600
                key_destination.write_bytes(key)
        assert len(key)==32
        assert session_id==config_id and config['actual_admission'] is False
        state_raw=(task/'data/STATE.json').read_bytes();state=auth(state_raw,key)
        assert state['config_sha256']==config_id
        current=(task/'BUDGET.json').read_bytes();budget=auth(current,key)
        assert budget['config_sha256']==config_id and budget['lease'] is None and 0<budget['charged_ns']<=budget['authorized_ns']==30_000_000_000
        events.append(fn+'_'+event+'_'+state['status'])
        if fn=='backup':
            assert value['result']=='PASS-QUIESCENT-BACKUP' and value['budget_restored_on_recovery'] is False
            archive=Path(value['path']);assert sha(archive.read_bytes())==value['sha256']
            (SIGNED/'paused-backup.zip').write_bytes(archive.read_bytes())
            with zipfile.ZipFile(archive) as z:
                meta_raw=z.read('BACKUP.json');meta=auth(meta_raw,key)
                assert meta['config_sha256']==config_id and meta['budget_sequence']==budget['sequence'] and meta['charged_ns']==budget['charged_ns']
                assert meta['authorized_ns']==budget['authorized_ns'] and auth(z.read('STATE.json'),key)==state
                names={r['path'] for r in meta['files']}
                assert len(names)==len(meta['files']) and set(z.namelist())==names|{'BACKUP.json'}
                assert len(z.namelist())==len(set(z.namelist())) and 'BUDGET.json' not in names
                for r in meta['files']:
                    b=z.read(r['path']);assert sha(b)==r['sha256'] and len(b)==r['bytes']
                backup_state=z.read('STATE.json');assert backup_state==state_raw
                (SIGNED/'backup-metadata.json').write_bytes(meta_raw)
            observed['backup']={'sha256':value['sha256'],'state_sha256':sha(backup_state),'data_files':len(names),'budget_sequence':budget['sequence'],'charged_ns':budget['charged_ns']}
            (SIGNED/'config.json').write_bytes(config_raw);(SIGNED/'state-at-backup.json').write_bytes(state_raw)
        elif fn=='restore' and event=='call':
            assert state['status']=='COMPLETE' and Path(frame.f_locals['archive']).is_file()
            assert budget['status']=='COMPLETE' and budget['grants']=={'fresh-extraction':30_000_000_000}
            budget_before=current
            (SIGNED/'budget-before.json').write_bytes(current);(SIGNED/'state-before-restore.json').write_bytes(state_raw)
            observed['first_completion_receipts']=verify_stages(task,state,config,config_id,key,'first-completion',fixture)
            checks.negative_controls(task,key,config,state,Path(frame.f_locals['archive']),auth)
        elif fn=='restore':
            assert state['status']=='PAUSED' and state_raw==backup_state and current==budget_before
            with zipfile.ZipFile(SIGNED/'paused-backup.zip') as z:
                members={name for name in z.namelist() if name!='BACKUP.json'}
                assert members=={str(p.relative_to(task/'data')) for p in (task/'data').rglob('*') if p.is_file()}
                assert all((task/'data'/name).read_bytes()==z.read(name) for name in members)
                observed['restored_data_members_byte_equal']=len(members)
            assert (task/'previous-data/STATE.json').read_bytes()==(SIGNED/'state-before-restore.json').read_bytes()
            assert value['result']=='RESTORED-EXPLICITLY' and value['budget_charged_ns_unchanged']==budget['charged_ns'] and value['actual_admission'] is False
            (SIGNED/'budget-after.json').write_bytes(current);(SIGNED/'state-restored.json').write_bytes(state_raw)
            observed['restore']={'byte_equal':True,'bytes':len(current),'sha256':sha(current),'charged_ns':budget['charged_ns'],'authorized_ns':budget['authorized_ns'],'sequence':budget['sequence'],'lease':budget['lease'],'paused_state_matches_backup':True}
        elif fn=='verify_completion':
            assert value['result']=='VERIFIED-CONDITIONAL-SESSION' and value['actual_admission'] is False and value['qualification_established'] is False
            assert value['failures']==[] and set(value['completed_stages'])==STAGES
            observed['final_receipts']=verify_stages(task,state,config,config_id,key,'final-completion',fixture)
            (SIGNED/'state-final.json').write_bytes(state_raw)
            assert events==['run_return_PAUSED','backup_return_PAUSED','run_return_COMPLETE','restore_call_COMPLETE','restore_return_PAUSED','run_return_COMPLETE','verify_completion_return_COMPLETE']
            observed.update(events=events,config_sha256=config_id,config_envelope_sha256=sha(config_raw),ephemeral_key_sha256=sha(key),result=value['result'],failures=value['failures'],scope_flags={'profile_admitted':False,'actual_admission':False,'actual_qualification_established':False,'full_model_integration_witness':False,'runtime_effect_performed':False},fixed_fixture_message_checks=fixture[2])
            save('verified-receipts.json',observed)
    sys.setprofile(profile)
def start():
    if getattr(sys,'_formal_successor_observed',False):return
    sys._formal_successor_observed=True
    entry=str(Path(sys.argv[0]).resolve())
    assert Path.cwd()==ROOT and sys.flags.isolated and sys.dont_write_bytecode
    if entry==WRAPPER:trace_wrapper()
    elif entry==SMOKE:trace_smoke()
    else:raise AssertionError(entry)
