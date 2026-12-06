"""Check the Anchor invariants independently of the project receipt verifier."""
import hashlib
import hmac
import json
import math
from pathlib import Path
import ssl
import sys
import zipfile

KIT=Path('/work/kit-review/payload/kit')
EXPECTED=json.loads(Path('/review/EXPECTED.json').read_bytes())
PINS=json.loads(Path('/review/INPUTS.json').read_bytes())
SIGNED=Path('/out/signed')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def wire(data):
    return (json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()


def same(actual,expected,label):
    if wire(actual)!=wire(expected):
        raise ValueError('binding or value differs: '+label)


def hashes(base, mapping):
    for name,digest in mapping.items():
        path=(base/name).resolve()
        assert path.is_relative_to(base.resolve()) and file_sha(path)==digest,name


def fixture(tree,proof):
    manifest,trust,checks=proof
    same(checks,EXPECTED['fixed_fixture_message_checks'],'three Ed25519 messages')
    same(trust['appointment'],EXPECTED['test_appointment'],'test appointment')
    actual={str(p.relative_to(tree)):{'bytes':p.stat().st_size,'mode':format(p.stat().st_mode&0o777,'04o'),
                 'sha256':file_sha(p)} for p in tree.rglob('*') if p.is_file()}
    same(actual,PINS['fixture_files'],'fixture inventory')


def config(c):
    for field,v in EXPECTED['config_fixed'].items():
        same(c[field],v,'config.'+field)
    same({k:c['input'][k] for k in EXPECTED['input_identity']},
         EXPECTED['input_identity'],'source identity')
    assert c['input']['root']==c['source'] and len(bytes.fromhex(c['nonce']))==16
    imp=c['implementation'];kernel=KIT/'kernel';backend=kernel/'crypto_backend'
    assert imp['package_path']==str(KIT) and imp['python']==sys.version
    assert imp['python_executable_sha256']==file_sha(Path(sys.executable).resolve())
    py_files=[KIT/n for n in ('superlib.py','worker.py','supervisor.py','launch.py','sessionlib.py')]+list(kernel.rglob('*.py'))
    assert set(imp['code'])=={str(p.relative_to(KIT)) for p in py_files}
    hashes(KIT,imp['code'])
    info=imp['backend'];hashes(kernel,info['code'])
    assert info['build_manifest_sha256']==file_sha(backend/'BUILD-MANIFEST.json')
    assert info['binary_sha256']==file_sha(backend/'bin/pe-rfc8032-stream')
    native=imp['semantic_native'];hashes(kernel/'retained4V',native['files'])
    assert imp['emitter']==file_sha(kernel/'retained4V/native/emitter_service')
    same(native['python'],{'version':sys.version,'executable_sha256':imp['python_executable_sha256'],
                          'openssl':ssl.OPENSSL_VERSION},'semantic Python')
    same(imp['shared_libraries'],native['runtime'],'semantic runtime libraries')
    for name,digest in native['runtime'].items():
        assert Path(name).is_absolute() and file_sha(Path(name))==digest
    # Reconcile the actual loaded program files with the compiler's five outputs.
    built=json.loads(Path('/review/native-builds.json').read_bytes())
    for name,record in built.items():
        assert file_sha(KIT.parent/name)==record['sha256']==record['reference']['sha256']


def receipt(label,stage,state,c):
    kind,scope=label.split(':');target=EXPECTED['stages'][label]
    assert set(stage)=={'binding','complete','config_sha256','result'}
    assert set(stage['binding'])=={'job','authority','config_sha256'}
    same(stage['binding']['authority'],target['authority'],'authority '+label)
    job=stage['binding']['job'];result=stage['result']
    if kind=='native-semantic':
        dynamic={'native','prerequisites','session','sources'}
        assert set(job)==set(target['fixed_job'])|dynamic
        same({k:job[k] for k in target['fixed_job']},target['fixed_job'],'job '+label)
        same(job['native'],c['implementation']['semantic_native'],'native executable and runtime')
        same(job['prerequisites'],{k+':'+scope:state['completed'][k+':'+scope] for k in ('four-file','pure-ed25519')},'native prerequisites')
        assert job['session']==state['config_sha256']
        catalog=job['sources'];base=Path(c['source']);catalog_path=base/'sources.json'
        assert set(catalog)=={'base','catalog_path','catalog_sha256','contract','model','implementation'}
        assert catalog['base']==str(base) and catalog['catalog_path']==str(catalog_path)
        assert catalog['catalog_sha256']==file_sha(catalog_path)==PINS['fixture_files']['sources.json']['sha256']
        hashes(KIT/'kernel',catalog['implementation'])
        for name in ('contract','model'):
            same(catalog[name],c[name],'catalog reference '+name)
    else:
        same(job,target['fixed_job'],'job '+label)
    fixed=target['fixed_result'];vary=EXPECTED['result_fields_with_variable_values'][kind]
    assert set(result)==set(fixed)|set(vary),label
    same({k:result[k] for k in fixed},fixed,'fixed result '+label)
    assert type(result['seconds']) in (int,float) and math.isfinite(result['seconds']) and result['seconds']>=0
    if kind=='four-file':
        assert all(type(result[k]) is int and result[k]>=0 for k in ('prefix_bytes_rechecked','new_bytes'))
        assert result['new_bytes']+result['prefix_bytes_rechecked']==sum(result['offsets'].values())
    elif kind=='pure-ed25519':
        assert all(type(result[k]) is int and result[k]>=0 for k in ('new_bytes','replayed_bytes'))
        assert result['new_bytes']+result['replayed_bytes']==result['total']
        assert result['backend_sha256']==c['implementation']['backend']['binary_sha256']
    else:
        assert type(result['rss_kib']) is int and 0<=result['rss_kib']*1024<=job['native']['native_address_space_limit_bytes']


def rejected(fn,text):
    from retained4V.adapter.core import Error
    try:
        fn()
    except Error as error:
        if str(error)!=text:raise
        return str(error)
    raise AssertionError('production operation accepted altered state')


def negative_controls(task,key,c,state,archive,auth):
    # The smoke driver holds CONTROL.LOCK for this quiescent, disposable session.
    # Restore the original bytes under that same lock before the positive operation.
    import sessionlib
    first='four-file:ROOT-ELIGIBLE'
    path=task/'data'/state['completed'][first]['receipt']
    original=path.read_bytes()
    auth(original,key)
    envelope=json.loads(original)
    field='complete_object_sha256'
    old=envelope['payload']['result'][field]
    changed=('1' if old[0]=='0' else '0')+old[1:]
    envelope['payload']['result'][field]=changed
    altered=wire(envelope)
    assert not hmac.compare_digest(hmac.digest(key,wire(envelope['payload']),'sha256').hex(),envelope['mac'])
    try:
        auth(altered,key)
    except AssertionError:
        pass
    else:
        raise AssertionError('independent HMAC checker accepted altered receipt')
    try:
        path.write_bytes(altered)
        error=rejected(lambda:sessionlib.verify_completion(task,key,c),'stage receipt substitution')
    finally:
        path.write_bytes(original)
    assert file_sha(path)==state['completed'][first]['sha256']
    (SIGNED/'control-altered-receipt.json').write_bytes(altered)
    receipt_result={'rejected':True,'production_error':error,'stage':first,'changed_field':'result.'+field,
                    'original_value':old,'altered_value':changed,'original_sha256':sha(original),'altered_sha256':sha(altered),
                    'original_mac_valid':True,'altered_mac_valid':False,'original_bytes_reinstated':path.read_bytes()==original}
    budget_path=task/'BUDGET.json';genuine=budget_path.read_bytes();before=auth(genuine,key)
    with zipfile.ZipFile(archive) as archive_file:
        backup=auth(archive_file.read('BACKUP.json'),key)
    rolled={**before,'charged_ns':backup['charged_ns']-1}
    assert rolled['charged_ns']>=0 and rolled['charged_ns']<backup['charged_ns']<=before['charged_ns']
    assert rolled['sequence']>=backup['budget_sequence'] and rolled['authorized_ns']>=backup['authorized_ns']
    assert rolled['config_sha256']==backup['config_sha256']==sha(wire(c)) and rolled['lease'] is None
    test=wire({'payload':rolled,'mac':hmac.digest(key,wire(rolled),'sha256').hex()})
    same(auth(test,key),rolled,'authentic rollback control')
    assert [k for k in before if before[k]!=rolled[k]]==['charged_ns']
    def data_tree():
        return {str(p.relative_to(task/'data')):file_sha(p) for p in (task/'data').rglob('*') if p.is_file()}
    files=data_tree();markers=['RESTORE.json','restore.tmp','previous-data']
    assert all(not (task/n).exists() for n in markers)
    try:
        budget_path.write_bytes(test)
        error=rejected(lambda:sessionlib.restore(task,key,c,archive),'backup/budget rollback or substitution')
        assert budget_path.read_bytes()==test and data_tree()==files and all(not (task/n).exists() for n in markers)
    finally:
        budget_path.write_bytes(genuine)
    assert budget_path.read_bytes()==genuine
    (SIGNED/'control-rollback-budget.json').write_bytes(test)
    budget_result={'rejected':True,'production_error':error,'changed_field':'charged_ns','backup_charged_ns':backup['charged_ns'],
                   'test_charged_ns':rolled['charged_ns'],'genuine_charged_ns':before['charged_ns'],
                   'genuine_sequence':before['sequence'],'backup_sequence':backup['budget_sequence'],
                   'test_budget_sha256':sha(test),'genuine_budget_sha256':sha(genuine),'test_mac_valid':True,
                   'backup_mac_valid':True,'test_budget_unchanged_after_refusal':True,'restored_genuine_budget':True,
                   'unchanged_data_files':len(files),'unchanged_data_sha256':sha(wire(files)),
                   'absent_restore_artifacts':markers}
    (Path('/out')/'negative-controls.json').write_text(json.dumps({'changed_receipt':receipt_result,'budget_rollback':budget_result},indent=2)+'\n')
