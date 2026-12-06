#!/usr/bin/env python3
"""Formal raw-byte verifier. Launch with run_independent.py in a clean reviewer namespace.
Uses the frozen contract, frozen project, downloaded userland and current raw evidence. Does not import the handover's observer or verifier.
"""
import ctypes
import hashlib
import hmac
import itertools
import json
import math
import os
import re
import shutil
import ssl
import subprocess
import sys
import zipfile
from pathlib import Path

H = Path('/handover')
W = Path('/runfiles')
R = W/'result'
CASE = R/'case'
SIGNED = CASE/'signed'
PAYLOAD = Path('/work/kit-review/payload')
KIT = PAYLOAD/'kit'
KERNEL = KIT/'kernel'
FIX = KIT/'fixtures/CONDITIONAL-NATIVE'
OUT = Path('/audit-out')


def require(ok, label):
    if not ok:
        raise ValueError(label)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON object member')
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False, 'non-finite JSON'))


def read(p):
    return parse(p.read_bytes())


def wire(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode('ascii')


def eq(actual, expected, label):
    require(wire(actual) == wire(expected), label)


def dump(name, value):
    (OUT/name).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def identity(raw):
    return {'bytes':len(raw), 'sha256':sha(raw)}


def signature(raw, key, expect=True):
    item = parse(raw)
    require(set(item)=={'mac','payload'} and isinstance(item['payload'],dict), 'signature envelope schema')
    require(isinstance(item['mac'],str) and re.fullmatch('[0-9a-f]{64}',item['mac']), 'MAC encoding')
    valid = hmac.compare_digest(hmac.new(key, wire(item['payload']), hashlib.sha256).hexdigest(), item['mac'])
    require(valid is expect, 'session HMAC check')
    return item['payload']


def number(x, label, integer=False):
    require(type(x) in ((int,) if integer else (int,float)) and math.isfinite(x) and x>=0, label)


def same_files(base, mapping):
    for n, h in mapping.items():
        p = (base/n).resolve()
        require(p.is_relative_to(base.resolve()) and digest(p)==h, 'source or executable binding: '+n)


def transcript(base, stem, command=False):
    obj = read(base/(stem+('.command.json' if command else '.json')))
    require(obj['exit']==0,stem+' exit')
    for ext, field in [('out','stdout_sha256'),('err','stderr_sha256')]:
        require(digest(base/(stem+'.'+ext))==obj[field],stem+' '+ext+' digest')
    return obj['argv']


def ed25519(public, message, sig):
    # EVP verifies the exact fixture bytes with the Ubuntu OpenSSL library loaded in this new namespace.
    lib = ctypes.CDLL('libcrypto.so.3')
    pointer = ctypes.c_void_p
    def function(name, result, args):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
        return fn
    make_key = function('EVP_PKEY_new_raw_public_key_ex',pointer,[pointer,ctypes.c_char_p,ctypes.c_char_p,pointer,ctypes.c_size_t])
    make_context = function('EVP_MD_CTX_new',pointer,[])
    free_key = function('EVP_PKEY_free',None,[pointer])
    free_context = function('EVP_MD_CTX_free',None,[pointer])
    initialize = function('EVP_DigestVerifyInit',ctypes.c_int,[pointer,pointer,pointer,pointer,pointer])
    verify = function('EVP_DigestVerify',ctypes.c_int,[pointer,pointer,ctypes.c_size_t,pointer,ctypes.c_size_t])
    require(len(public)==32 and len(sig)==64,'Ed25519 key/signature lengths')
    pk = make_key(None,b'ED25519',None,public,len(public))
    ctx = make_context()
    require(pk and ctx,'OpenSSL Ed25519 allocations')
    try:
        require(initialize(ctx,None,None,None,pk)==1, 'EVP_DigestVerifyInit')
        return verify(ctx,sig,len(sig),message,len(message))==1
    finally:
        free_context(ctx)
        free_key(pk)


def preflight(record):
    require(record['empty_home'] is True and record['empty_output'] is True and record['uid']!=0,'fresh, non-root start')
    require(record['namespaces']['net']!=record['parent_network'] and record['interfaces']==['lo'] and record['routes']==[],'offline child')
    require(record['arch']=='x86_64' and record['python']==sys.version and record['python_sha256']==digest(Path(sys.executable)),'architecture and Python')
    for key, actual in [('compiler','cc'),('linker','ld'),('libc','ldd')]:
        e=record[key]
        eq(e,PINS['historical_ubuntu_rust_compiler_and_linker'][actual],key+' historical pin')
        require(digest(Path(e['path']))==e['sha256'],key+' actual binary identity')


def build_audit():
    for frozen in ['INPUTS.json','EXPECTED.json']:
        require((H/'freeze'/frozen).read_bytes()==(H/'runner'/frozen).read_bytes(), 'runner/freeze bytes: '+frozen)
    for line in (H/'SHA256SUMS').read_text().splitlines():
        h,name=line.split('  ',1)
        require(digest(H/name)==h,'sealed handover file '+name)
    source=read(H/'project/project-inputs.json')
    toolspec=read(H/'public/public-inputs.json')
    # A provisioning correction may supply additional official URL alternatives; keep the frozen file identities fixed.
    rows=toolspec['files']
    def frozen_inputs(t):
        return {a['file']:(a['sha256'],a['bytes'],a['group']) for a in t['files']}
    require(frozen_inputs(toolspec)==frozen_inputs(PINS['public_sprint_tool_inputs']),'public file pin set')
    require(len(rows)==40 and sum(a['bytes'] for a in rows)==255524870,'40 public inputs and total bytes')
    require({q.name for q in (W/'downloads').iterdir()}=={a['file'] for a in rows},'successful run downloaded exactly 40 files')
    for a in rows:
        p=W/'downloads'/a['file'];require(p.stat().st_size==a['bytes'] and digest(p)==a['sha256'],'download length/hash '+a['file'])
    origins={}
    for line in (W/'logs/01.log').read_text().splitlines():
        if line.startswith('verified download '):
            n,u=line.removeprefix('verified download ').split(' from ',1)
            require(n not in origins,'fresh single download per public file'); origins[n]=u
    alternatives=read(H/'public/alternate-urls.json') if (H/'public/alternate-urls.json').exists() else {}
    require(set(origins)=={r['file'] for r in rows},'all inputs freshly retrieved online')
    for r in rows:require(origins[r['file']] in [r['url']]+alternatives.get(r['file'],[]),'only documented public origins used')
    for n in ('guard','positive_driver'):
        x=PINS[n];require(digest(PAYLOAD.parent/x['file'])==x['sha256'],n+' immutable source')
    want_files=source['withheld_project_programs']; binaries={}
    evidence={};build_report=read(R/'native-builds.json')
    for path, frozen in want_files.items():
        name=path.removeprefix('payload/'); component=Path(name).name; directory=R/'logs'/component
        actual=identity((R/'binaries'/name).read_bytes())
        eq(actual,frozen,'fresh vs historic binary '+name)
        eq(actual,identity((PAYLOAD/name).read_bytes()),'actual project binary supplied to production '+name)
        b=build_report[name];eq({k:b[k] for k in actual},actual,'recorded executable '+name)
        argv=transcript(directory,'compile',True); pf=read(directory/'preflight.json');preflight(pf)
        mounts={argv[i+2] for i,z in enumerate(argv) if z in ('--bind','--ro-bind')}
        common={'/usr','/etc','/py','/review/inside.py','/output'}
        require(argv[:9]==['unshare','--user','--map-current-user','--net','--','bwrap','--die-with-parent','--unshare-pid','--unshare-ipc'], 'isolation command '+component)
        require('--clearenv' in argv and '--proc' in argv and '--tmpfs' in argv, 'fresh roots '+component)
        if component!='pe-rfc8032-stream':
            cpp=PINS['cpp']['binaries'][name]; source_name=cpp['source'];allowed=[source_name]
            if component=='worker':allowed.append('kit/kernel/link_stream/native.cpp')
            if component=='validator_service':allowed.append('kit/kernel/retained4V/retained/link_stream/native.cpp')
            views={'/src/'+n:digest(PAYLOAD/n) for n in allowed}
            eq(pf['visible_project_files'],views,'source-only C++ inputs')
            require(mounts==common|set(views),'only selected C++ files mounted')
            require(digest(PAYLOAD/source_name)==cpp['source_sha256'],'historical translation unit')
            cc=pf['cxx'];require(digest(Path(cc['path']))==cc['sha256'] and '13.3.0' in cc['version'],'actual x86_64 C++ compiler')
            eq(pf['argv'],[cc['path'],'-O3','-std=c++17','-Wno-deprecated-declarations','/src/'+source_name,'-lcrypto','-o','/output/'+component],'fresh compile and link command')
            require(actual['sha256']==cpp['shipped_sha256'],'frozen C++ identity')
            detail={'sources':views,'actual_compiler':cc,'compile_and_link':pf['argv'],'frozen_Debian_comparison_sha256':cpp['builds'][0]['sha256']}
        else:
            crate=KERNEL/'crypto_backend'; known=read(crate/'BUILD-MANIFEST.json'); fresh=read(directory/'build-manifest.json')
            require(mounts==common|{'/toolchain',pf['canonical_source_path']},'Rust compiler mounts')
            require(pf['cargo_home_initially_absent'] is True and pf['argv'][-4:]==['--target-dir','/output/target','--receipt','/output/build-manifest.json'],'fresh Rust target and Cargo home')
            require(set(fresh)==set(known),'Rust manifest schema')
            for k in fresh.keys()-{'platform','seconds'}:eq(fresh[k],known[k],'Rust manifest '+k)
            require(fresh['binary_sha256']==actual['sha256'] and fresh['binary_bytes']==actual['bytes'] and fresh['offline'] is True,'Rust actual output')
            require(fresh['features_sha256']==digest(directory/'FEATURES.txt')==PINS['rust_crate_inputs']['features_sha256'],'Rust resolved features')
            require(digest(crate/'build.py')==PINS['rust_crate_inputs']['recipe_sha256'] and digest(crate/'BUILD-MANIFEST.json')==PINS['rust_crate_inputs']['build_manifest_sha256'],'crate recipe and historical manifest')
            same_files(crate, fresh['sources']);eq(fresh['sources'],PINS['rust_crate_inputs']['sources'],'all four crate pins')
            vendor={'vendor/'+p.relative_to('/vendor').as_posix():digest(p) for p in Path('/vendor').rglob('*') if p.is_file()}
            eq(fresh['vendor_file_hashes'],vendor,'every vendored Rust source');require(len(vendor)==1422,'vendor source count')
            for t in ('rustc','cargo'):
                require(digest(Path(pf[t]['path']))==pf[t]['sha256'] and '1.85.1' in pf[t]['version'],t+' actual bytes')
            require('--offline' in (crate/'build.py').read_text() and '--locked' in (crate/'build.py').read_text() and 'serial' in fresh['rustflags'],'frozen locked serial Rust recipe')
            number(fresh['seconds'],'Rust compilation time')
            detail={'vendor_sources':len(vendor),'new_build_seconds':fresh['seconds'],'features_sha256':fresh['features_sha256'],'rustflags':fresh['rustflags'],'compiler':pf['rustc'],'cargo':pf['cargo'],'project_elf_excluded_from_intake':True,'compile_and_link':pf['argv']}
        binaries[name]=actual
        evidence[name]={**actual,**detail,'namespaces':pf['namespaces'],'network_routes':pf['routes'],'mounted_paths':sorted(mounts)}
    require(set(binaries)==set(build_report) and len(binaries)==5,'all five built programs')
    intake=read(R/'input-receipt.json'); require(intake['project_elf_inputs']==0 and intake['verified_source_files']==1768,'independent and recorded intake')
    eq(intake['historical_programs_omitted'],want_files,'omitted primary files')
    return binaries, {'compiler_observations':evidence,'source_files':len(source['source_files']),'vendor_files':1422,'private_runtime_files':346,'compiled_programs':binaries,'private_revisions':{k:source[k] for k in ('runtime_commit','runtime_tree','candidate2_commit','candidate2_tree')},'external_files':len(rows),'external_bytes':sum(a['bytes'] for a in rows),'external_inputs':rows,'observed_download_urls':origins,'all_external_archive_bytes_verified':True,'mounted_host_kernel':os.uname().release,'shared_kernel':True,'kernel_boot_id_sha256':sha(Path('/proc/sys/kernel/random/boot_id').read_bytes())}


def fixture_audit():
    files={p.relative_to(FIX).as_posix():{**identity(p.read_bytes()),'mode':format(p.stat().st_mode&0o777,'04o')} for p in FIX.rglob('*') if p.is_file()}
    eq(files,PINS['fixture_files'],'all original fixture lengths, modes and hashes')
    require(len(files)==89 and sum(a['bytes'] for a in files.values())==1282747,'fixture count and size')
    manifest=read(FIX/'manifest.json'); sources=read(FIX/'sources.json'); model=read(FIX/'model.json'); contract=read(FIX/'contract.json'); trust=read(FIX/'trusted.json')['appointment']
    eq(trust,EXP['test_appointment'],'appointed authority'); pub=bytes.fromhex(trust['public_key'])
    require(sha(pub)==trust['key_fingerprint_sha256'],'appointed key fingerprint')
    tokens=model['tokens']; require([t['index'] for t in tokens]==list(range(len(tokens))),'ordered model indices')
    pairs=[(a['index'],b['index'],0,'EQUALS') for a,b in itertools.combinations(tokens,2) if a['arbitrary'] or b['arbitrary'] or a['symbolic_digest']==b['symbolic_digest']]
    edges=[tuple(z) for z in model['structural_edges']]
    rows=sorted(pairs+edges); require(len(pairs)==6 and len(edges)==2 and len(rows)==8,'fixture model row classes')
    lines=['link_order\tfrom_token_id\tto_token_id\trelation_order\trelation_class']
    for ordinal,(a,b,order,relation) in enumerate(rows,1):
        lines.append(f'{ordinal:06}\t{tokens[a]["id"]}\t{tokens[b]["id"]}\t{order:06}\t{relation}')
    generated=('\n'.join(lines)+'\n').encode(); require(len(generated)==315,'reconstructed fixture semantic stream')
    blobs={}
    for n,e in sources['entries'].items():
        provider=e['provider']
        if provider['kind']=='retained-4V-emitter':
            descr=provider['descriptor']; eq(identity((FIX/descr['path']).read_bytes()),{k:descr[k] for k in ('bytes','sha256')},'model descriptor')
            data=generated
        else:
            require(provider['kind']=='fragment-files','source kind'); pieces=[]
            for part in provider['parts']:
                data=(FIX/part['path']).read_bytes();eq(identity(data),{k:part[k] for k in ('bytes','sha256')},'fixture fragment');pieces.append(data)
            data=b''.join(pieces)
        eq(identity(data),e['expected'],'exact virtual fixture object '+n);blobs[n]=data
    raw_outer=blobs[manifest['records']['outer_hex']['path']]; prefix=b'PE-TSE-IMMUTABLE-PROFILE-V1\n'
    require(raw_outer.startswith(prefix),'outer frame'); offset=len(prefix); outer_members=[]
    def frame():
        nonlocal offset
        require(offset+8<=len(raw_outer),'outer frame length'); n=int.from_bytes(raw_outer[offset:offset+8],'big'); offset+=8
        body=raw_outer[offset:offset+n];require(len(body)==n,'outer frame body');offset+=n;return body
    while offset<len(raw_outer):
        name=frame().decode('ascii'); body=frame();outer_members.append({'name':name,**identity(body)})
    require(offset==len(raw_outer) and len(outer_members)==3,'exact outer EOF and members')
    facts={}; ref=manifest['records']['outer_hex']; eq(identity(raw_outer),{k:ref[k] for k in ('bytes','sha256')},'actual outer identity')
    directory=hashlib.sha256()
    for scope,bundle in manifest['bundles'].items():
        unit=EXP['stages']['four-file:'+scope]['fixed_job'];eq(unit['files'],{'outer':ref,**bundle['files']},'frozen fixture facts')
        directory.update(wire({'derived_job':'.4h-'+scope+'.job.json','sha256':sha(wire(unit))}))
        body=[]
        for part in ('evidence.tsv','tokens.tsv','links.tsv','signature.txt'):
            info=bundle['files'][part];data=blobs[info['path']];eq(identity(data),{k:info[k] for k in ('bytes','sha256')},'four-file source '+part);body.append(data)
        signer,sig=body[-1].decode('ascii').split(); require(signer==trust['authority_id'],'fixture signer')
        signed=contract['signature_domain'].encode()+b''.join(body[:3]); obj=contract['object_digest_domain'].encode()+b''.join(len(x).to_bytes(8,'big')+x for x in body)
        require(ed25519(pub,signed,bytes.fromhex(sig)) and not ed25519(pub,signed+b'\0',bytes.fromhex(sig)),'independent Ed25519 verification and rejection')
        facts[scope]={'links_sha256':sha(body[2]),'message_bytes':len(signed),'message_sha256':sha(signed),'object_sha256':sha(obj),'signature':sig}
        require(sha(obj)==bundle['object_sha256'],'frame-based object hash')
    for root, dirs, names in os.walk(FIX):
        dirs.sort()
        for name in sorted(names):
            path=(Path(root)/name).relative_to(FIX).as_posix();directory.update(wire({'path':path,**{k:files[path][k] for k in ('sha256','bytes')}}))
    eq(facts,EXP['fixed_fixture_message_checks'],'all three frozen signed objects')
    require(directory.hexdigest()==EXP['input_identity']['directory_sha256'],'directory identity including derived acquisition jobs')
    return manifest,trust,blobs, {'file_count':len(files),'total_bytes':sum(v['bytes'] for v in files.values()),'directory_sha256':directory.hexdigest(),'appointed_key':trust,'messages':facts,'outer_members':outer_members,'fixture_generated_rows':len(rows),'fixture_structural_rows':len(edges),'fixture_potential_rows':len(pairs),'links_regenerated_from_model':True,'positive_and_altered_message_EVP_checks':3,'verification_library_sha256':digest(Path('/usr/lib/x86_64-linux-gnu/libcrypto.so.3'))}


def guard_audit(binaries):
    env=read(CASE/'runtime-environment.json');preflight(env)
    for m in ('create-venv','install','pip-check','unchanged-guard','guarded-case'):
        argv=transcript(CASE,m)
        if m=='install':
            require(all(s in argv for s in ('--no-index','--no-cache-dir','--require-hashes','--find-links=/wheels')), 'hash-locked, offline install')
        if m=='guarded-case':eq(argv,['/work/venv/bin/python','-I','-B','review_example.py','--private-example'],'guarded runtime invocation')
    eq(read(CASE/'pip-report.json')['environment']['python_full_version'],'3.12.14','inner Python')
    installed={r['metadata']['name']:(r['metadata']['version'],r['download_info']['archive_info']['hashes']['sha256']) for r in read(CASE/'pip-report.json')['install']}
    require(installed=={r['distribution']:(r['version'],r['sha256']) for r in PINS['reference_python_wheels']},'actual wheel versions and bytes')
    chronological=[parse(l) for l in (CASE/'guard-order.jsonl').read_bytes().splitlines()]
    eq([e['event'] for e in chronological],['sources_verified','dependencies_verified','smoke_started','smoke_child_observed'],'guard order')
    require(chronological[0]['unresolved']==247 and chronological[1]['versions']=={k:v[0] for k,v in installed.items()},'guard source/dependency evidence')
    require([v['monotonic_ns'] for v in chronological]==sorted(v['monotonic_ns'] for v in chronological),'guard event monotonic order')
    launches=[parse(l) for l in (CASE/'native-launches.jsonl').read_bytes().splitlines()]; counts={}
    for row in launches:
        program=row['program'];require(row['sha256']==binaries[program]['sha256']==digest(PAYLOAD/program),'launch binding '+program);counts[program]=counts.get(program,0)+1
    require({Path(p).name for p in counts}=={'pe-rfc8032-stream','validator_service','emitter_service'},'three active native programs')
    smoke=read(CASE/'guarded-case.out')
    require(smoke['result']=='PASS-FRESH-EXTRACTION-SESSION-RECOVERY' and smoke['restored_budget_unchanged'] is True and smoke['full_stream_processed'] is False and smoke['actual_admission'] is False,'bounded smoke result')
    eq(set_as_list(smoke['completed_stages']),sorted(EXP['stages']),'smoke completed labels')
    number(smoke['seconds'],'smoke elapsed')
    return {'chronology':chronological,'wheels':installed,'actual_native_launch_counts':counts,'run_network_namespace':env['namespaces']['net'],'smoke':smoke,'guard_sha256':PINS['guard']['sha256'],'driver_sha256':PINS['positive_driver']['sha256']}


def set_as_list(seq):
    require(len(seq)==len(set(seq)),'duplicate label')
    return sorted(seq)


def config_audit(cfg, binaries):
    require(set(cfg)==set(EXP['config_fixed'])|{'input','source','implementation','nonce','task'},'complete config schema')
    for n,v in EXP['config_fixed'].items():eq(cfg[n],v,'frozen config '+n)
    eq(cfg['input'],{**EXP['input_identity'],'root':cfg['source']},'signed source inventory'); require(re.fullmatch('[0-9a-f]{32}',cfg['nonce']),'fresh nonce format')
    for n in ('model','contract'):
        info=cfg[n];eq(identity((FIX/info['path']).read_bytes()),{k:info[k] for k in ('bytes','sha256')},'staged '+n)
    require(Path(cfg['source']).is_absolute() and Path(cfg['source']).is_relative_to('/tmp') and Path(cfg['task']).is_relative_to('/tmp'),'recorded fixture and task source roots')
    impl=cfg['implementation'];require(set(impl)=={'code','backend','emitter','semantic_native','package_path','python','python_executable_sha256','shared_libraries','platform'},'implementation schema')
    program=digest(Path(sys.executable).resolve()); require(impl['python']==sys.version and impl['python_executable_sha256']==program and impl['package_path']==str(KIT),'actual Python/program path')
    py_files={'superlib.py','worker.py','supervisor.py','launch.py','sessionlib.py'}|{p.relative_to(KIT).as_posix() for p in KERNEL.rglob('*.py')}
    require(set(impl['code'])==py_files,'all Python implementation files');same_files(KIT,impl['code'])
    backend=impl['backend']; same_files(KERNEL,backend['code']); require(backend['python']=='3.12.14' and backend['binary_sha256']==binaries['kit/kernel/crypto_backend/bin/pe-rfc8032-stream']['sha256'] and backend['build_manifest_sha256']==digest(KERNEL/'crypto_backend/BUILD-MANIFEST.json'),'real signature backend and source manifest')
    require(set(backend['code'])=={'pure_auth/controller.py','large_auth/message.py','large_auth/core.py','v4_ingest/wire.py','v4_ingest/records.py','v4_ingest/data/security-fields.tsv','link_recovery/cli.py','crypto_backend/Cargo.toml','crypto_backend/Cargo.lock','crypto_backend/src/main.rs'},'full pinned backend binding')
    native=impl['semantic_native'];eq(native['python'],{'version':sys.version,'executable_sha256':program,'openssl':ssl.OPENSSL_VERSION},'native interpreter and TLS library')
    require(native['native_address_space_limit_bytes']==1610612736 and native['parent_address_space_limit_bytes']==536870912,'recorded native cap')
    source_names={'cli.py','adapter/__init__.py','adapter/core.py','native/emitter_service.cpp','native/validator_service.cpp','native/emitter_service','native/validator_service','retained/link_stream/native.cpp'}
    require(set(native['files'])==source_names,'complete native implementation binding');same_files(KERNEL/'retained4V',native['files'])
    require(impl['emitter']==native['files']['native/emitter_service']==binaries['kit/kernel/retained4V/native/emitter_service']['sha256'] and native['files']['native/validator_service']==binaries['kit/kernel/retained4V/native/validator_service']['sha256'],'native file mapping to actual ELF outputs')
    loaded={}
    for exe in ('emitter_service','validator_service'):
        for word in subprocess.check_output(['ldd',str(KERNEL/'retained4V/native'/exe)],text=True).split():
            if word.startswith('/'):
                lib=Path(word).resolve(); loaded[str(lib)]=digest(lib)
    eq(native['runtime'],loaded,'all actual dynamically linked library bytes');eq(impl['shared_libraries'],loaded,'shared library map')
    return {'python':sys.version,'python_sha256':program,'project_python_files':len(py_files),'signature_backend_sha256':backend['binary_sha256'],'native_runtime':loaded,'session_config_sha256':sha(wire(cfg))}


def stage_set(phase, state, cfg, key, manifest, trust, blobs, facts):
    configuration=sha(wire(cfg)); completed=state['completed']; stages=EXP['stages']
    require(set(completed)==set(stages) and len(stages)==9 and state['config_sha256']==configuration and state['status']=='COMPLETE','exact completed label set and config')
    final=state['result'];require(final['mode']=='CONDITIONAL-LAB' and final['processing_complete'] is True and final['failures']==[],'completed signed state result')
    for flag,v in EXP['scope_flags'].items():
        observed=cfg[flag] if flag=='actual_admission' else final[flag];eq(observed,v,'signed scope restriction '+flag)
    require(final['result']=='CONDITIONAL-BINDING-AND-ADMISSION-CHECKS-PASS' and final['earliest_failure']=='NONE' and final['pending_stages'] is False,'signed overall complete collector result')
    require(final['bindings']['model_sha256']==cfg['model']['sha256'] and final['bindings']['final_profile_sha256']==manifest['request']['profile_digest'],'signed model and final profile bindings')
    require(set(final['bindings']['bundle_authentication'])==set(cfg['scope']) and set(state['semantic_committed'])==set(cfg['scope']),'all final embedded scopes')
    for value in state['phase_seconds'].values():number(value,'signed phase seconds')
    for field in ('worker_peak_rss_kib','reaped_native_child_peak_rss_kib'):number(state[field],'signed state resource measurement',True)
    directory=SIGNED/phase;require({q.name for q in directory.iterdir()}=={e['receipt'] for e in completed.values()},'exact raw receipt directory')
    verified={}
    for label,ref in sorted(completed.items()):
        kind,scope=label.split(':'); known=stages[label]; fixture=facts['messages'][scope]
        filename='stage-'+sha(label.encode('ascii'))+'.json'; require(known['receipt_name']==filename,'canonical stage name')
        raw=(directory/filename).read_bytes();eq(ref,{'receipt':filename,'sha256':sha(raw)},'signed-state reference to raw bytes: '+label)
        envelope=signature(raw,key);require(set(envelope)=={'binding','complete','config_sha256','result'} and envelope['complete'] is True and envelope['config_sha256']==configuration,'exact outer stage fields: '+label)
        binding=envelope['binding'];job=binding['job']; result=envelope['result'];require(set(binding)=={'job','authority','config_sha256'} and binding['config_sha256']==configuration,'bound stage configuration: '+label)
        eq(binding['authority'],known['authority'],'frozen stage authority');eq(binding['authority'],trust if kind=='pure-ed25519' else None,'actual fixture authority')
        dynamic={'native','prerequisites','session','sources'} if kind=='native-semantic' else set()
        require(set(job)==set(known['fixed_job'])|dynamic,'complete job schema: '+label)
        eq({n:job[n] for n in known['fixed_job']},known['fixed_job'],'every frozen job field: '+label)
        fixed=known['fixed_result']; variables=EXP['result_fields_with_variable_values'][kind]
        require(set(result)==set(fixed)|set(variables),'complete result schema: '+label)
        eq({k:result[k] for k in fixed},fixed,'every frozen result field: '+label);number(result['seconds'],'finite nonnegative stage time')
        collected=final['bindings']['bundle_authentication'][scope]
        require(collected['backend']==cfg['implementation']['backend']['binary_sha256'] and collected['complete'] is True and collected['four_file_identity'] is True and collected['signature_valid'] is True and collected['profile_admitted'] is False and collected['source_authority_established'] is False,'embedded per-scope final status')
        if kind=='four-file':
            eq(collected['byte_stage'],result,'signed state embeds genuine acquisition result');require(state['acquisition_committed'][label]==sum(result['offsets'].values()),'signed acquisition totals')
            addressed={n:blobs[r['path']] for n,r in job['files'].items()};eq(result['offsets'],{n:len(b) for n,b in addressed.items()},'completed offsets')
            eq(result['consumed_sha256'],{n:sha(b) for n,b in addressed.items()},'all consumed file digests');eq(result['file_complete'],{n:True for n in addressed},'file termination')
            require(result['complete_object_sha256']==fixture['object_sha256'] and result['complete_outer_profile_sha256']==sha(addressed['outer']),'object and actual outer digest')
            eq(result['outer_members'],facts['outer_members'],'three framed outer members');number(result['prefix_bytes_rechecked'],'rechecked prefix',True);number(result['new_bytes'],'acquired bytes',True)
            require(result['prefix_bytes_rechecked']+result['new_bytes']==sum(result['offsets'].values()),'all resumed acquisition bytes reconciled')
        elif kind=='pure-ed25519':
            eq(collected['crypto_stage'],result,'signed state embeds genuine signature result');require(state['authentication_prefix_committed'][label]==result['total'],'signed message progress')
            require(result['public_key']==trust['public_key'] and result['signature']==fixture['signature'] and result['cryptographic_signature_verified'] is True,'the key, signature and positive result')
            require(result['complete_message_sha256']==result['prefix_sha256']==fixture['message_sha256'] and result['offset']==result['total']==fixture['message_bytes'],'the actual signed message identity')
            require(result['backend_sha256']==cfg['implementation']['backend']['binary_sha256'],'actual signature backend')
            number(result['replayed_bytes'],'replayed signature bytes',True);number(result['new_bytes'],'new signature bytes',True)
            require(result['replayed_bytes']+result['new_bytes']==fixture['message_bytes'],'all signature bytes accounted for')
        else:
            predecessors={k+':'+scope:completed[k+':'+scope] for k in ('four-file','pure-ed25519')}
            eq(job['prerequisites'],predecessors,'same-scope predecessors and raw digests');require(job['session']==configuration,'native session binding')
            eq(job['native'],cfg['implementation']['semantic_native'],'native identity bound to the authenticated session')
            committed=state['semantic_committed'][scope]
            for field in ('complete','authentication_prerequisites_complete','offset','pending_bytes','potential','structural','rows','whole_stream_sha256'):eq(committed[field],result[field],'signed state native result '+field)
            eq(committed['native_peak_rss_kib'],result['rss_kib'],'signed native peak');eq(job['sources'],final['replayable_acquisition']['binding'],'final replayable acquisition binding')
            sources=job['sources'];require(set(sources)=={'base','catalog_path','catalog_sha256','contract','model','implementation'},'catalog schema')
            require(sources['base']==cfg['source'] and sources['catalog_path']==str(Path(cfg['source'])/'sources.json') and sources['catalog_sha256']==digest(FIX/'sources.json'),'fresh staged catalog path and bytes')
            for f in ('model','contract'):eq(sources[f],cfg[f],'real data catalog '+f)
            require(set(sources['implementation'])=={'replayable_auth/source.py','replayable_auth/__init__.py','retained4V/adapter/core.py','retained4V/native/emitter_service','retained4V/native/emitter_service.cpp'},'catalog implementation set')
            same_files(KERNEL,sources['implementation'])
            eq(job['input'],manifest['bundles'][scope]['files']['links.tsv'],'the scope links object'); count=result['offset'];require(count==len(blobs[job['input']['path']])==315,'315 complete semantic bytes')
            require(result['whole_stream_sha256']==result['complete_stream_sha256']==result['consumed_sha256']==fixture['links_sha256'],'semantic stream and EOF digest')
            require(result['eof_observed'] is True and result['pending_bytes']==0 and result['authentication_prerequisites_complete'] is True and result['result']=='PASS-CONDITIONAL-BYTE-VALIDATION','semantic EOF and positive conditional result')
            require((result['rows'],result['structural_rows'],result['potential_rows'])==(facts['fixture_generated_rows'],facts['fixture_structural_rows'],facts['fixture_potential_rows']),'row types/data regenerated from fixture model')
            number(result['rss_kib'],'native RSS',True);require(result['rss_kib']*1024<=job['native']['native_address_space_limit_bytes'],'measured RSS within cap')
        verified[label]={'raw_file':filename,'bytes':len(raw),'raw_sha256':sha(raw),'result_sha256':sha(wire(result)),'config_payload_sha256':configuration,'fixed_job_fields':sorted(known['fixed_job']),'fixed_result_fields':sorted(fixed),'measured':{k:result[k] for k in variables},'mac_valid':True}
        if dynamic:verified[label]['state_bound_predecessors']=job['prerequisites']
    return verified


def backup_and_control_bytes(cfg,key,first):
    cid=sha(wire(cfg)); raw_budget=(SIGNED/'budget-before.json').read_bytes(); raw_after=(SIGNED/'budget-after.json').read_bytes()
    require(raw_after==raw_budget, 'signed live budget wire identity before versus after restore');before=signature(raw_budget,key);after=signature(raw_after,key);eq(before,after,'decoded signed budget')
    require(before['config_sha256']==cid and before['lease'] is None and before['status']=='COMPLETE' and before['grants']=={'fresh-extraction':30000000000} and before['authorized_ns']==30000000000,'grant, status, config, settled lease')
    number(before['charged_ns'],'charged time',True); require(0<before['charged_ns']<=before['authorized_ns'],'positive credited budget')
    raw_meta=(SIGNED/'backup-metadata.json').read_bytes(); raw_paused=(SIGNED/'state-at-backup.json').read_bytes(); raw_restored=(SIGNED/'state-restored.json').read_bytes()
    require(raw_paused==raw_restored,'restored paused state byte identity');paused=signature(raw_paused,key);eq(signature(raw_restored,key),paused,'paused state envelopes');m=signature(raw_meta,key)
    require(m['config_sha256']==paused['config_sha256']==cid and paused['status']=='PAUSED' and paused['result'] is None and bool(paused['semantic_committed']),'bound quiescent paused state')
    require(set(paused['completed'])=={n for n in EXP['stages'] if not n.startswith('native-semantic:')},'six acquisition/signature stages complete at forced pause')
    require(paused['stage']=='native-semantic:ROOT-ELIGIBLE:committed-semantic' and set(paused['semantic_committed'])=={'ROOT-ELIGIBLE'},'exact forced pause stage')
    paused_native=paused['semantic_committed']['ROOT-ELIGIBLE'];require(paused_native['offset']==cfg['interval']==64 and paused_native['complete'] is False and paused_native['pending_bytes']==64,'64-byte exact paused native checkpoint')
    require(0<m['charged_ns']<=before['charged_ns'] and 0<m['budget_sequence']<=before['sequence'] and m['authorized_ns']==before['authorized_ns'],'authenticated backup charge, sequence and grant')
    manifest={r['path']:r for r in m['files']}; require(len(manifest)==len(m['files']) and set(m)=={'config_sha256','charged_ns','authorized_ns','budget_sequence','files'},'backup membership schema')
    archives={}; inner_macs={}; archive_path=SIGNED/'paused-backup.zip'
    with zipfile.ZipFile(archive_path) as z:
        require(set(z.namelist())==set(manifest)|{'BACKUP.json'} and len(z.namelist())==len(manifest)+1 and 'BUDGET.json' not in manifest,'exact non-duplicated backup member set, budget excluded')
        require(z.read('STATE.json')==raw_paused and z.read('BACKUP.json')==raw_meta,'literal backup member equality')
        for n,r in manifest.items():
            require(not Path(n).is_absolute() and '..' not in Path(n).parts,'safe relative archive member');data=z.read(n);eq(r,{'path':n,**identity(data)},'authenticated archive member '+n);archives[n]=identity(data)
            if data.startswith(b'{'):
                parsed=parse(data); keys=set(parsed)
                if keys=={'mac','payload'}:
                    signature(data,key);inner_macs[n]='HMAC-SHA256 on compact sorted JSON plus LF'
                elif keys=={'payload','hmac_sha256'}:
                    tag=hmac.digest(key,wire(parsed['payload']).removesuffix(b'\n'),'sha256').hex()
                    require(hmac.compare_digest(tag,parsed['hmac_sha256']),'signed legacy collector journal '+n);inner_macs[n]='HMAC-SHA256 on compact sorted JSON without LF'
                else:raise ValueError('unexpected backup JSON member schema: '+n)
            if n.startswith('stage-'):
                archived=signature(data,key);require(archived['config_sha256']==cid and archived['binding']['config_sha256']==cid,'archived stage bound to same session')
        for label,ref in paused['completed'].items():
            require(ref['receipt']=='stage-'+sha(label.encode())+'.json' and ref['sha256']==archives[ref['receipt']]['sha256'],'paused stage file identity')
    chosen='four-file:ROOT-ELIGIBLE';filename=first['completed'][chosen]['receipt'];good=(SIGNED/'first-completion'/filename).read_bytes();bad=(SIGNED/'control-altered-receipt.json').read_bytes();gp=signature(good,key);bp=signature(bad,key,False)
    eq(parse(bad)['mac'],parse(good)['mac'],'original MAC retained');field='complete_object_sha256';old=gp['result'][field];new=bp['result'][field]
    require(old!=new and len(old)==len(new)==64 and new[1:]==old[1:],'one genuine result digest nibble changed');gp['result'][field]=new;eq(gp,bp,'exactly one altered receipt field')
    require(sha(good)==first['completed'][chosen]['sha256'] and sha(bad)!=sha(good),'first rejecting production layer will observe raw digest divergence')
    rolled_bytes=(SIGNED/'control-rollback-budget.json').read_bytes();rolled=signature(rolled_bytes,key)
    require(rolled['charged_ns']==m['charged_ns']-1 and rolled['sequence']>=m['budget_sequence'] and rolled['authorized_ns']>=m['authorized_ns'] and rolled['config_sha256']==m['config_sha256'] and rolled['lease'] is None,'only the charge violates the real rollback predicate')
    eq(rolled,{**before,'charged_ns':m['charged_ns']-1},'only the signed charge field changed')
    observed=read(CASE/'negative-controls.json');original=observed['changed_receipt'];rc=observed['budget_rollback']
    for k,v in {'original_sha256':sha(good),'altered_sha256':sha(bad),'original_value':old,'altered_value':new,'production_error':'stage receipt substitution','stage':chosen,'original_mac_valid':True,'altered_mac_valid':False,'original_bytes_reinstated':True,'rejected':True}.items():eq(original[k],v,'original negative receipt capture '+k)
    for k,v in {'backup_charged_ns':m['charged_ns'],'test_charged_ns':rolled['charged_ns'],'genuine_charged_ns':before['charged_ns'],'backup_sequence':m['budget_sequence'],'genuine_sequence':before['sequence'],'test_budget_sha256':sha(rolled_bytes),'genuine_budget_sha256':sha(raw_budget),'production_error':'backup/budget rollback or substitution','test_budget_unchanged_after_refusal':True,'restored_genuine_budget':True,'rejected':True}.items():eq(rc[k],v,'original rollback capture '+k)
    return {'backup_archive':identity(archive_path.read_bytes()),'signed_backup_metadata':identity(raw_meta),'verified_members':archives,'authenticated_inner_json_members':inner_macs,'paused_state_before':identity(raw_paused),'paused_state_restored':identity(raw_restored),'paused_completed_stages':sorted(paused['completed']),'paused_stage':paused['stage'],'paused_semantic_offset':paused_native['offset'],'signed_budget_before':identity(raw_budget),'signed_budget_after':identity(raw_after),'signed_budget_bytes_equal':True,'complete_charge_ns':before['charged_ns'],'authorized_ns':before['authorized_ns'],'complete_budget_sequence':before['sequence'],'backup_charge_ns':m['charged_ns'],'backup_budget_sequence':m['budget_sequence'],'lease':before['lease']}, {'altered_receipt':{'genuine':identity(good),'altered':identity(bad),'original_MAC_valid':True,'altered_MAC_valid':False,'signed_state_sha256':first['completed'][chosen]['sha256'],'changed_field':'result.'+field},'rollback':{'genuine_budget':identity(raw_budget),'test_budget':identity(rolled_bytes),'test_MAC_valid':True,'authenticated_backup_charge':m['charged_ns'],'test_charge':rolled['charged_ns'],'same_config':True,'sequence_predicate_pass':True,'authorization_predicate_pass':True},'production_original_first_completion':observed}


def live_redrive(cfg, key):
    # Only this function imports project modules: the primary audit above derives every HMAC, input,
    # result, and bound identity independently. Here we explicitly exercise the unchanged production code.
    target=Path(cfg['task']);source=Path(cfg['source']);require(not target.exists() and not source.exists(),'new disposable control paths')
    shutil.copytree(FIX,source);target.mkdir();(target/'data').mkdir();data=target/'data'
    shutil.copyfile(SIGNED/'config.json',target/'CONFIG.json');shutil.copyfile(SIGNED/'state-before-restore.json',data/'STATE.json')
    for receipt in (SIGNED/'first-completion').iterdir():shutil.copyfile(receipt,data/receipt.name)
    shutil.copyfile(SIGNED/'budget-before.json',target/'BUDGET.json')
    # Load the three pinned installed distributions only if the production imports need them.
    packages=Path('/tmp/verification-wheels');packages.mkdir()
    for r in PINS['reference_python_wheels']:
        wheel=W/'downloads'/r['filename'];require(digest(wheel)==r['sha256'],'reviewer runtime wheel pin')
        with zipfile.ZipFile(wheel) as z:z.extractall(packages)
    sys.path.insert(0,str(packages));sys.path.insert(0,str(KIT))
    import superlib
    import sessionlib
    require(Path(sessionlib.__file__)==KIT/'sessionlib.py' and digest(Path(sessionlib.__file__))==cfg['implementation']['code']['sessionlib.py'],'run the pinned production copy')
    def snapshot():
        return {p.relative_to(target).as_posix():(identity(p.read_bytes()) if p.is_file() else 'directory') for p in target.rglob('*')}
    def refusal(operation, expected):
        try:
            operation()
        except superlib.core.Error as exc:
            require(str(exc)==expected,'unexpected refusing layer: '+str(exc));return {'exception':type(exc).__name__,'message':str(exc)}
        raise ValueError('expected production refusal')
    check=lambda:sessionlib.verify_completion(target,key,cfg)
    require(check()['result']=='VERIFIED-CONDITIONAL-SESSION','genuine complete clone accepted')
    name='stage-'+sha(b'four-file:ROOT-ELIGIBLE')+'.json';genuine=(data/name).read_bytes()
    (data/name).write_bytes((SIGNED/'control-altered-receipt.json').read_bytes());receipt_pre=snapshot()
    tamper=refusal(check,'stage receipt substitution');eq(snapshot(),receipt_pre,'no receipt substitution repair or state mutations on refusal')
    (data/name).write_bytes(genuine);require(check()['result']=='VERIFIED-CONDITIONAL-SESSION','genuine receipt accepted again')
    budget=target/'BUDGET.json';good_budget=budget.read_bytes();budget.write_bytes((SIGNED/'control-rollback-budget.json').read_bytes());rollback_pre=snapshot();archive=SIGNED/'paused-backup.zip'
    check_restore=lambda:sessionlib.restore(target,key,cfg,archive)
    rollback=refusal(check_restore,'backup/budget rollback or substitution');post=snapshot();eq(post,rollback_pre,'no file, empty directory, installed state or budget delta after rollback refusal')
    require(all(not (target/n).exists() for n in ('RESTORE.json','restore.tmp','previous-data')),'three recovery artifacts absent')
    budget.write_bytes(good_budget);restored=check_restore();require(restored['result']=='RESTORED-EXPLICITLY' and budget.read_bytes()==good_budget,'positive restore succeeds with byte-identical budget')
    with zipfile.ZipFile(archive) as backup:
        names=set(backup.namelist())-{'BACKUP.json'};require(set(p.relative_to(data).as_posix() for p in data.rglob('*') if p.is_file())==names,'positive restored member set')
        for n in names:require((data/n).read_bytes()==backup.read(n),'positive restoration of exact member '+n)
    require((data/'STATE.json').read_bytes()==(SIGNED/'state-at-backup.json').read_bytes(),'positive exact paused state')
    return {'production_function_source_sha256':digest(Path(sessionlib.__file__)),'genuine_completion_passed_before_and_after_tamper':True,'fresh_restaging':'the original config, first-completion signed state, nine raw receipts and budgets; original frozen fixture and fresh programs at the original namespace paths','altered_receipt':tamper,'rollback':rollback,'rollback_before_tree_sha256':sha(wire(rollback_pre)),'rollback_after_tree_sha256':sha(wire(post)),'data_files_in_independent_control':len([k for k in post if k.startswith('data/')]),'absent_markers':['RESTORE.json','restore.tmp','previous-data'],'genuine_budget_reinstated':True,'positive_restore':restored['result'],'all_paused_members_recovered_byte_exactly':len(names)}


def main():
    global EXP,PINS
    require(os.geteuid()!=0 and os.readlink('/proc/self/ns/net')!=os.environ['PE_AUDIT_PARENT_NET'] and not Path('/proc/net/route').read_text().splitlines()[1:],'independent isolation')
    require(digest(H/'freeze/EXPECTED.json')=='3721480d098390ea1d79ca5962d3bd8768fb3f07c90e89a3953d267393f37a97','frozen expected contract identity')
    require(digest(H/'freeze/INPUTS.json')=='59a1a12ce757b7e72056361c642308318e9f85d4e096a6522ae700dfc7d63305','frozen input identity')
    EXP=read(H/'freeze/EXPECTED.json');PINS=read(H/'freeze/INPUTS.json');key=Path('/review-key').read_bytes();require(len(key)==32,'session key length')
    binaries,build=build_audit();dump('source-build-audit.json',build)
    manifest,trust,blobs,fixture=fixture_audit();dump('fixture-audit.json',fixture)
    guard=guard_audit(binaries);dump('guard-audit.json',guard)
    cfg=signature((SIGNED/'config.json').read_bytes(),key);deployment=config_audit(cfg,binaries);dump('configuration-audit.json',deployment)
    first=signature((SIGNED/'state-before-restore.json').read_bytes(),key);second=signature((SIGNED/'state-final.json').read_bytes(),key)
    stages={phase:stage_set(phase,state,cfg,key,manifest,trust,blobs,fixture) for phase,state in [('first-completion',first),('final-completion',second)]}
    dump('verified-raw-stage-receipts.json',stages)
    budget,controls=backup_and_control_bytes(cfg,key,first);dump('backup-and-budgets.json',budget)
    extra=live_redrive(cfg,key);controls['independent_production_redrive']=extra;dump('controls-audit.json',controls)
    observed=read(CASE/'verified-receipts.json');eq(observed['events'],EXP['events'],'observed original seven-event chain')
    require(observed['ephemeral_key_sha256']==sha(key) and observed['config_sha256']==sha(wire(cfg)) and observed['config_envelope_sha256']==digest(SIGNED/'config.json'),'observations point to same session and key')
    for phase,marker in [('first-completion','first_completion_receipts'),('final-completion','final_receipts')]:
        require(set(observed[marker])==set(stages[phase]),'captured raw receipt set')
        for label,row in stages[phase].items():
            require(observed[marker][label]['sha256']==row['raw_sha256'] and observed[marker][label]['result_sha256']==row['result_sha256'],'independent vs original per-stage identity')
    event={'verdict':'PASS','fixture_ed25519_objects':len(fixture['messages']),'authenticated_raw_stage_receipts':{p:len(s) for p,s in stages.items()},'config_sha256':sha(wire(cfg)),'configuration_envelope':identity((SIGNED/'config.json').read_bytes()),'first_state':identity((SIGNED/'state-before-restore.json').read_bytes()),'second_state':identity((SIGNED/'state-final.json').read_bytes()),'session_key_fingerprint_sha256':sha(key),'native_programs_verified':len(binaries),'signed_budget':budget['signed_budget_after'],'paused_state':budget['paused_state_restored'],'events':observed['events'],'scope_flags':EXP['scope_flags'],'full_stream_processed':False,'restaged_production_controls':[extra['altered_receipt']['message'],extra['rollback']['message']]}
    dump('verification.json',event);print(json.dumps(event,indent=2))


if __name__=='__main__':
    main()
