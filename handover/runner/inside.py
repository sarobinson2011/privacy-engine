"""Run inside a fresh namespace. Inputs are mounted by the outer replay."""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def save(path,data):
    path.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')


def identity(binary):
    executable=Path(shutil.which(binary)).resolve(strict=True)
    version=subprocess.check_output([str(executable),'--version'],text=True).splitlines()[0]
    return {'path':str(executable),'sha256':sha(executable),'version':version}


def preflight(out):
    routes=Path('/proc/net/route').read_text().splitlines()[1:]
    interfaces=[x.split(':')[0].strip() for x in Path('/proc/net/dev').read_text().splitlines()[2:]]
    ns={k:os.readlink('/proc/self/ns/'+k) for k in ('mnt','net','pid','user')}
    if os.environ['PE_PARENT_NET']==ns['net'] or routes or interfaces!=['lo']:
        raise ValueError('fresh network namespace required')
    if os.geteuid()==0 or list(Path.home().iterdir()) or list(out.iterdir()):
        raise ValueError('empty user home and output required')
    if not __debug__ or platform.python_implementation()!='CPython' or sys.version_info[:3]!=(3,12,14):
        raise ValueError('CPython 3.12.14 with assertions required')
    return {'namespaces':ns,'parent_network':os.environ['PE_PARENT_NET'],'interfaces':interfaces,'routes':routes,
            'kernel':platform.release(),'arch':platform.machine(),'uid':os.geteuid(),
            'empty_home':True,'empty_output':True,'python':sys.version,'python_sha256':sha(sys.executable),
            'mounts':[l.split()[4] for l in Path('/proc/self/mountinfo').read_text().splitlines()],
            'compiler':identity('x86_64-linux-gnu-gcc-13'),'linker':identity('ld'),'libc':identity('ldd')}


def compile_native(mode):
    out=Path('/output')
    report=preflight(out)
    assert report['compiler']['sha256']=='6117c52522997d2aaccb2b52b3c6bf42c0a6c5edb1d718431fed6b2fc5fec234'
    assert report['linker']['sha256']=='5b674ea1d7017c2929f3c52c43487478bb240ecdd7197a25cce3813a70329a5c'
    if mode=='cpp':
        compiler=identity('x86_64-linux-gnu-g++-13')
        report['cxx']=compiler
        argv=[compiler['path'],'-O3','-std=c++17','-Wno-deprecated-declarations',sys.argv[2],'-lcrypto','-o',sys.argv[3]]
        files=sorted(p for p in Path('/src').rglob('*') if p.is_file())
        assert files and all(p.suffix=='.cpp' for p in files)
        report['visible_project_files']={str(p):sha(p) for p in files}
    else:
        assert not Path('target').exists() and not Path('bin').exists()
        assert not Path('BUILD-MANIFEST.json').exists() and not Path('FEATURES.txt').exists()
        report['rustc']=identity('rustc'); report['cargo']=identity('cargo')
        report['cargo_home_initially_absent']=not Path('/output/cargo-offline').exists()
        report['canonical_source_path']=str(Path.cwd())
        argv=[sys.executable,'-I','-B','build.py','--toolchain','/toolchain',
              '--target-dir','/output/target','--receipt','/output/build-manifest.json']
    report['argv']=argv
    save(out/'preflight.json',report)
    subprocess.run(argv,check=True)


def case():
    output=Path('/out')
    repo=Path('/work/kit-review')
    save(output/'runtime-environment.json',preflight(output))
    def run(name,argv,*,expected_exit=0):
        p=subprocess.run(argv,cwd=repo,capture_output=True,timeout=160)
        (output/(name+'.out')).write_bytes(p.stdout)
        (output/(name+'.err')).write_bytes(p.stderr)
        save(output/(name+'.json'),{'argv':list(map(str,argv)),'exit':p.returncode,
             'stdout_sha256':hashlib.sha256(p.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(p.stderr).hexdigest()})
        if p.returncode!=expected_exit:
            raise RuntimeError(f'{name} exited {p.returncode}: '+p.stderr.decode(errors='replace')[-1500:])
        return p

    python='/work/venv/bin/python'
    run('create-venv',[sys.executable,'-I','-B','-m','venv','/work/venv'])
    wheels={p.name:sha(p) for p in Path('/wheels').iterdir()}
    pins=json.loads(Path('/review/INPUTS.json').read_bytes())['reference_python_wheels']
    assert wheels=={r['filename']:r['sha256'] for r in pins}
    run('install',[python,'-I','-B','-m','pip','--isolated','install','--disable-pip-version-check',
        '--no-index','--no-cache-dir','--no-compile','--find-links=/wheels','--only-binary=:all:',
        '--require-hashes','--report','/out/pip-report.json','-r','review-wheels.txt'])
    report=json.loads((output/'pip-report.json').read_bytes())['install']
    assert {(r['metadata']['name'],r['metadata']['version'],r['download_info']['archive_info']['hashes']['sha256']) for r in report}=={(r['distribution'],r['version'],r['sha256']) for r in pins}
    assert all(r['download_info']['url'].startswith('file:///wheels/') for r in report)
    run('pip-check',[python,'-I','-B','-m','pip','--isolated','check'])
    run('unchanged-guard',[python,'-I','-B','review_example.py','--verify'])
    purelib=Path(subprocess.check_output([python,'-I','-B','-c','import sysconfig;print(sysconfig.get_path("purelib"))'],text=True).strip())
    (purelib/'pe_repro_observer.pth').write_text(
        "import sys; sys.path.insert(0, '/review'); __import__('observe_exec').install(); "
        "sys.argv[0].rsplit('/',1)[-1] in ('review_example.py','fresh_check.py') and __import__('observer').start()\n")
    (output/'signed').mkdir()
    p=run('guarded-case',[python,'-I','-B','review_example.py','--private-example'])
    if p.stderr:raise ValueError('guarded case returned stderr')
    smoke=json.loads(p.stdout)
    verification=json.loads((output/'verified-receipts.json').read_bytes())
    controls=json.loads((output/'negative-controls.json').read_bytes())
    assert verification['events']==json.loads(Path('/review/EXPECTED.json').read_bytes())['events']
    assert len(verification['first_completion_receipts'])==len(verification['final_receipts'])==9
    assert verification['restore']['byte_equal'] and all(c['rejected'] for c in controls.values())
    assert smoke['result']=='PASS-FRESH-EXTRACTION-SESSION-RECOVERY' and smoke['restored_budget_unchanged'] is True
    assert smoke['full_stream_processed'] is smoke['actual_admission'] is False
    logs=[json.loads(l) for l in (output/'native-launches.jsonl').read_text().splitlines()]
    observations=json.loads(Path('/review/native-builds.json').read_bytes())
    paths={r['program'] for r in logs}
    scoped={'kit/kernel/crypto_backend/bin/pe-rfc8032-stream','kit/kernel/retained4V/native/emitter_service',
            'kit/kernel/retained4V/native/validator_service'}
    assert scoped<=paths<=observations.keys()
    assert all(r['sha256']==observations[r['program']]['sha256'] for r in logs)
    save(output/'result.json',{'result':verification['result'],'confirmed_labels':sorted(verification['final_receipts']),
        'authenticated_count_at_each_completion':[9,9],'restore':verification['restore'],'controls':controls,
        'child_processes_started':{n:sum(r['program']==n for r in logs) for n in sorted(paths)},
        'scope_flags':verification['scope_flags'],'fixed_fixture_signatures':verification['fixed_fixture_message_checks']})


if __name__=='__main__':
    if sys.argv[1]=='case':case()
    else:compile_native(sys.argv[1])
