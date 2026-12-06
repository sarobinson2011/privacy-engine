#!/usr/bin/env python3
"""Reconstruct the frozen synthetic fixture from source without carrying a project binary.

Usage: python3 -B regenerate_fixture.py PARTIAL_SOURCE PUBLIC_DOWNLOADS LOG_DIRECTORY

In a temporary copy, the historical worker's one digest-only read receives the
digest from the sealed runtime manifest. The unmodified generator has separately
been checked with a fresh source build of that worker. The reconstructed runtime
and its subsequent source build use the original project file in PARTIAL_SOURCE.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

RUNTIME = '018f5eb1ade7c2ad17ccff16a4ea54fd4009d32bf38f20211e013be888c92fc0'
CONSTRUCT = '01954d064bd7efe36bfae716943768fed557149e7e7eec4f29535527578534b7'
DEPENDENCIES = '54d449d107efc3582cbbb2201a31467f6bcc8ee812cb2d9f544616bd813cbdb1'
WORKER = 'kit/kernel/link_recovery/worker'
FIXTURE = 'kit/fixtures/CONDITIONAL-NATIVE/'
PYTHON = 'cpython-3.12.14+20260814-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz'
ARCHIVES = {
    PYTHON: '5acfa3e9ba26b51ae161c83aff278da915b590d22373a424b2ba55b8afe91fcc',
    'cryptography-50.0.1-cp311-abi3-manylinux_2_34_x86_64.whl': '51afcfceb15597cf2635068e4ac9a56b2abde622edde17f37d85fd7b5306497a',
    'cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl': '3e17ed538242334bf70832644a32a7aae3d83b57567f9fd60a26257e992b79ba',
    'pycparser-2.23-py3-none-any.whl': 'e5c6e8d3fbad53479cab09ac03729e0a9faf2bee3db8208a550daf5af81a5934',
}
PROGRAMS = {
    WORKER, 'kit/kernel/link_stream/native', 'kit/kernel/crypto_backend/bin/pe-rfc8032-stream',
    'kit/kernel/retained4V/native/emitter_service', 'kit/kernel/retained4V/native/validator_service',
}

def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()

def checked(path, expected):
    if path.is_symlink() or not path.is_file() or sha(path) != expected:
        raise ValueError(f'input digest differs: {path}')
    return path

def staged_source(runtime, payload_pins, new_kit):
    payload = runtime/'payload'
    if any((payload/name).exists() or (payload/name).is_symlink() for name in PROGRAMS):
        raise ValueError('source projection already contains a selected project executable')
    for name, pin in payload_pins.items():
        if (name != 'kit/fixture.py' and not name.startswith('kit/kernel/')) or name in PROGRAMS:
            continue
        source = checked(payload/name, pin['sha256'])
        dest = new_kit/Path(name).relative_to('kit')
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    source = checked(new_kit/'kernel/fixtures/construct.py', CONSTRUCT)
    old = b"n:sha((ROOT/n).read_bytes()) for n in ('ledger_kernel/construct.py',"
    worker_digest = payload_pins[WORKER]['sha256']
    if worker_digest != 'e4f21b6e29583e3280de27631fd9813d2e2546faf7be710d29836942e126984e':
        raise ValueError('unexpected historical worker digest')
    new = ("n:('" + worker_digest + "' if n=='link_recovery/worker' else sha((ROOT/n).read_bytes())) for n in ('ledger_kernel/construct.py',").encode('ascii')
    raw = source.read_bytes()
    if raw.count(old) != 1:
        raise ValueError('expected one digest-only worker use in the frozen constructor')
    source.write_bytes(raw.replace(old, new))
    return {'original_constructor_sha256': CONSTRUCT, 'scratch_constructor_sha256': sha(source),
            'historical_worker_sha256_from_sealed_manifest': worker_digest}

def verify_and_install(generated, runtime, rows):
    expected = {name.removeprefix(FIXTURE):pin for name,pin in rows.items() if name.startswith(FIXTURE)}
    files = {p.relative_to(generated).as_posix():p for p in generated.rglob('*') if p.is_file()}
    if len(expected) != 89 or set(files) != set(expected):
        raise ValueError('generated names differ from the sealed 89-file fixture')
    targets = {}
    for name, path in files.items():
        pin = expected[name]
        checked(path, pin['sha256'])
        if path.stat().st_size != pin['bytes'] or format(path.stat().st_mode & 0o777, '04o') != pin['mode']:
            raise ValueError('generated fixture size or mode differs: ' + name)
        dest = runtime/'payload'/FIXTURE/name
        if dest.exists() or dest.is_symlink():
            checked(dest, pin['sha256'])
            if format(dest.stat().st_mode & 0o777, '04o') != pin['mode']:
                raise ValueError('existing fixture mode differs: ' + name)
        else:
            targets[name] = dest
    for name, dest in targets.items():
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
            temporary = Path(tmp.name)
        try:
            shutil.copyfile(files[name], temporary)
            temporary.chmod(int(expected[name]['mode'],8))
            temporary.replace(dest)
        finally:
            temporary.unlink(missing_ok=True)
    return {name:pin for name,pin in sorted(expected.items())}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('partial','archives','logs'):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    runtime = args.partial.resolve()/'runtime'
    archives, logs = args.archives.resolve(), args.logs.resolve()
    logs.mkdir(parents=True,exist_ok=True)
    rows=json.loads(checked(runtime/'RUNTIME-MANIFEST.json',RUNTIME).read_bytes())['files']
    requirement=checked(runtime/'review-wheels.txt',DEPENDENCIES)
    for name,digest in ARCHIVES.items():
        checked(archives/name,digest)
    history=[]
    def run(name, argv):
        values=list(map(str,argv))
        # The generator historically emits 0644 inputs. Only this child in the
        # private 0700 temporary directory receives the historical creation mask.
        child_mask = 0o022 if name == 'construct' else -1
        result=subprocess.run(values,capture_output=True,check=False,umask=child_mask)
        (logs/('fixture-'+name+'.stdout')).write_bytes(result.stdout)
        (logs/('fixture-'+name+'.stderr')).write_bytes(result.stderr)
        history.append({'stage':name,'argv':values,'exit':result.returncode,
                        'child_umask':'0022' if child_mask==0o022 else 'inherited',
                        'stdout_sha256':hashlib.sha256(result.stdout).hexdigest(),
                        'stderr_sha256':hashlib.sha256(result.stderr).hexdigest()})
        (logs/'fixture-commands.json').write_text(json.dumps(history,indent=2)+'\n')
        if result.returncode:
            raise RuntimeError(f'fixture {name} exited {result.returncode}: {result.stderr[-1200:].decode(errors="replace")}')
    with tempfile.TemporaryDirectory(prefix='pe-fixture-from-inputs-') as td:
        scratch=Path(td)
        kit,py,venv,out=(scratch/n for n in ('kit','python','venv','output'))
        for d in (kit,py,venv,out):
            d.mkdir()
        mutation=staged_source(runtime,rows,kit)
        run('stage-python',['tar','--no-same-owner','-xzf',archives/PYTHON,'--strip-components=1','-C',py])
        sandbox=['unshare','--user','--map-current-user','--net','--','bwrap','--die-with-parent',
                 '--unshare-pid','--unshare-ipc','--unshare-uts','--clearenv']
        for name in ('/usr','/lib','/lib64','/bin','/sbin'):
            if Path(name).is_dir():sandbox.extend(['--ro-bind',name,name])
        if Path('/etc/ld.so.cache').is_file():
            sandbox.extend(['--ro-bind','/etc/ld.so.cache','/etc/ld.so.cache'])
        sandbox+=['--ro-bind',py,'/py','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/work',
                  '--dir','/work/home','--setenv','HOME','/work/home','--setenv','PATH','/usr/bin:/bin',
                  '--setenv','LANG','C','--setenv','LC_ALL','C','--chdir','/work']
        run('venv',sandbox+['--bind',venv,'/v','--','/py/bin/python3.12','-I','-B','-m','venv','/v/env'])
        wheels=[]
        for name in ARCHIVES:
            if name!=PYTHON:
                wheels+=['--ro-bind',archives/name,'/wheels/'+name]
        run('install',sandbox+['--bind',venv,'/v','--ro-bind',requirement,'/requirements.txt']+wheels+
              ['--','/v/env/bin/python','-I','-B','-m','pip','--isolated','install','--no-index','--no-cache-dir',
               '--disable-pip-version-check','--no-compile','--require-hashes','--only-binary=:all:',
               '--find-links=/wheels','-r','/requirements.txt'])
        run('construct',sandbox+['--ro-bind',venv,'/v','--ro-bind',kit,'/kit','--bind',out,'/out','--',
              '/v/env/bin/python','-I','-B','/kit/fixture.py','/out/fixture'])
        actual=verify_and_install(out/'fixture',runtime,rows)
    report={'fixture_files':len(actual),'fixture_bytes':sum(p['bytes'] for p in actual.values()),
            'basis':'All outputs checked against original manifest. Worker contributes its recorded digest in temporary constructor.',
            'source_original_preserved':sha(runtime/'payload/kit/kernel/fixtures/construct.py')==CONSTRUCT,
            'ordinary_inputs':ARCHIVES,'mutation':mutation,'generated':actual}
    (logs/'fixture-generation.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(f"Verified and installed {report['fixture_files']} fixture files, {report['fixture_bytes']} bytes.")

if __name__=='__main__':
    main()
