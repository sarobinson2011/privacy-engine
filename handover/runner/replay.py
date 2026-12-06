#!/usr/bin/env python3
"""Compile the five programs in clean namespaces, then run one isolated 4AA case."""
import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CANONICAL_RUST = '/workspace/scratch/4fa8f7981583/Engineering-288-checkpoint-4G/crypto_backend'
SOURCE_SHA = 'd793e58c4565f88a8f673c18e5d41ed90e7c700d0ae2b4147f6502c3837e2321'
MANIFEST_SHA = '7b8dcdb29b9790e60e4813b3e304339901a99615c891e232bd003c8541b15c1c'
FREEZE_SHA = {'INPUTS.json':'59a1a12ce757b7e72056361c642308318e9f85d4e096a6522ae700dfc7d63305',
              'EXPECTED.json':'3721480d098390ea1d79ca5962d3bd8768fb3f07c90e89a3953d267393f37a97'}


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def invoke(argv, evidence, name):
    start = time.monotonic()
    argv = list(map(str, argv))
    entry = {'argv':argv,'shell':shlex.join(argv)}
    save(evidence/(name + '.command.json'),entry)
    with (evidence/(name+'.out')).open('wb') as out, (evidence/(name+'.err')).open('wb') as err:
        completed = subprocess.run(argv, stdout=out, stderr=err, timeout=600)
    entry.update(exit=completed.returncode, elapsed_seconds=time.monotonic()-start,
                 stdout_sha256=digest(evidence/(name+'.out')),stderr_sha256=digest(evidence/(name+'.err')))
    save(evidence/(name+'.command.json'),entry)
    if completed.returncode:
        raise RuntimeError(f'{name} exited {completed.returncode}. See {evidence}/{name}.err')
    return entry


def sandbox(tools):
    # Only base userland and pinned external runtimes are visible at this point.
    ubuntu = tools/'ubuntu'
    return ['unshare','--user','--map-current-user','--net','--','bwrap','--die-with-parent',
            '--unshare-pid','--unshare-ipc','--unshare-uts','--clearenv',
            '--ro-bind',ubuntu/'usr','/usr','--ro-bind',ubuntu/'etc','/etc',
            '--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64',
            '--symlink','usr/bin','/bin','--symlink','usr/sbin','/sbin',
            '--ro-bind',tools/'python','/py','--proc','/proc','--dev','/dev',
            '--tmpfs','/tmp','--tmpfs','/work','--dir','/work/home',
            '--setenv','HOME','/work/home','--setenv','PATH','/usr/bin:/bin',
            '--setenv','LC_ALL','C','--setenv','LANG','C','--setenv','TMPDIR','/tmp',
            '--ro-bind',HERE/'inside.py','/review/inside.py',
            '--setenv','PE_PARENT_NET',os.readlink('/proc/self/ns/net'),
            '--chdir','/work']


def sources(archive, manifest_path, dest):
    if digest(archive)!=SOURCE_SHA or digest(manifest_path)!=MANIFEST_SHA:
        raise ValueError('project input digest differs from the transfer pin')
    manifest=json.loads(manifest_path.read_bytes())
    rows=manifest['source_files']
    if len(rows)!=1768 or manifest['archive_sha256']!=SOURCE_SHA:
        raise ValueError('unexpected source projection manifest')
    with tarfile.open(archive,'r:xz') as tar:
        entries=tar.getmembers()
        if {m.name for m in entries}!=set(rows) or len(entries)!=len(rows):
            raise ValueError('source archive membership')
        for m in entries:
            name=Path(m.name)
            if name.is_absolute() or '..' in name.parts or not m.isfile():
                raise ValueError('unexpected source archive member: '+m.name)
            row=rows[m.name];data=tar.extractfile(m).read()
            if (len(data),hashlib.sha256(data).hexdigest(),format(m.mode,'04o'))!=(row['bytes'],row['sha256'],row['mode']) or data.startswith(b'\x7fELF'):
                raise ValueError('source identity failed: '+m.name)
            path=dest/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(data);path.chmod(m.mode)
    return manifest


def build(tools, source, work, output, manifest):
    runtime=source/'runtime'
    native=runtime/'payload/kit/kernel'
    pins=json.loads((HERE/'INPUTS.json').read_bytes())
    programs={k.removeprefix('payload/'):v for k,v in manifest['withheld_project_programs'].items()}
    output_binaries=output/'binaries'
    logs=output/'logs'
    observations={}
    for n, p in sorted(pins['cpp']['binaries'].items()):
        src=runtime/'payload'/p['source']
        # A fresh namespace receives only this compilation unit and its quoted include.
        needed=[(src,'/src/'+p['source'])]
        if n.endswith('worker'):
            rel='kit/kernel/link_stream/native.cpp'
            needed.append((runtime/'payload'/rel,'/src/'+rel))
        elif n.endswith('validator_service'):
            rel='kit/kernel/retained4V/retained/link_stream/native.cpp'
            needed.append((runtime/'payload'/rel,'/src/'+rel))
        component=logs/n.split('/')[-1]
        component.mkdir()
        stage=work/('cpp-'+n.split('/')[-1]);stage.mkdir()
        command=sandbox(tools)
        for path,virt in needed:
            command += ['--ro-bind',path,virt]
        command += ['--bind',stage,'/output','--','/py/bin/python3.12','-I','-B',
                    '/review/inside.py','cpp','/src/'+p['source'],'/output/'+n.rsplit('/',1)[-1]]
        invoke(command,component,'compile')
        output_file=output_binaries/n;output_file.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(stage/n.rsplit('/',1)[-1],output_file)
        shutil.copyfile(stage/'preflight.json',component/'preflight.json')
        observations[n]={'sha256':digest(output_file),'bytes':output_file.stat().st_size,
                         'reference':programs[n],'source':p['source'],'source_sha256':digest(src)}
        print(n,observations[n]['sha256'],flush=True)

    crate=work/'crate';crate.mkdir()
    for part in ('Cargo.toml','Cargo.lock','.cargo','src','build.py'):
        original=native/'crypto_backend'/part
        if original.is_dir():shutil.copytree(original,crate/part)
        else:shutil.copy2(original,crate/part)
    shutil.copytree(source/'vendor',crate/'vendor')
    hist=json.loads((native/'crypto_backend/BUILD-MANIFEST.json').read_bytes())
    vendor_hashes={str(p.relative_to(crate)):digest(p) for p in (crate/'vendor').rglob('*') if p.is_file()}
    if vendor_hashes!=hist['vendor_file_hashes'] or len(vendor_hashes)!=1422:
        raise ValueError('vendored source identities')
    stage=work/'rust-output';stage.mkdir()
    component=logs/'pe-rfc8032-stream';component.mkdir()
    command=sandbox(tools)+['--ro-bind',tools/'rust','/toolchain','--bind',crate,CANONICAL_RUST,
            '--bind',stage,'/output','--setenv','PATH','/toolchain/bin:/usr/bin:/bin',
            '--chdir',CANONICAL_RUST,'--','/py/bin/python3.12','-I','-B','/review/inside.py','rust']
    invoke(command,component,'compile')
    n='kit/kernel/crypto_backend/bin/pe-rfc8032-stream'
    output_file=output_binaries/n;output_file.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(crate/'bin/pe-rfc8032-stream',output_file)
    if output_file.read_bytes()!=(stage/'target/release/pe-rfc8032-stream').read_bytes():
        raise ValueError('Rust build output and installed program differ')
    for part in ('preflight.json','build-manifest.json'):
        shutil.copy2(stage/part,component/part)
    shutil.copy2(crate/'FEATURES.txt',component/'FEATURES.txt')
    fresh=json.loads((component/'build-manifest.json').read_bytes())
    deltas={k:{'reference':hist.get(k),'built':fresh.get(k)} for k in hist.keys()|fresh.keys() if hist.get(k)!=fresh.get(k)}
    if (set(deltas)-{'platform','seconds'} or fresh['features_sha256']!=digest(crate/'FEATURES.txt')
            or fresh['binary_sha256']!=digest(output_file) or not fresh['offline']):
        raise ValueError('fresh Rust build receipt differs from the accepted source, feature or output pins')
    observations[n]={'sha256':digest(output_file),'bytes':output_file.stat().st_size,
                     'reference':programs[n],'vendor_files_verified':len(vendor_hashes),
                     'feature_sha256':digest(crate/'FEATURES.txt'),'manifest_differences':deltas}
    print(n,observations[n]['sha256'],flush=True)
    for name,row in observations.items():
        row['matches_reference']=(row['sha256'],row['bytes'])==(row['reference']['sha256'],row['reference']['bytes'])
        dst=runtime/'payload'/name
        if dst.exists():raise ValueError('unexpected pre-existing project program')
        dst.parent.mkdir(exist_ok=True,parents=True)
        shutil.copy2(output_binaries/name,dst);dst.chmod(0o755)
    save(output/'native-builds.json',observations)
    return observations


def run_case(tools, runtime, output, key_file):
    case=output/'case';case.mkdir()
    command=sandbox(tools)+['--ro-bind',runtime,'/work/kit-review','--ro-bind',tools/'wheels','/wheels',
            '--bind',case,'/out','--ro-bind',output/'native-builds.json','/review/native-builds.json',
            '--setenv','PIP_NO_INDEX','1','--setenv','PIP_DISABLE_PIP_VERSION_CHECK','1']
    if key_file is not None:
        # O_EXCL gives this one run a new reviewer-owned file. No prior key enters the case.
        key_fd=os.open(key_file,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(key_fd)
        command+=['--bind',key_file,'/review-test-key','--setenv','PE_RETURN_TEST_KEY','1']
    for name in ('observer.py','checks.py','observe_exec.py','EXPECTED.json','INPUTS.json'):
        command+=['--ro-bind',HERE/name,'/review/'+name]
    command+=['--','/py/bin/python3.12','-I','-B','/review/inside.py','case']
    invoke(command,output/'logs','case')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('project',type=Path,help='directory containing project-sources.tar.xz and project-inputs.json')
    p.add_argument('tools',type=Path,help='freshly provisioned ubuntu, rust, python and wheels directories')
    p.add_argument('output',type=Path,help='new results directory')
    p.add_argument('--test-key-file', type=Path, metavar='NEW_PRIVATE_FILE',
                   help='receive this run’s disposable synthetic key in a new mode-0600 file outside the evidence')
    args=p.parse_args()
    tools=args.tools.resolve()
    output=args.output.resolve()
    key_file=args.test_key_file.resolve() if args.test_key_file else None
    if key_file is not None and (key_file.is_relative_to(output) or key_file.exists() or not key_file.parent.is_dir()):
        raise SystemExit('choose a new private key file in an existing directory outside the evidence')
    if output.exists():
        raise SystemExit('choose a new output directory')
    for name,h in FREEZE_SHA.items():
        if digest(HERE/name)!=h:raise ValueError('Anchor freeze differs: '+name)
    output.mkdir(parents=True,mode=0o700)
    (output/'logs').mkdir()
    with tempfile.TemporaryDirectory(prefix='pe-source-run-') as td:
        work=Path(td);src=work/'source'
        manifest=sources(args.project/'project-sources.tar.xz',args.project/'project-inputs.json',src)
        save(output/'input-receipt.json',{'archive_sha256':SOURCE_SHA,'manifest_sha256':MANIFEST_SHA,
             'verified_source_files':len(manifest['source_files']),'project_elf_inputs':0,
             'historical_programs_omitted':manifest['withheld_project_programs'],
             'runtime_revision':manifest['runtime_commit'],'vendor_revision':manifest['candidate2_commit']})
        binaries=build(tools,src,work,output,manifest)
        run_case(tools,src/'runtime',output,key_file)
        if not all(r['matches_reference'] for r in binaries.values()):
            raise RuntimeError('at least one built binary differs from primary target')
    print('PASS: five source builds, authenticated double completion and two rejected controls')


if __name__=='__main__':
    main()
