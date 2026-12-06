"""Reacquire public inputs, restore the exact project source archive and reseal the original handover."""
import argparse
import concurrent.futures
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request

from canonical import HANDOVER_SHA, SOURCE_SHA, sha
from transport import acquire
from factual_inputs import generate
from notice_headers import header
from release_metadata import fetch_record

HERE = Path(__file__).resolve().parent
AN = HERE.parent / 'anchor'
VENDOR = 'runtime/payload/kit/kernel/crypto_backend'
MANIFEST_HASH = '7b8dcdb29b9790e60e4813b3e304339901a99615c891e232bd003c8541b15c1c'


def file_hash(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n')


def safe_path(root, name):
    sub = Path(name)
    if not name or sub.is_absolute() or '..' in sub.parts or sub.as_posix() != name:
        raise ValueError('invalid relative name: ' + name)
    return root / sub


def write_new(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as handle:
        handle.write(data)
    path.chmod(mode)


def clean_environment(home):
    env = {k:v for k,v in os.environ.items() if k.lower() in {
        'http_proxy','https_proxy','no_proxy','all_proxy','ssl_cert_dir','ssl_cert_file','curl_ca_bundle','requests_ca_bundle'}}
    env.update({'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':str(home),'LC_ALL':'C','LANG':'C',
                'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_ASKPASS':'/bin/false'})
    return env


def fetch_file(url, target, maximum=None):
    request = urllib.request.Request(url, headers={'User-Agent':'Privacy-Engine-private-transfer/1'})
    count = 0
    with urllib.request.urlopen(request, timeout=70) as incoming, target.open('wb') as f:
        while block := incoming.read(1024*1024):
            count += len(block)
            if maximum is not None and count > maximum:
                raise ValueError('download exceeds its size limit')
            f.write(block)
        return count


def put_source(root, manifest, names, data):
    digest = sha(data)
    for n in names:
        row = manifest[n]
        if row['bytes'] != len(data) or row['sha256'] != digest or data.startswith(b'\x7fELF'):
            raise ValueError('source identity changed: ' + n)
        write_new(safe_path(root,n),data,int(row['mode'],8))


def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def git_tree(files):
    tree = {}
    for row in files:
        parts = Path(row['path']).parts
        node = tree
        for name in parts[:-1]:
            node = node.setdefault(name,{})
        node[parts[-1]] = (row['mode'],row['git_blob'])
    def tree_id(node):
        chunks = {}
        for name, value in node.items():
            folder = isinstance(value,dict)
            mode, obj = ('40000',tree_id(value)) if folder else value
            key = (name + ('/' if folder else '')).encode()
            chunks[key] = mode.encode() + b' ' + name.encode() + b'\0' + bytes.fromhex(obj)
        data = b''.join(chunks[k] for k in sorted(chunks))
        return hashlib.sha1(b'tree '+str(len(data)).encode()+b'\0'+data).hexdigest()
    return tree_id(tree)


def public_group(group, root, manifest, temp, env):
    repository = group['repository'].removesuffix('.git').rstrip('/')
    owner, repo = urllib.parse.urlsplit(repository).path.strip('/').split('/')
    commit = group['commit']
    pending = {x['path']:x for x in group['files']}
    if len(pending) != len(group['files']):
        raise ValueError('duplicate public path')
    complete = group['complete']
    all_names = set()
    def consume(name, data, mode):
        if name in all_names:
            raise ValueError('duplicate public member: '+name)
        all_names.add(name)
        if name in pending:
            row = pending[name]
            if row['mode'] != mode or row['git_blob'] != git_blob(data) or row['sha256'] != sha(data):
                raise ValueError('unverified public Git file: '+name)
            put_source(root, manifest, row['targets'], data)
    url = f'https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}'
    errors = []
    compressed = temp/(repo + '.tar.gz')
    # A GitHub source archive can be repacked. The commit, Git blobs and source SHA-256s are the invariants.
    try:
        size = fetch_file(url, compressed, 160*1024*1024)
        archive_hash = file_hash(compressed)
    except (OSError,ValueError) as error:
        errors.append(str(error))
    if not errors:
        with tarfile.open(compressed,'r|gz') as tg:
            prefix = repo + '-' + commit + '/'
            for item in tg:
                if item.isdir():
                    continue
                if not item.name.startswith(prefix):
                    raise ValueError('unexpected public archive prefix')
                name = item.name[len(prefix):]
                if complete or name in pending:
                    if not item.isfile():
                        raise ValueError('unexpected selected Git member type: '+name)
                    mode = '100755' if item.mode & 0o111 else '100644'
                    consume(name,tg.extractfile(item).read(),mode)
        route = {'url':url,'source':'anonymous GitHub source archive','bytes':size,'transport_sha256':archive_hash}
    else:
        # Anonymous Git is a second transport for exactly the same commit and paths.
        git_dir = temp / (repo + '.git')
        cmd = ['git','-c','credential.helper=','-c','core.hooksPath=/dev/null']
        subprocess.run([*cmd,'init','--bare','--quiet',str(git_dir)],env=env,check=True)
        git = [*cmd,'--git-dir',str(git_dir)]
        subprocess.run([*git,'fetch','--quiet','--no-tags','--depth=1',repository+'.git',commit],env=env,check=True,timeout=240)
        actual = subprocess.check_output([*git,'rev-parse','FETCH_HEAD'],env=env,text=True).strip()
        if actual != commit:
            raise ValueError('public Git commit changed')
        listing = subprocess.check_output([*git,'ls-tree','-rz',commit],env=env).split(b'\0')
        for raw in filter(None,listing):
            meta, path = raw.split(b'\t',1)
            mode, kind, blob = meta.decode().split()
            name = path.decode()
            if complete or name in pending:
                if kind != 'blob':
                    raise ValueError('unexpected selected Git object')
                data = subprocess.check_output([*git,'cat-file','blob',blob],env=env)
                consume(name,data,mode)
        route = {'url':repository+'.git','source':'anonymous shallow Git fetch','archive_errors':errors}
    if all_names != set(pending):
        raise ValueError('missing or unexpected public files')
    if complete and git_tree(group['files']) != group['tree']:
        raise ValueError('public Git tree changed')
    route.update({'commit':commit,'selected_public_files':len(pending),'project_paths':sum(len(r['targets']) for r in pending.values()),
                  'verified_files':[{k:r[k] for k in ('path','git_blob','sha256','mode','targets')} for r in group['files']]})
    return route


def executable_from_tar(archive, member, dest):
    with tarfile.open(archive) as tg:
        m = tg.getmember(member)
        if not m.isfile():
            raise ValueError('expected public program from tool archive')
        write_new(dest, tg.extractfile(m).read(), 0o755)


def make_vendor(root, manifest, cargo_archive, scratch, env, logs):
    prefix = cargo_archive.name.removesuffix('.tar.xz')
    cargo = scratch/'tool/cargo'
    executable_from_tar(cargo_archive,prefix+'/cargo/bin/cargo',cargo)
    crate, cargo_home = scratch/'crate', scratch/'cargo-home'
    crate.mkdir()
    cargo_home.mkdir()
    for name in ('Cargo.toml','Cargo.lock','src/main.rs'):
        write_new(crate/name,(root/VENDOR/name).read_bytes())
    cmd = [str(cargo),'vendor','--locked','vendor']
    vendor_env = dict(env,CARGO_HOME=str(cargo_home),RUSTC=str(scratch/'unused-rustc'),
                      CARGO_REGISTRIES_CRATES_IO_PROTOCOL='sparse', CARGO_NET_RETRY='3')
    with (logs/'cargo.stdout').open('wb') as outf, (logs/'cargo.stderr').open('wb') as errf:
        subprocess.run(cmd,env=vendor_env,cwd=crate,stdout=outf,stderr=errf,check=True,timeout=480)
    lock = tomllib.loads((crate/'Cargo.lock').read_text())
    expected = {p['name']+'-'+p['version']+'.crate':p for p in lock['package'] if 'source' in p}
    downloads = {p.name:p for p in (cargo_home/'registry/cache').rglob('*.crate')}
    configs = list((cargo_home/'registry/index').rglob('config.json'))
    if len(expected)!=36 or set(expected)!=set(downloads) or len(configs)!=1 or json.loads(configs[0].read_bytes())['dl']!='https://static.crates.io/crates':
        raise ValueError('Cargo registry or public package membership differs')
    packages = []
    for n, item in sorted(expected.items()):
        digest = file_hash(downloads[n])
        if digest != item['checksum']:
            raise ValueError('wrong Cargo archive: '+n)
        packages.append(dict(name=item['name'],version=item['version'],url='https://static.crates.io/crates/'+item['name']+'/'+n,
                             bytes=downloads[n].stat().st_size,sha256=digest))
    regenerated = {p.relative_to(crate).as_posix():p for p in (crate/'vendor').rglob('*') if p.is_file()}
    if {n for n in manifest if n.startswith('vendor/')} != set(regenerated) or len(regenerated)!=1422:
        raise ValueError('Cargo vendor membership differs')
    for n, p in regenerated.items():
        if p.is_symlink():
            raise ValueError('unexpected vendor symlink')
        put_source(root,manifest,[n],p.read_bytes())
    return {'command':cmd,'cargo_binary_sha256':file_hash(cargo),'cargo_home_initially_empty':True,
            'packages':packages,'package_count':len(packages),'verified_vendor_files':len(regenerated)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('handover','archives','logs'):
        parser.add_argument(key,type=Path)
    parser.add_argument('--ubuntu-release-dir',type=Path)
    a=parser.parse_args()
    handover, archives, logs = (p.resolve() for p in (a.handover,a.archives,a.logs))
    outer = handover.parent/'source-handover.zip'
    if outer.exists():
        raise FileExistsError(outer)
    for d in (handover,archives,logs):
        d.mkdir(mode=0o700,parents=True,exist_ok=False)
    report={'status':'started','public_git':{},'bootstrap_tools':{},'public_support':{}}
    try:
        recipe=json.loads((HERE/'recipe.json').read_bytes())
        records=recipe['public_support']
        if a.ubuntu_release_dir:
            names={r['external_sidecar_name'] for r in records.values() if 'external_sidecar_name' in r}
            if set(p.name for p in a.ubuntu_release_dir.iterdir())!=names:
                raise ValueError('Ubuntu release directory must contain exactly the two documented filenames')
        for n, digest in recipe['support'].items():
            origin=n.replace('runner/','freeze/',1) if n in ('runner/INPUTS.json','runner/EXPECTED.json') else n
            data=safe_path(HERE.parent/'handover',origin).read_bytes()
            if sha(data)!=digest:
                raise ValueError('historical support input changed: '+n)
            write_new(safe_path(handover,n),data)
        manifest_path=handover/'project/project-inputs.json'
        if file_hash(manifest_path)!=MANIFEST_HASH:
            raise ValueError('historical source manifest differs')
        manifest=json.loads(manifest_path.read_bytes())['source_files']
        with tempfile.TemporaryDirectory(prefix='pe-transfer-',dir=handover.parent) as tmp:
            scratch=Path(tmp); home=scratch/'home';home.mkdir();env=clean_environment(home)
            root=scratch/'material';root.mkdir()
            full_manifest=json.loads(manifest_path.read_bytes())
            ordinary=json.loads((handover/'public/public-inputs.json').read_bytes())['files']
            generated_records=generate(recipe,full_manifest,ordinary)
            if set(generated_records)!=set(recipe['derived_residuals']):
                raise ValueError('two factual derivations')
            private={}
            for n,digest in recipe['residual'].items():
                if n in generated_records:
                    data=generated_records[n]
                else:
                    data=safe_path(HERE.parent/'source',n).read_bytes()
                    if n in recipe['modified_source_notices']:
                        notice=header(n,recipe['modified_source_notices'][n])
                        if not data.startswith(notice):
                            raise ValueError('missing or changed provenance header: '+n)
                        data=data[len(notice):]
                    private[digest]=data
                put_source(root,manifest,[n],data)
            def public_record(item):
                n,row=item
                dest=safe_path(handover,n)
                outcome=fetch_record(n,row,dest,logs,a.ubuntu_release_dir)
                return n,outcome
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                for n,outcome in pool.map(public_record,records.items()):
                    report['public_support'][n]=outcome
            missing=[n for n,r in report['public_support'].items() if r['source']=='unavailable']
            if missing:
                raise RuntimeError('first unavailable public handover document '+missing[0]+', all unavailable: '+', '.join(missing))
            for key,group in recipe['public_git'].items():
                print('Acquiring pinned public source from '+group['repository'],flush=True)
                report['public_git'][key]=public_group(group,root,manifest,scratch,env)
            toolspec=json.loads((handover/'public/public-inputs.json').read_bytes())['files']
            mirrors=json.loads((handover/'public/alternate-urls.json').read_bytes())
            acquired=acquire(HERE,toolspec,mirrors,archives,logs)
            report['tool_acquisitions']=acquired
            report['fresh_public_tool_downloads']=sum(v['source']=='anonymous HTTPS' for v in acquired.values())
            report['staged_public_tool_inputs']=[n for n,v in sorted(acquired.items()) if v['source']!='anonymous HTTPS']
            def bootstrap(row):
                name=row['file']
                report['bootstrap_tools'][name]=acquired[name]
                return archives/name
            cargo_row=next(r for r in toolspec if r['file'].startswith('cargo-'))
            print('Regenerating the locked Rust vendor sources',flush=True)
            report['rust_vendor']=make_vendor(root,manifest,bootstrap(cargo_row),scratch,env,logs)
            if recipe['generated']:
                script=HERE/'regenerate_fixture.py'
                prerequisites=json.loads((HERE/'fixture-prerequisites.json').read_bytes())
                needed={r['file']:r for r in toolspec if r['file'] in prerequisites}
                if set(needed)!=set(prerequisites):
                    raise ValueError('unknown fixture-generation dependency')
                for row in needed.values():
                    bootstrap(row)
                subprocess.run([sys.executable,'-B',str(script),str(root),str(archives),str(logs)],check=True)
                for n in recipe['generated']:
                    p=safe_path(root,n)
                    if p.is_symlink() or file_hash(p)!=manifest[n]['sha256']:
                        raise ValueError('generated file differs: '+n)
                    p.chmod(int(manifest[n]['mode'],8))
            report['private_inputs']={'distinct_bodies':len(private),'paths':len(private),'historical_residuals':len(recipe['residual']),'generated_factual_records':{n:sha(v) for n,v in generated_records.items()},'bytes':sum(map(len,private.values())),
                                      'fixture_paths_from_recipe':recipe['generated']}
            cmd=[str(HERE/'canonical.py'),str(root),str(handover),str(outer)]
            verify=subprocess.run([sys.executable,'-B',*cmd],capture_output=True,text=True)
            (logs/'pack-native.log').write_text(verify.stdout+verify.stderr)
            report['canonical_interpreter']='workstation Python'
            if verify.returncode:
                # A normal Ubuntu release may use a different compression library. Retry with the frozen ordinary tool.
                pyrow=next(r for r in toolspec if r['group']=='python')
                py=bootstrap(pyrow);target=scratch/'canonical-python';target.mkdir()
                subprocess.run(['tar','-xzf',str(py),'--strip-components=1','--no-same-owner','-C',str(target)],check=True)
                result=subprocess.run([str(target/'bin/python3.12'),'-I','-B',*cmd],capture_output=True,text=True)
                (logs/'pack-pinned.log').write_text(result.stdout+result.stderr)
                result.check_returncode()
                report['canonical_interpreter']='pinned public CPython 3.12.14'
        report.update(status='verified',source_files=len(manifest),project_manifest_sha256=MANIFEST_HASH,
                      project_archive_sha256=file_hash(handover/'project/project-sources.tar.xz'),handover_sha256=file_hash(outer),
                      handover_bytes=outer.stat().st_size,successor_handover_files=28)
        if report['project_archive_sha256']!=SOURCE_SHA or report['handover_sha256']!=HANDOVER_SHA:
            raise ValueError('incorrect canonical result')
        print('Reconstructed the sealed 3,009,290-byte successor handover',flush=True)
    except Exception as error:
        report.update(status='failed',error=type(error).__name__+': '+str(error))
        raise
    finally:
        dump(logs/'acquisition.json',report)


if __name__ == '__main__':
    main()
