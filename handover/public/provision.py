"""Verify and install the public build tools under a new, caller-owned directory."""
import argparse
import hashlib
import json
import lzma
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from fetch import verify_file

HERE = Path(__file__).resolve().parent


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def verify_signature(keyring, fingerprint, *files):
    with tempfile.TemporaryDirectory() as temp:
        status = subprocess.check_output([
            'gpg', '--batch', '--homedir', temp, '--no-default-keyring', '--keyring', str(keyring),
            '--status-fd', '1', '--verify', *files
        ], text=True)
    if not any(line.split()[:3] == ['[GNUPG:]', 'VALIDSIG',fingerprint] for line in status.splitlines()):
        raise ValueError('Ubuntu signature fingerprint mismatch')


def digest(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src,'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archives', type=Path)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    archives, target = args.archives.resolve(), args.directory.resolve()
    spec = json.loads((HERE/'selected.json').read_text())
    rows = json.loads((HERE/'public-inputs.json').read_text())['files']
    for row in rows:
        verify_file(archives/row['file'],row)
    target.mkdir()
    root = target/'ubuntu'
    py = target/'python'
    wheels = target/'wheels'
    for d in [root, py, wheels]:
        d.mkdir()
    base=next(x for x in rows if x['group']=='ubuntu-base')
    run('tar','--no-same-owner','-xzf',str(archives/base['file']),'-C',str(root))
    keyring=root/'usr/share/keyrings/ubuntu-archive-keyring.gpg'
    verify_signature(keyring,spec['cdimage_signer'],HERE/'base.SHA256SUMS.gpg',HERE/'base.SHA256SUMS')
    if [base['sha256'],'*'+base['file']] not in [l.split() for l in (HERE/'base.SHA256SUMS').read_text().splitlines()]:
        raise ValueError('Ubuntu base outside signed sums')
    package_index = {}
    for key, index in spec['indexes'].items():
        release=HERE/index['signed_release']
        if digest(release)!=index['signed_release_sha256']:
            raise ValueError('Ubuntu release file digest')
        verify_signature(keyring,spec['package_signer'],release)
        check=[index['sha256'],str(index['bytes']),'main/binary-amd64/Packages.xz']
        if check not in [l.split() for l in release.read_text().splitlines()]:
            raise ValueError('Ubuntu package index outside signed release')
        for stanza in lzma.open(archives/(key+'.xz'),'rt').read().strip().split('\n\n'):
            fields=dict(l.split(': ',1) for l in stanza.splitlines() if l and not l.startswith((' ','\t')) and ': ' in l)
            package_index[fields['Filename'],fields['SHA256']]=int(fields['Size'])
    for row in rows:
        if row['group'] not in ('ubuntu-package','ubuntu-cpp'):continue
        filename='pool/'+row['url'].split('/pool/',1)[1]
        if package_index.get((filename,row['sha256']))!=row['bytes']:
            raise ValueError('Deb outside signed indexes: '+row['file'])
        run('dpkg-deb','-x',str(archives/row['file']),str(root))
    for link,exe in {'cc':'gcc-13','gcc':'gcc-13','g++':'g++-13','c++':'g++-13','as':'as','ld':'ld.bfd'}.items():
        path=root/'usr/bin'/link
        if not path.is_symlink() and not path.exists():
            path.symlink_to('x86_64-linux-gnu-'+exe)
    tools = target/'rust'
    for row in rows:
        archive=archives/row['file']
        if row['group']=='python':
            run('tar','-xzf',str(archive),'--strip-components=1','--no-same-owner','-C',str(py))
        if row['group']=='wheel':
            shutil.copyfile(archive,wheels/archive.name)
        if row['group']=='rust-component':
            with tempfile.TemporaryDirectory(dir=target) as temp:
                run('tar','-xJf',str(archive),'--no-same-owner','-C',temp)
                installer=Path(temp)/archive.name.removesuffix('.tar.xz')/'install.sh'
                run('bash',str(installer),'--prefix='+str(tools),'--disable-ldconfig')
    # Empty mount destinations have no project files.
    for path in ['toolchain','py','wheels','out','build','inputs','handover','work','home/agent','output',
                 'workspace/scratch/4fa8f7981583/Engineering-288-checkpoint-4G/crypto_backend']:
        (root/path).mkdir(parents=True,exist_ok=True)
    for n in ['driver.py','pins.json']:
        (root/n).touch()
    print(json.dumps({'public_archives':len(rows),'gcc13':digest(root/'usr/bin/x86_64-linux-gnu-gcc-13'),
                      'gxx13':digest(root/'usr/bin/x86_64-linux-gnu-g++-13'),
                      'ld':digest(root/'usr/bin/x86_64-linux-gnu-ld.bfd'),
                      'rustc':digest(tools/'bin/rustc'),'python':digest(py/'bin/python3.12')},sort_keys=True))


if __name__=='__main__':
    main()
