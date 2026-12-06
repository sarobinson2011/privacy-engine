#!/usr/bin/env python3
"""Audit one completed handover run from source in a new, offline namespace.
Usage: python3 -B run_independent.py HANDOVER_DIR WORK_DIR KEY_FILE NEW_OUTPUT
The key is read only into volatile processes. NEW_OUTPUT receives public verification data for the private reviewer.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


def file_hash(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kit', 'run', 'key', 'out'):
        parser.add_argument(name, type=Path)
    parsed = parser.parse_args()
    kit, run, key, out = (getattr(parsed, name).resolve() for name in ('kit', 'run', 'key', 'out'))
    if key.stat().st_mode & 0o777 != 0o600 or key.stat().st_size != 32:
        raise ValueError('expected one private 32-byte session key')
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='pe-formal-material-') as temporary:
        material = Path(temporary)
        manifest_path = kit/'project/project-inputs.json'
        if file_hash(manifest_path) != '7b8dcdb29b9790e60e4813b3e304339901a99615c891e232bd003c8541b15c1c':
            raise ValueError('project manifest identity')
        manifest = json.loads(manifest_path.read_bytes())
        archive = kit/'project/project-sources.tar.xz'
        if file_hash(archive) != manifest['archive_sha256'] or file_hash(archive) != 'd793e58c4565f88a8f673c18e5d41ed90e7c700d0ae2b4147f6502c3837e2321':
            raise ValueError('project archive identity')
        seen = set()
        with tarfile.open(archive) as inputs:
            for member in inputs:
                relative = Path(member.name)
                if member.name in seen or relative.is_absolute() or '..' in relative.parts or not member.isfile():
                    raise ValueError('unsafe/duplicate intake member')
                seen.add(member.name)
                data = inputs.extractfile(member).read()
                expected = manifest['source_files'][member.name]
                if data.startswith(b'\x7fELF') or {'bytes':len(data), 'mode':format(member.mode,'04o'), 'sha256':hashlib.sha256(data).hexdigest()} != expected:
                    raise ValueError('source intake failed: '+member.name)
                dest = material/relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                dest.chmod(member.mode)
        if set(manifest['source_files']) != seen or len(seen) != 1768:
            raise ValueError('source-only membership')
        for path, historical in manifest['withheld_project_programs'].items():
            assembled = material/'runtime'/path
            output_file = run/'result/binaries'/Path(path).relative_to('payload')
            if assembled.exists() or output_file.stat().st_size != historical['bytes'] or file_hash(output_file) != historical['sha256']:
                raise ValueError('unexpected pre-existing, missing, or non-historical program: '+path)
            assembled.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(output_file, assembled)
        host_tools = run/'tools'
        review = Path(__file__).with_name('verify_independent.py').resolve()
        command = ['unshare','--user','--map-current-user','--net','--','bwrap','--die-with-parent',
                   '--unshare-pid','--unshare-ipc','--unshare-uts','--clearenv',
                   '--ro-bind',host_tools/'ubuntu/usr','/usr','--ro-bind',host_tools/'ubuntu/etc','/etc',
                   '--symlink','usr/bin','/bin','--symlink','usr/sbin','/sbin','--symlink','usr/lib','/lib',
                   '--symlink','usr/lib64','/lib64','--ro-bind',host_tools/'python','/py',
                   '--ro-bind',host_tools/'rust','/toolchain','--tmpfs','/tmp','--tmpfs','/work',
                   '--proc','/proc','--dev','/dev','--dir','/work/home',
                   '--setenv','HOME','/work/home','--setenv','PATH','/usr/bin:/bin',
                   '--setenv','LC_ALL','C','--setenv','PE_AUDIT_PARENT_NET',os.readlink('/proc/self/ns/net'),
                   '--ro-bind',material/'runtime','/work/kit-review','--ro-bind',material/'vendor','/vendor',
                   '--ro-bind',kit,'/handover','--ro-bind',run,'/runfiles','--bind',out,'/audit-out',
                   '--ro-bind',key,'/review-key','--ro-bind',review,'/audit.py','--chdir','/work/kit-review',
                   '--','/py/bin/python3.12','-I','-B','/audit.py']
        (out/'audit-command.json').write_text(json.dumps(list(map(str, command)),indent=2)+'\n')
        completed = subprocess.run(command, check=False, capture_output=True)
        (out/'audit.stdout').write_bytes(completed.stdout)
        (out/'audit.stderr').write_bytes(completed.stderr)
        (out/'audit-exit.json').write_text(json.dumps({'exit':completed.returncode})+'\n')
        if completed.returncode:
            raise SystemExit(completed.stderr.decode(errors='replace'))
        print(completed.stdout.decode(), end='')


if __name__ == '__main__':
    main()
