#!/usr/bin/env python3
"""Provision the pinned public dependencies and run the private source-build case."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def check_handover():
    listed = (ROOT/'SHA256SUMS').read_text().splitlines()
    expected = set()
    for line in listed:
        wanted, name = line.split('  ', 1)
        path = ROOT/name
        if Path(name).is_absolute() or '..' in Path(name).parts or name in expected:
            raise ValueError('invalid handover manifest entry')
        expected.add(name)
        with path.open('rb') as source:
            if hashlib.file_digest(source,'sha256').hexdigest()!=wanted:
                raise ValueError('handover file digest differs: '+name)
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*') if p.is_file()}
    if actual!=expected|{'SHA256SUMS'}:
        raise ValueError('handover membership changed; extract into an empty directory')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('new_directory',type=Path,help='an unused scratch path outside the extracted handover')
    parser.add_argument('--archives',type=Path,help='existing directory of the forty pinned public archives for an offline run')
    parser.add_argument('--test-key-file',type=Path,help='create a private file with the disposable key of this run for independent HMAC verification')
    args=parser.parse_args()
    check_handover()
    new=args.new_directory.resolve()
    if new.is_relative_to(ROOT):
        raise SystemExit('choose a scratch path outside the extracted handover')
    new.mkdir(parents=True, exist_ok=False)
    archives=args.archives.resolve() if args.archives else new/'downloads'
    steps=[
        ('public inputs', [ROOT/'public/fetch.py',archives]+(['--offline'] if args.archives else [])),
        ('pinned tool installation', [ROOT/'public/provision.py',archives,new/'tools']),
        ('compile and replay',[ROOT/'runner/replay.py',ROOT/'project',new/'tools',new/'result']+
         (['--test-key-file',args.test_key_file.resolve()] if args.test_key_file else [])),
    ]
    logs=new/'logs'
    logs.mkdir()
    for n,(step,params) in enumerate(steps,1):
        cmd=[sys.executable,'-B',*map(str,params)]
        basename=f'{n:02}'
        (logs/(basename+'.argv.json')).write_text(json.dumps(cmd,indent=2)+'\n')
        print(f'{step} ...',flush=True)
        with (logs/(basename+'.log')).open('wb') as transcript:
            result=subprocess.run(cmd,stdout=transcript,stderr=subprocess.STDOUT,
                                  env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONOPTIMIZE':''})
        if result.returncode:
            raise SystemExit(f'{step} exited {result.returncode}. See {logs/(basename+".log")} and {new}/result/logs if present.')
    evidence = json.loads((new/'result/case/result.json').read_bytes())
    print(json.dumps(evidence,indent=2))
    print(f'Results and replay logs are under {new}/result')


if __name__=='__main__':
    main()
