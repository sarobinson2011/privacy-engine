import argparse,json
from pathlib import Path
from integrated_auth.collector import run
from replayable_auth.fixtures import integrated,standalone
from link_recovery.cli import create_key

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
    f=sub.add_parser('fixture');f.add_argument('directory',type=Path);f.add_argument('--native',action='store_true');f.add_argument('--family',choices=['GAMMA','DELTA'],default='GAMMA')
    r=sub.add_parser('collect');r.add_argument('directory',type=Path);r.add_argument('state',type=Path);r.add_argument('--resume',action='store_true');r.add_argument('--new-bytes',type=int,default=10000000);r.add_argument('--seconds',type=float,default=30);r.add_argument('--chunk-bytes',type=int,default=4096)
    a=p.parse_args()
    if a.command=='fixture':
        if a.directory.exists():p.error('choose a new isolated fixture directory')
        print(json.dumps({'files':[str(v) for v in integrated(a.directory,a.family,native=a.native)],'laboratory_only':True,'actual_admission':False}));return
    a.state.mkdir(parents=True,exist_ok=True);key=a.state/'execution.key'
    if not a.resume:
        if key.exists():p.error('state already exists; explicit --resume required')
        create_key(key)
    d=a.directory.resolve();result=run(d/'manifest.json',d/'trusted.json',a.state/'collector.json',key,source_manifest=d/'sources.json',resume=a.resume,new_bytes=a.new_bytes,seconds=a.seconds,chunk_bytes=a.chunk_bytes)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
