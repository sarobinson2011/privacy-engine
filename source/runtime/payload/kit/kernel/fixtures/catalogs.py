"""Externalize independently authored 4L fixtures; source bytes/signatures unchanged."""
import json
from pathlib import Path
from .occurrence import export as occurrence
from .construct import wire
from metadata_catalog.core import write_directory
from metadata_catalog.adapters import binding,MARK

def externalize(manifest,trusted):
 m=json.loads(Path(manifest).read_bytes());t=json.loads(Path(trusted).read_bytes());b=binding(m,t);base=Path(manifest).parent
 for name in ('materials','source_objects'):
  d=m[name];e=write_directory(base/(name+'.jsonl'),name,b,sorted(d.items()),len(d));m[name]={MARK:e}
 t['file_directories']={n:m[n] for n in ('materials','source_objects')}
 d=m['request']['occurrence_bindings'];e=write_directory(base/'occurrences.jsonl','occurrence_bindings',b,sorted(d.items()),len(d))
 m['request']['occurrence_bindings']={MARK:e};t['occurrence_bindings']={MARK:e}
 Path(manifest).write_bytes(wire(m));Path(trusted).write_bytes(wire(t));return manifest,trusted

def export(path,**kw):return externalize(*occurrence(path,**kw))
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('directory');p.add_argument('--phase',default='E');a=p.parse_args();print(*export(a.directory,phase=a.phase),sep='\n')
