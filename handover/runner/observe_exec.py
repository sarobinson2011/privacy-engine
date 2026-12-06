"""Record successful native process creation and the immutable executable hash."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

NAMES={'pe-rfc8032-stream','native','worker','emitter_service','validator_service'}
ROOT=Path('/work/kit-review/payload')


def install():
    if getattr(subprocess.Popen,'_pe_observed',False):
        return
    original=subprocess.Popen.__init__
    def init(self,args,*pos,**kw):
        original(self,args,*pos,**kw)
        executable=kw.get('executable') or (args[0] if isinstance(args,(list,tuple)) else args)
        if not isinstance(executable,(str,bytes,os.PathLike)):return
        path=Path(os.fsdecode(executable))
        if path.name not in NAMES:return
        path=(Path(kw.get('cwd') or '.')/path).resolve()
        if not path.is_relative_to(ROOT):return
        with path.open('rb') as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
        record={'program':str(path.relative_to(ROOT)),'pid':self.pid,'parent_pid':os.getpid(),'sha256':sha}
        with Path('/out/native-launches.jsonl').open('a') as out:
            out.write(json.dumps(record)+'\n')
    subprocess.Popen.__init__=init
    subprocess.Popen._pe_observed=True
