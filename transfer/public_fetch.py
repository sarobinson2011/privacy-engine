"""Anonymous public archive acquisition with ordinary and byte-range HTTP reads."""
import hashlib
import http.client
import os
import re
import tempfile
import urllib.request
from pathlib import Path

CHUNK = 2*1024*1024


def valid_file(path, row):
    if path.stat().st_size!=row['bytes']:
        return False
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()==row['sha256']


def copy_body(incoming, target, limit):
    got=0
    while chunk:=incoming.read(256*1024):
        got+=len(chunk)
        if got>limit:
            raise ValueError('server supplied more bytes than the pin')
        target.write(chunk)
    return got


def one(url,row,target,method):
    length=row['bytes']
    chunks=[]
    width=CHUNK if method=='chunked-ranges' else length
    with target.open('wb') as out:
        for start in range(0,length,width):
            end=min(start+width,length)-1
            headers={'User-Agent':'Privacy-Engine-private-transfer/1','Accept-Encoding':'identity'}
            if method!='GET':
                headers['Range']=f'bytes={start}-{end}'
            req=urllib.request.Request(url,headers=headers)
            with urllib.request.urlopen(req,timeout=30) as incoming:
                status=incoming.status;final_url=incoming.geturl()
                if not final_url.startswith('https://'):
                    raise ValueError('public server redirected away from HTTPS')
                if status==200 and start==0:
                    count=copy_body(incoming,out,length)
                    if count!=length:
                        raise ValueError('incomplete full response')
                    chunks.append({'response':status,'start':0,'end':length-1})
                    break
                if status!=206 or headers.get('Range') is None:
                    raise ValueError('expected whole body or requested byte range')
                response=incoming.headers.get('Content-Range','')
                if re.fullmatch(rf'bytes {start}-{end}/{length}',response) is None:
                    raise ValueError('unexpected Content-Range: '+response)
                count=copy_body(incoming,out,end-start+1)
                if count!=end-start+1:
                    raise ValueError('incomplete range')
                chunks.append({'response':status,'start':start,'end':end})
    if not valid_file(target,row):
        raise ValueError('download differs from the frozen length or SHA-256')
    # Signed redirects may contain ephemeral query tokens; log only the user-visible pinned request locator.
    return {'url':url,'source':'anonymous HTTPS','bytes':length,'sha256':row['sha256'],'request_method':method,'received_parts':chunks}


def attempt(row, dest, locators, methods, history):
    # Each alternative must independently yield the entire pinned file.
    for locator,method in zip(locators,methods):
        with tempfile.NamedTemporaryFile(dir=dest.parent,delete=False) as temp:
            candidate=Path(temp.name)
        try:
            result=one(locator,row,candidate,method)
            os.replace(candidate,dest)
            result['attempts']=list(history)
            return result
        except (ValueError,OSError,http.client.HTTPException) as error:
            history.append({'url':locator,'method':method,'error':str(error)})
        finally:
            candidate.unlink(missing_ok=True)
    return None
