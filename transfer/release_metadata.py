"""Acquire and verify each Ubuntu support record independently with bounded retry."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import time
import urllib.error
import urllib.request


def fetch_record(name, record, destination, evidence, external_dir):
    source_name = record.get("external_sidecar_name")
    delays = (0, 6, 10, 14, 16, 18) if source_name else (0, 4)
    events = []
    history = evidence/("support-"+Path(name).name+".json")

    def log(result):
        history.write_text(json.dumps({"name":name, "attempts":events, "result":result},
                                      indent=2, sort_keys=True)+"\n")

    for round_no, delay in enumerate(delays, 1):
        if delay:
            time.sleep(delay)
        for url in record["urls"]:
            start=time.monotonic()
            headers={"User-Agent":"Privacy-Engine-source-replay/1","Accept-Encoding":"identity"}
            mode="GET"
            if round_no % 2 == 0:
                mode="whole-range"
                headers["Range"]=f"bytes=0-{record['bytes']-1}"
            event={"round":round_no,"url":url,"method":mode,"utc":dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
            try:
                req=urllib.request.Request(url,headers=headers)
                with urllib.request.urlopen(req,timeout=12) as response:
                    if not response.geturl().startswith("https://"):
                        raise ValueError("redirect away from HTTPS")
                    status=response.status
                    if status != 200:
                        desired=f"bytes 0-{record['bytes']-1}/{record['bytes']}"
                        if status!=206 or mode!="whole-range" or response.headers.get("Content-Range")!=desired:
                            raise ValueError("unexpected HTTP range response")
                    data=response.read(record["bytes"]+1)
                actual=hashlib.sha256(data).hexdigest()
                if len(data)!=record["bytes"] or actual!=record["sha256"]:
                    raise ValueError(f"support document identity differs: {len(data)} bytes, SHA-256 {actual}")
                event.update(http_status=status,elapsed_seconds=round(time.monotonic()-start,3),result="verified")
                events.append(event)
                destination.write_bytes(data)
                result={"source":"anonymous HTTPS","url":url,"bytes":len(data),"sha256":actual,
                        "successful_round":round_no,"attempts":events}
                log(result["source"])
                return result
            except (OSError, ValueError) as error:
                event.update(error=str(error),elapsed_seconds=round(time.monotonic()-start,3),result="failed")
                events.append(event)
                log("pending")
    if external_dir and source_name:
        path=external_dir/source_name
        if path.is_symlink() or not path.is_file():
            raise ValueError("missing external signed Ubuntu document "+source_name)
        data=path.read_bytes()
        if len(data)!=record["bytes"] or hashlib.sha256(data).hexdigest()!=record["sha256"]:
            raise ValueError("external signed Ubuntu document differs: "+source_name)
        destination.write_bytes(data)
        result={"source":"explicit external signed Ubuntu release input","bytes":len(data),"sha256":record["sha256"],"attempts":events}
    else:
        result={"source":"unavailable","attempts":events}
    log(result["source"])
    return result
