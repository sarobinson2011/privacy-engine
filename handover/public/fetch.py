"""Fetch or verify the pinned public tool and dependency archives."""
import argparse
import hashlib
import json
import os
import shutil
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def verify_file(path, item):
    if path.stat().st_size != item["bytes"]:
        raise ValueError(f"wrong length: {path.name}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != item["sha256"]:
        raise ValueError(f"wrong SHA-256: {path.name}")


def acquire(row, directory, offline, alternatives):
    path = directory / row["file"]
    if path.exists() or offline:
        verify_file(path, row)
        return
    urls = [row["url"], *alternatives, row["url"]]
    if len(urls) < 5:
        urls.extend([row["url"]] * (5-len(urls)))
    for attempt, url in enumerate(urls):
        if attempt:
            time.sleep(min(2 ** (attempt-1), 8))
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as tmp:
            temporary = Path(tmp.name)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Privacy-Engine-repro/1"})
            with urllib.request.urlopen(request, timeout=120) as response, temporary.open("wb") as target:
                shutil.copyfileobj(response, target, length=1024 * 1024)
            verify_file(temporary, row)
            os.replace(temporary, path)
            print(f"verified download {path.name} from {url}", flush=True)
            return
        except (ValueError, OSError) as error:
            print(f"attempt {attempt+1} for {path.name} from {url}: {error}", flush=True)
            if attempt+1 == len(urls):
                raise
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).with_name("public-inputs.json"))
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    rows = json.loads(args.manifest.read_text())["files"]
    mirrors = json.loads(Path(__file__).with_name("alternate-urls.json").read_text())
    args.directory.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=4) as workers:
        futures = [workers.submit(acquire, row, args.directory, args.offline, mirrors.get(row["file"], [])) for row in rows]
        for row, future in zip(rows, futures):
            future.result()
            print(f'{row["sha256"]}  {row["file"]}', flush=True)


if __name__ == "__main__":
    main()
