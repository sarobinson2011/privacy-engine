"""Verify and run the private narrow 4AA example from a parentless checkout."""
import argparse
import hashlib
from importlib import metadata
import json
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
RUNTIME_MANIFEST_SHA256 = "018f5eb1ade7c2ad17ccff16a4ea54fd4009d32bf38f20211e013be888c92fc0"
CLEARED_MANIFEST_SHA256 = "219cb155a6a5b36512da0a7c57c706995b5a2034ef67bfdbc0dfae154339d114"

def load_unique(path, expected_sha256):
    def reject_duplicate_keys(pairs):
        row = dict(pairs)
        if len(row) != len(pairs):
            raise ValueError("duplicate manifest key")
        return row
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"manifest digest differs: {path.name}")
    return json.loads(raw, object_pairs_hook=reject_duplicate_keys)

def leaves(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("payload must be a real directory")
    for path in directory.rglob("*"):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise ValueError(f"nonregular payload path: {path.relative_to(directory)}")
        yield path.relative_to(directory).as_posix(), path

def verify_sources():
    payload = ROOT / "payload"
    manifest = load_unique(ROOT / "RUNTIME-MANIFEST.json", RUNTIME_MANIFEST_SHA256)
    if manifest["format"] != "PRIVACY-ENGINE-NARROW-4AA-PRIVATE-1":
        raise ValueError("runtime manifest format")
    required = manifest["files"]
    found = dict(leaves(payload))
    if required.keys() != found.keys():
        raise ValueError("payload file set differs from the exact private inventory")
    for name, path in found.items():
        pin = required[name]
        s = path.stat()
        if stat.S_IMODE(s.st_mode) != int(pin["mode"], 8) or s.st_size != pin["bytes"]:
            raise ValueError(f"file mode or size differs: {name}")
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != pin["sha256"]:
                raise ValueError(f"file digest differs: {name}")
    cleared = load_unique(ROOT / "CLEARED-FILES.json", CLEARED_MANIFEST_SHA256)["files"]
    if any(required.get(name) != pin for name, pin in cleared.items()):
        raise ValueError("cleared manifest contains an unpinned path or identity")
    return set(required) - set(cleared)

def check_environment():
    if sys.version_info[:3] != (3, 12, 14):
        raise ValueError("CPython 3.12.14 required for the review replay")
    expected = {"cryptography": "50.0.1", "cffi": "2.0.0", "pycparser": "2.23"}
    if any(metadata.version(name) != version for name, version in expected.items()):
        raise ValueError("offline, hash-locked wheel environment required for the review replay")

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--private-example", action="store_true")
    mode.add_argument("--check-payload-clearance", action="store_true")
    args = cli.parse_args()
    try:
        unresolved = verify_sources()
        if args.check_payload_clearance:
            if unresolved:
                raise ValueError(f"payload clearance HOLD for {len(unresolved)} paths")
            print("payload inventory matches the recorded cleared subset")
        elif args.private_example:
            check_environment()
        else:
            print(f"private payload integrity verified, {len(unresolved)} paths outside the cleared subset")
    except (OSError, ValueError, KeyError, metadata.PackageNotFoundError) as e:
        cli.exit(1, f"{e}\n")
    if args.private_example:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "payload/kit/tools/fresh_check.py")],
            check=False,
        ).returncode
    return 0

if __name__ == "__main__":
    sys.exit(main())
