"""Write the two historical containers using the original packing rules."""
import argparse
import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

SOURCE_SHA = 'd793e58c4565f88a8f673c18e5d41ed90e7c700d0ae2b4147f6502c3837e2321'
HANDOVER_SHA = 'dfb1a8e724b7566a8bbc9053f89309fd4aed47446d7a3a77991273dfdb713fe4'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(root, handover, target):
    manifest = json.loads((handover / 'project/project-inputs.json').read_bytes())
    files = manifest['source_files']
    actual = {f.relative_to(root).as_posix() for f in root.rglob('*') if f.is_file()}
    if actual != set(files) or len(actual) != 1768:
        missing = sorted(set(files) - actual)
        extra = sorted(actual - set(files))
        raise ValueError(f'project membership differs: missing={missing[:3]} extra={extra[:3]}')
    source = handover / 'project/project-sources.tar.xz'
    with tarfile.open(source, 'w:xz', preset=4) as archive:
        for name, record in sorted(files.items()):
            f = root / name
            data = f.read_bytes()
            if (f.is_symlink() or sha(data) != record['sha256'] or len(data) != record['bytes']
                    or f.stat().st_mode & 0o777 != int(record['mode'], 8) or data.startswith(b'\x7fELF')):
                raise ValueError('project input differs: ' + name)
            member = tarfile.TarInfo(name)
            member.mode = int(record['mode'], 8)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    if sha(source.read_bytes()) != SOURCE_SHA:
        raise ValueError('source archive compression differs')
    sums = (handover / 'SHA256SUMS').read_text().splitlines()
    expected = {name: digest for digest, name in (line.split('  ', 1) for line in sums)}
    paths = sorted(p for p in handover.rglob('*') if p.is_file())
    if len(paths) != 28 or {p.relative_to(handover).as_posix() for p in paths} != set(expected) | {'SHA256SUMS'}:
        raise ValueError('handover membership differs')
    with zipfile.ZipFile(target, 'w') as archive:
        for p in paths:
            name = p.relative_to(handover).as_posix()
            data = p.read_bytes()
            if name in expected and sha(data) != expected[name]:
                raise ValueError('sealed handover member differs: ' + name)
            header = zipfile.ZipInfo(name, (2026, 12, 4, 0, 0, 0))
            header.external_attr = 0o100644 << 16
            header.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(header, data, compresslevel=6)
    if sha(target.read_bytes()) != HANDOVER_SHA:
        raise ValueError('handover ZIP compression differs')
    print('Verified the exact historical source and the exact successor handover digests', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ('root', 'handover', 'target'):
        parser.add_argument(label, type=Path)
    args = parser.parse_args()
    encode(args.root, args.handover, args.target)
