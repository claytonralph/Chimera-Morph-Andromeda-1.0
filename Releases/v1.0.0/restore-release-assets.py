#!/usr/bin/env python3
"""Verify repository payloads and reconstruct the ten original assets in a new directory."""
from pathlib import Path
import hashlib
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
KIT = 'chimera-1.0.0-developer-kit-linux-amd64.zip'
BLOCK = 1024 * 1024

def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(BLOCK), b''):
            h.update(chunk)
    return h.hexdigest()

def manifest(path):
    out = {}
    for line in path.read_text(encoding='ascii').splitlines():
        checksum, name = line.split(None, 1)
        if len(checksum) != 64 or any(c not in '0123456789abcdef' for c in checksum):
            raise ValueError(f'Invalid checksum: {path}')
        if Path(name).name != name or name in ('.', '..') or name in out:
            raise ValueError(f'Invalid filename: {name}')
        out[name] = checksum
    return out

def verify(path, expected):
    if digest(path) != expected:
        raise ValueError(f'SHA-256 mismatch: {path}')

def main():
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python restore-release-assets.py NEW_OUTPUT_DIRECTORY')
    dest = Path(sys.argv[1]).resolve()
    if dest.exists():
        raise SystemExit('Output directory must not already exist.')
    if dest == HERE.parent or HERE.parent in dest.parents:
        raise SystemExit('Choose an output directory outside Releases/ and preferably outside the Git repository.')
    expected = manifest(HERE / 'SHA256SUMS')
    if len(expected) != 10 or KIT not in expected:
        raise ValueError('Unexpected original release manifest')
    partdir = HERE / 'developer-kit-parts'
    pieces = manifest(partdir / 'SHA256SUMS-PARTS')
    names = [f'{KIT}.part{i:02d}' for i in range(1, 10)]
    if set(pieces) != set(names):
        raise ValueError('Unexpected developer-kit parts inventory')
    for n in names:
        verify(partdir / n, pieces[n])
    for n, h in expected.items():
        if n != KIT:
            verify(HERE / n, h)
    dest.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.chimera-release-', dir=dest.parent))
    try:
        for n in expected:
            if n != KIT:
                shutil.copyfile(HERE / n, stage / n)
        with (stage / KIT).open('xb') as out:
            for n in names:
                with (partdir / n).open('rb') as inp:
                    shutil.copyfileobj(inp, out, BLOCK)
        for n, h in expected.items():
            verify(stage / n, h)
        for n in ('SHA256SUMS', 'RELEASE-NOTES.md', 'RELEASE-QUALIFICATION.md'):
            shutil.copyfile(HERE / n, stage / n)
        if dest.exists():
            raise FileExistsError(dest)
        stage.rename(dest)
        print(f'PASS: all {len(expected)} original release asset hashes verified in {dest}')
    finally:
        if stage.exists():
            shutil.rmtree(stage)

if __name__ == '__main__':
    main()
