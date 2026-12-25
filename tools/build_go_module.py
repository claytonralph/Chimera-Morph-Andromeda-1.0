#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write the public Go module from the committed source.

    tools/build_go_module.py OUTPUT_DIR

The repository is a workspace of modules named chimera.dev/..., which only
resolve inside it. This collects the reusable ones in a single module that
`go get` can fetch, changing nothing but the import paths. Left out:

  * the VPN adapter and the apps, which need a patched AmneziaWG;
  * transport/quicbridge, which needs a patched quic-go.

Both patches are applied at build time (tools/prepare_*.py) and cannot reach
someone who uses `go get`. For those, use the source or SDK package.
"""
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
MODULE = 'github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk'
OLD = 'chimera.dev/'
LEFT_OUT = ('apps/', 'integration/', 'transport/quicbridge')
IMPORT = re.compile(rb'^(\s*(?:import\s+)?(?:[\w.]+\s+)?")chimera\.dev/([^"]+")', re.M)
LEGAL = ('LICENSE', 'NOTICE', 'LICENSE-UPSTREAM-MIT', 'THIRD-PARTY-NOTICES.md')


def git(*args):
    return subprocess.check_output(('git', *args), cwd=ROOT)


def imports_rewritten(source):
    """Only the import section: the same paths also appear as plain text."""
    end = 0
    for m in re.finditer(rb'^import\s*(\((?:.|\n)*?^\)|[^\n]*)', source, re.M):
        end = m.end()
    return IMPORT.sub(lambda m: m.group(1) + MODULE.encode() + b'/' + m.group(2), source[:end]) + source[end:]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    out = Path(sys.argv[1]).resolve()
    if out.exists():
        raise SystemExit(f'{out} already exists')
    names = [n for n in git('ls-tree', '-r', '--name-only', '-z', 'HEAD').decode().split('\0') if n]
    read = lambda name: git('show', f'HEAD:{name}')
    modules, requires, newest = {}, {}, (0,)
    for name in names:
        if not name.endswith('/go.mod') or name.startswith(LEFT_OUT):
            continue
        text = read(name).decode()
        path = re.search(r'^module\s+(\S+)', text, re.M).group(1)
        modules[name[:-len('go.mod')]] = path[len(OLD):]
        newest = max(newest, tuple(map(int, re.search(r'^go\s+(\S+)', text, re.M).group(1).split('.'))))
        for dep, version in re.findall(r'^\s*(?:require\s+)?([\w.-]+\.\w+/\S+)\s+(v\S+)', text, re.M):
            if not dep.startswith(OLD):
                key = lambda v: [int(x) for x in re.findall(r'\d+', v)]
                if dep not in requires or key(version) > key(requires[dep]):
                    requires[dep] = version
    count = 0
    for name in names:
        owner = max((m for m in modules if name.startswith(m)), key=len, default=None)
        if owner is None or name in (owner + 'go.mod', owner + 'go.sum'):
            continue
        data = read(name)
        if name.endswith('.go'):
            data = imports_rewritten(data)
            count += 1
        target = out / modules[owner] / name[len(owner):]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    for name in LEGAL:
        text = read(name).decode()
        if name == 'NOTICE':  # list the files where they are here
            text = re.sub(r'^  integration/.*\n', '', text, flags=re.M)
            for prefix, new in modules.items():
                text = re.sub(rf'^  {re.escape(prefix)}', f'  {new}/', text, flags=re.M)
        (out / name).write_text(text)
    for f in sorted((ROOT / 'tools/go_module').iterdir()):
        (out / f.name).write_bytes(f.read_bytes())
    (out / 'go.mod').write_text(f'module {MODULE}\n\ngo {".".join(map(str, newest))}\n\nrequire (\n' + ''.join(f'\t{d} {v}\n' for d, v in sorted(requires.items())) + ')\n')
    env = {**os.environ, 'GOWORK': 'off', 'GOFLAGS': '-mod=mod'}
    subprocess.check_call(('gofmt', '-w', '.'), cwd=out)
    subprocess.check_call(('go', 'mod', 'tidy'), cwd=out, env=env)
    print(f'{len(modules)} modules, {count} Go files, version {read("VERSION").decode().strip()}: {out}')


if __name__ == '__main__':
    main()
