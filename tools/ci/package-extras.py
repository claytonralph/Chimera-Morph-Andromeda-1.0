#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Package the committed source, local Go SDK and reproducible offline Linux developer kit."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]

def run(*args):
    return subprocess.check_output(args, cwd=ROOT)

def put(z, name, data):
    z.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)

def archive_source(commit, stem):
    # The public repository also carries historical release assets. Never
    # include those binaries (or nested source zips) in a new source archive.
    names = run('git', 'ls-tree', '--name-only', '-z', commit).decode().split('\0')
    paths = [name for name in names if name and name != 'Releases']
    if not paths or 'VERSION' not in paths or 'go.work' not in paths:
        raise SystemExit('incomplete committed source tree')
    return run('git', 'archive', '--format=zip', f'--prefix={stem}/', commit, '--', *paths)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--go-archive', type=Path, help='optional original Linux Go binary archive')
    parser.add_argument('--go-source-archive', type=Path, help='optional original Go source archive')
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=True)
    commit = run('git', 'rev-parse', 'HEAD').decode().strip()
    version = run('git', 'show', 'HEAD:VERSION').decode().strip()
    stem = f'chimera-{version}'
    source = out / (stem + '-source.zip')
    sdk = out / (stem + '-sdk.zip')
    dev = out / (stem + '-developer-kit-linux-amd64.zip')
    for name in (source, sdk, dev):
        if name.exists(): raise SystemExit(f'refusing to overwrite {name}')
    source.write_bytes(archive_source(commit, stem))
    with zipfile.ZipFile(source) as src:
        files = {n.removeprefix(stem + '/'): src.read(n) for n in src.namelist() if not n.endswith('/')}
    modules = {}
    for name, contents in files.items():
        if name.endswith('/go.mod') and not name.startswith('apps/'):
            module = re.search(rb'^module\s+(\S+)', contents, re.M).group(1).decode()
            modules[name.rsplit('/',1)[0]] = module
    if not modules: raise SystemExit('no SDK modules')
    workspace = files['go.work'].decode()
    workspace = '\n'.join(line for line in workspace.splitlines() if not re.match(r'^\s*\./apps/',line) and not line.startswith('replace chimera.dev/chimeraapp/offline ')) + '\n'
    with zipfile.ZipFile(sdk, 'x') as z:
        for name, data in sorted(files.items()):
            if any(name.startswith(path + '/') for path in modules) or name in ('LICENSE','LICENSE-SCOPE.md','LICENSE-UPSTREAM-MIT','NOTICE','THIRD-PARTY-NOTICES.md','THIRD-PARTY-LICENSES.txt','VERSION','go.work.sum','tools/prepare_awg.py','tools/prepare_quic.py') or name.startswith('third_party/licenses/'):
                put(z, name, data)
            elif name == 'GO-SOURCE-LICENCE-MAP.csv':
                lines = data.decode().splitlines(); put(z,name,'\n'.join([lines[0]] + [line for line in lines[1:] if any(line.startswith(path + '/') for path in modules)])+'\n')
        put(z,'go.work',workspace)
        put(z,'MODULES.json',json.dumps({'release':version,'source_commit':commit,'modules':modules},indent=2)+'\n')
        put(z,'README.md',f'''# Chimera {version} Go SDK\n\n{len(modules)} reusable Go modules from the same committed source. This is a local workspace SDK, not a claim that the internal `chimera.dev` module paths are remotely published.\n\nUse Go 1.27.5. From the extracted SDK root:\n\n```sh\ngo mod download all\npython3 -B tools/prepare_awg.py\npython3 -B tools/prepare_quic.py\ngo test $(go list -m -f '{{{{.Dir}}}}/...')\n```\n\nKeep this workspace intact, or use `go work use` to add a consumer module. The adapter requires the two verified build-time backend preparations. Core modules do not import the VPN backend. Read the included licences before redistribution.\n''')
    cache = Path(run('go','env','GOMODCACHE').decode().strip()) / 'cache' / 'download'
    # Use only the modules listed in committed checksums, including both
    # upstream modules replaced during build-time preparation. Reject drift.
    sums = {}
    for name, contents in files.items():
        if name == 'go.work.sum' or name.endswith('/go.sum'):
            for line in contents.decode().splitlines():
                parts=line.split()
                if len(parts)==3: sums[(parts[0],parts[1])] = parts[2]
    def escape_module(path):
        return ''.join('!'+c.lower() if c.isupper() else c for c in path)
    count=0
    with zipfile.ZipFile(dev,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=3) as z:
        z.write(source,source.name); z.write(sdk,sdk.name)
        for (module, version_), digest in sorted(sums.items()):
            if version_.endswith('/go.mod'): continue
            base = cache / escape_module(module) / '@v' / escape_module(version_)
            if not base.with_suffix(base.suffix + '.zip').exists():
                # Historical sums can name versions not selected by this workspace.
                continue
            for ext in ('.info','.mod','.zip','.ziphash'):
                p=Path(str(base)+ext)
                if not p.is_file(): raise SystemExit(f'incomplete cached module {module}@{version_}: {ext}')
                if ext=='.ziphash' and p.read_text().strip()!=digest: raise SystemExit(f'cached module checksum mismatch: {module}@{version_}')
                z.write(p,'module-cache/cache/download/'+p.relative_to(cache).as_posix())
            count += 1
        if not count: raise SystemExit('no cached dependency archives')
        # A graph can contain go.mod-only entries; preserve their pinned metadata.
        for (module, version_), digest in sorted(sums.items()):
            if not version_.endswith('/go.mod'): continue
            version_=version_.removesuffix('/go.mod'); base=cache / escape_module(module) / '@v' / escape_module(version_)
            for ext in ('.mod','.info'):
                p=Path(str(base)+ext); dest='module-cache/cache/download/'+p.relative_to(cache).as_posix()
                if p.is_file() and dest not in z.namelist(): z.write(p,dest)
        if args.go_archive:
            z.write(args.go_archive,'toolchain/go1.27.5.linux-amd64.tar.gz')
        else:
            goroot=Path(run('go','env','GOROOT').decode().strip())
            with tempfile.TemporaryDirectory() as d:
                tarpath=Path(d)/'go.tar.gz'
                with tarfile.open(tarpath,'w:gz',compresslevel=3) as tar: tar.add(goroot,arcname='go')
                z.write(tarpath,'toolchain/go1.27.5.linux-amd64.tar.gz')
        if args.go_source_archive: z.write(args.go_source_archive,'toolchain/go1.27.5.src.tar.gz')
        put(z,'README.md',f'''# Chimera {version} developer kit\n\nSource, SDK, Go Linux AMD64 toolchain and {count} checksum-pinned dependency archives. Extract the kit, then from its root:\n\n```sh\ntar -xzf toolchain/go1.27.5.linux-amd64.tar.gz\nexport PATH="$PWD/go/bin:$PATH"\nexport GOTOOLCHAIN=local GOMODCACHE="$PWD/module-cache" GOPROXY=off GOSUMDB=sum.golang.org GOFLAGS=-mod=readonly\nunzip {source.name}\ncd {stem}\ngo mod download all\ngo mod verify\npython3 -B tools/prepare_awg.py\npython3 -B tools/prepare_quic.py\nfor arch in amd64 arm64; do\n  tools/ci/package-server.sh dist "$arch"\n  tools/ci/package-app.sh dist windows "$arch"\n  tools/ci/package-app.sh dist linux "$arch"\ndone\n```\n\nUse a separate native Windows host/runner for installer and VPN acceptance. Go and external modules retain their original licences. Do not commit the generated module-cache paths in go.work. Windows installer downloads the verified official Wintun archive when actually installing.\n''')
        put(z,'BUILD-INPUTS.json',json.dumps({'release':version,'source_commit':commit,'module_zip_count':count,'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'sdk_sha256':hashlib.sha256(sdk.read_bytes()).hexdigest()},indent=2)+'\n')
    print(f'{len(modules)} SDK modules, {count} cached module archives; packaged {source.name}, {sdk.name}, {dev.name}')

if __name__ == '__main__': main()
