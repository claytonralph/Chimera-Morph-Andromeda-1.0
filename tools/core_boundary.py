#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that Chimera's own modules stay separate from WireGuard and AmneziaWG.

The core modules (chimera-core, transport, platform) may
import only each other, the standard library and a short list of external
libraries; never WireGuard, AmneziaWG, Wintun or the adapters that wrap them.
The desktop host (apps/chimera) may compose the adapters but may not import
upstream VPN code itself. Files excluded by build tags are checked too.

Usage: tools/core_boundary.py [ROOT]   (default: the repository root)
"""
import json
import os
from pathlib import Path
import subprocess
import sys

MODULES = (
    'chimera-core/configengine', 'chimera-core/coreruntime', 'chimera-core/contracts', 'chimera-core/controller',
    'chimera-core/dataplaneengine', 'chimera-core/devicepolicy', 'chimera-core/enduranceanalysis', 'chimera-core/genomeengine',
    'chimera-core/mobilityengine', 'chimera-core/morphengine', 'chimera-core/peerstate',
    'chimera-core/pq', 'chimera-core/releaseverify', 'chimera-core/resourcemonitor', 'chimera-core/transportcontrol', 'chimera-core/winstartup',
    'transport/door', 'transport/netguard',
    'platform/configstorefs', 'platform/resourceprobe', 'transport/platform', 'transport/quicbridge', 'transport/tlsbridge', 'transport/winsecret',
)
EXTERNAL = frozenset(('github.com/quic-go/quic-go', 'github.com/quic-go/qpack',
                      'golang.org/x/crypto', 'golang.org/x/net', 'golang.org/x/sys', 'golang.org/x/text',
                      'golang.org/x/sync', 'golang.org/x/term', 'golang.org/x/tools', 'golang.org/x/mod',
                      'go.uber.org/mock', 'github.com/stretchr/testify', 'github.com/davecgh/go-spew',
                      'github.com/pmezard/go-difflib', 'gopkg.in/yaml.v3', 'gopkg.in/check.v1',
                      'github.com/jordanlewis/gcassert', 'github.com/kr/pretty', 'github.com/rogpeppe/go-internal',
                      # Chrome's TLS handshake for the website disguise (uTLS) and its compression libraries.
                      'github.com/refraction-networking/utls', 'github.com/andybalholm/brotli', 'github.com/klauspost/compress'))
FORBIDDEN = ('amnezia', 'wireguard', 'chimera.dev/awgadapter', 'chimera.dev/wgadapter', 'chimera.dev/chimeraapp',
             'chimera.dev/configengine/awgpolicy', 'chimera.dev/pqlifecycle/uapi', 'chimera.dev/deviceadapter', 'chimera.dev/vpnintegration', 'chimera.dev/host', 'golang.zx2c4.com/wintun')
LEGACY_GRAMMAR_PATHS = (
    'chimera-core/configengine/uapipolicy/directive.go',
    'chimera-core/configengine/uapipolicy/endpoint_order.go',
    'chimera-core/configengine/uapipolicy/endpoint_order_test.go',
    'chimera-core/configengine/uapipolicy/endpoints.go',
    'chimera-core/configengine/uapipolicy/legacy_lock.go',
    'chimera-core/configengine/uapipolicy/legacy_lock_test.go',
    'chimera-core/configengine/uapipolicy/mobility.go',
    'chimera-core/configengine/uapipolicy/peerkeys.go',
    'chimera-core/configengine/uapipolicy/peerkeys_test.go',
    'chimera-core/configengine/uapipolicy/peer_mutation.go',
    'chimera-core/configengine/uapipolicy/peer_mutation_test.go',
    'chimera-core/configengine/uapipolicy/deferred_validation.go',
    'chimera-core/configengine/uapipolicy/deferred_validation_test.go',
    'chimera-core/configengine/uapipolicy/device_config.go',
    'chimera-core/configengine/uapipolicy/device_config_test.go',
    'chimera-core/configengine/uapipolicy/device_reset_policy.go',
    'chimera-core/configengine/uapipolicy/device_reset_policy_test.go',
    'chimera-core/configengine/uapipolicy/range_effects.go',
    'chimera-core/configengine/uapipolicy/range_effects_test.go',
    'chimera-core/configengine/uapipolicy/observer_config.go',
    'chimera-core/configengine/uapipolicy/observer_config_test.go',
    'chimera-core/configengine/uapipolicy/composite_mobility.go',
    'chimera-core/configengine/uapipolicy/isolated_active_operations.go',
    'chimera-core/configengine/uapipolicy/isolated_active_operations_test.go',
    'chimera-core/configengine/uapipolicy/isolated_active_settings.go',
    'chimera-core/configengine/uapipolicy/isolated_active_settings_test.go',
    'chimera-core/configengine/uapipolicy/isolated_cancellation.go',
    'chimera-core/configengine/uapipolicy/isolated_cancellation_test.go',
    'chimera-core/configengine/uapipolicy/isolated_mobility.go',
    'chimera-core/configengine/uapipolicy/isolated_mobility_test.go',
    'chimera-core/configengine/uapipolicy/isolated_selection.go',
    'chimera-core/configengine/uapipolicy/isolated_selection_test.go',
    'chimera-core/configengine/uapipolicy/mobility_fallback_gate.go',
    'chimera-core/configengine/uapipolicy/mobility_fallback_gate_test.go',
    'chimera-core/configengine/uapipolicy/preflight_test.go',
    'chimera-core/configengine/socket.go',
    'chimera-core/configengine/socket_test.go',
)


def run(args, cwd, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True)
def allowed(path, modules):
    return not any(x in path.lower() for x in FORBIDDEN) and (
        path in modules or path in EXTERNAL)
def import_allowed(path, modules):
    if any(x in path.lower() for x in FORBIDDEN): return False
    if '.' not in path.split('/')[0]: return True  # standard library; Go validates actual availability
    return any(path == m or path.startswith(m + '/') for m in set(modules) | EXTERNAL)
def test_fixture_import_allowed(source, imported):
    # Fault injection is a fixture, never a production runtime dependency.
    return not (imported == 'chimera.dev/controller/testkit/faultlab' or imported.startswith('chimera.dev/controller/testkit/faultlab/')) or source.endswith('_test.go')
def fail(msg): raise SystemExit(msg)
def read_json_stream(text):
    d=json.JSONDecoder(); text=text.lstrip()
    while text:
        obj,n=d.raw_decode(text); yield obj; text=text[n:].lstrip()

def module_metadata(src):
    env=dict(os.environ, GOWORK='off', GOTOOLCHAIN='local', GOENV='off')
    mods={}; meta=[]
    for forbidden_dir in ('chimera-core/configengine/uapipolicy', 'chimera-core/configengine/transactionpolicy/transaction_packets.go', 'chimera-core/controller/internal/profilecompat', 'chimera-core/controller/cmd/chimera-controller', 'chimera-core/configengine/awgpolicy', 'chimera-pqlifecycle/uapi', 'chimera-core/configengine/uapipolicy/setrequest.go', 'chimera-core/configengine/uapipolicy/legacy_keys.go', 'chimera-core/configengine/encoder.go', 'chimera-core/configengine/uapipolicy/semantic_preflight.go') + LEGACY_GRAMMAR_PATHS:
        if (src/forbidden_dir).exists(): fail('Backend compatibility path present: '+forbidden_dir)
    for name in MODULES:
        root=src/name
        if root.resolve() != root or not (root/'go.mod').is_file(): fail('Missing module: '+name)
        for p in root.rglob('*'):
            if p.is_symlink() or p.name in ('vendor','.git','.chimera-build','wireguard-runtime','amneziawg-go','deviceadapter'):
                fail('Forbidden file or directory: '+str(p))
            if p.name=='go.mod' and p.parent!=root: fail('Unexpected nested module: '+str(p))
        data=json.loads(run(['go','mod','edit','-json'],root,env))
        mod=data['Module']['Path']
        expected = 'chimera.dev/' + ('pqlifecycle' if name == 'chimera-pqlifecycle' else name if name == 'platform/configstorefs' else name.split('/')[-1])
        if mod in mods or mod != expected or any(x in mod.lower() for x in FORBIDDEN): fail('Unexpected module '+mod)
        mods[mod]=name; meta.append((name,data))
    return mods,meta

def check_module_rules(src,mods,meta):
    versions=set()
    for name,data in meta:
        for req in data.get('Require') or []:
            m=req['Path']; v=req['Version']
            if not allowed(m,mods): fail(f'Forbidden dependency: {name}: {m}')
            if m in mods: versions.add((m,v))
        for rep in data.get('Replace') or []:
            old,new=rep['Old'],rep['New']
            if old['Path'] not in mods or new.get('Version') or (src/name/new['Path']).resolve()!=(src/mods[old['Path']]).resolve():
                fail(f'Forbidden module replacement: {name}: {rep}')
    return versions


def scan_core_imports(src,mods):
    env=dict(os.environ,GOWORK='off',GO111MODULE='off',GOTOOLCHAIN='local',GOENV='off',GOOS='linux',GOARCH='amd64')
    imports=[]
    for name in MODULES:
        rows=json.loads(run(['go','run',str(src/'tools/core_import_boundary.go'),str(src/name)],src,env))
        for row in rows:
            if not import_allowed(row['Import'],mods): fail(f'Forbidden import: {name}/{row["File"]}: {row["Import"]}')
            if not test_fixture_import_allowed(row['File'], row['Import']): fail(f'Production fault fixture import: {name}/{row["File"]}')
            imports.append(dict(file=name+'/'+row['File'],path=row['Import']))
    return imports


def host_backend_import_allowed(path):
    """The host can compose adapters, but must not import upstream VPN code."""
    p=path.lower()
    return not any(x in p for x in ('amnezia', 'wireguard', 'golang.zx2c4.com/wintun')) and not (p == 'chimera.dev/wgadapter/upstream' or p.startswith('chimera.dev/wgadapter/upstream/'))


def host_profile_import_allowed(source, imported):
    # Only the explicit importer may interpret legacy profile syntax in production.
    prefix = 'chimera.dev/awgadapter/configcompat/profile'
    fields = prefix + 'fields'
    if imported == prefix or imported.startswith(prefix + '/'):
        return source.endswith('_test.go')
    if imported == fields or imported.startswith(fields + '/'):
        return source == 'offline/profileimport/import.go' or source.endswith('_test.go')
    return True


def scan_host_imports(src):
    host=src/'apps/chimera'
    env=dict(os.environ,GOWORK='off',GO111MODULE='off',GOTOOLCHAIN='local',GOENV='off',GOOS='linux',GOARCH='amd64')
    rows=json.loads(run(['go','run',str(src/'tools/core_import_boundary.go'),str(host)],src,env))
    for row in rows:
        if not host_backend_import_allowed(row['Import']): fail(f'Forbidden host import: {row["File"]}: {row["Import"]}')
        if not host_profile_import_allowed(row['File'], row['Import']): fail(f'Legacy profile import outside boundary: {row["File"]}: {row["Import"]}')
    data=json.loads(run(['go','mod','edit','-json'],host,dict(os.environ,GOWORK='off',GOTOOLCHAIN='local',GOENV='off')))
    for req in data.get('Require') or []:
        if not host_backend_import_allowed(req['Path']): fail('Forbidden host dependency: '+req['Path'])
    for rep in data.get('Replace') or []:
        if not host_backend_import_allowed(rep['Old']['Path']) or not host_backend_import_allowed(rep['New']['Path']): fail('Forbidden host replacement: '+str(rep))
    return rows


def check_source(src):
    """Check the source tree without altering it."""
    mods, meta = module_metadata(src)
    check_module_rules(src, mods, meta)
    imports = scan_core_imports(src, mods)
    host = scan_host_imports(src)
    print(json.dumps({"status": "PASS", "modules": len(mods), "core_import_records": len(imports), "host_import_records": len(host)}))


if __name__ == '__main__':
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent).resolve()
    check_source(root)
