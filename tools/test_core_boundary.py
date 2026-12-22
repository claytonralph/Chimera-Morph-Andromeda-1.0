#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import unittest
import tempfile, json, os, subprocess
from pathlib import Path
from core_boundary import allowed,import_allowed,read_json_stream
class Boundary(unittest.TestCase):
    def test_denies_all_backend_subpackages(self):
        for p in ('github.com/amnezia-vpn/amneziawg-go/v3/conn','golang.zx2c4.com/wireguard/tun','github.com/WireGuard/wireguard-go/device','chimera.dev/awgadapter','chimera.dev/wgadapter','chimera.dev/wgadapter/upstream','chimera.dev/configengine/awgpolicy','chimera.dev/pqlifecycle/uapi','chimera.dev/chimeraapp','golang.zx2c4.com/wintun'):
            self.assertFalse(import_allowed(p,{}));self.assertFalse(allowed(p,{}))
    def test_unknown_dependency_rejected(self):
        self.assertFalse(import_allowed('chimera.dev/unknown/x',{}));self.assertFalse(allowed('example.org/new',{}))
    def test_neutral_imports_allowed(self):
        self.assertTrue(import_allowed('chimera.dev/transportcontrol/recovery',{'chimera.dev/transportcontrol'}));self.assertTrue(import_allowed('sync/atomic',{}));self.assertTrue(import_allowed('golang.org/x/sys/windows',{}))
    def test_moved_wire_grammar_path_rejected(self):
        from core_boundary import module_metadata, LEGACY_GRAMMAR_PATHS
        for name in ('chimera-core/configengine/uapipolicy/future.go','chimera-core/configengine/transactionpolicy/transaction_packets.go','chimera-core/configengine/uapipolicy/setrequest.go','chimera-core/configengine/uapipolicy/legacy_keys.go','chimera-core/configengine/uapipolicy/semantic_preflight.go','chimera-core/configengine/encoder.go','chimera-core/controller/internal/profilecompat/render.go','chimera-core/controller/cmd/chimera-controller/config.go') + LEGACY_GRAMMAR_PATHS:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)
                f=root/name;f.parent.mkdir(parents=True,exist_ok=True);f.touch()
                with self.assertRaisesRegex(SystemExit,'Backend compatibility path present'):
                    module_metadata(root)
    def test_faultlab_import_test_only(self):
        from core_boundary import test_fixture_import_allowed
        fixture='chimera.dev/controller/testkit/faultlab'
        self.assertFalse(test_fixture_import_allowed('runtime.go',fixture))
        self.assertFalse(test_fixture_import_allowed('runtime_windows.go',fixture+'/extra'))
        self.assertTrue(test_fixture_import_allowed('runtime_test.go',fixture))
        self.assertTrue(test_fixture_import_allowed('runtime.go','context'))
    def test_host_adapter_boundary(self):
        from core_boundary import host_backend_import_allowed
        for path in ('chimera.dev/awgadapter', 'chimera.dev/awgadapter/pquapi', 'chimera.dev/wgadapter', 'chimera.dev/contracts', 'golang.org/x/sys/windows'):
            self.assertTrue(host_backend_import_allowed(path), path)
        for path in ('github.com/amnezia-vpn/amneziawg-go/v3/device', 'golang.zx2c4.com/wireguard/tun', 'github.com/WireGuard/wireguard-go/device', 'chimera.dev/wgadapter/upstream', 'chimera.dev/wgadapter/upstream/device', 'golang.zx2c4.com/wintun'):
            self.assertFalse(host_backend_import_allowed(path), path)
    def test_legacy_profile_import_boundary(self):
        from core_boundary import host_profile_import_allowed
        path = 'chimera.dev/awgadapter/configcompat/profile'
        self.assertFalse(host_profile_import_allowed('offline/profileimport/import.go',path))
        self.assertTrue(host_profile_import_allowed('offline/profileimport/import.go',path+'fields'))
        self.assertFalse(host_profile_import_allowed('main.go',path+'fields'))
        self.assertTrue(host_profile_import_allowed('runtime_test.go',path))
        self.assertFalse(host_profile_import_allowed('main.go',path))
        self.assertFalse(host_profile_import_allowed('runtime_windows.go',path+'/internal'))
        self.assertTrue(host_profile_import_allowed('main.go','chimera.dev/configengine/profile'))
    def test_json_stream(self):
        self.assertEqual(list(read_json_stream('{"a":1}\n{"b":2}')), [{'a':1},{'b':2}])
    def test_parser_detects_tagged_aliased_backend_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'hidden_windows.go').write_text('//go:build windows\n\npackage hidden\nimport unused `golang.zx2c4.com/wireguard/tun`\n')
            env=dict(os.environ,GOWORK='off',GO111MODULE='off',GOTOOLCHAIN='local',GOENV='off')
            rows=json.loads(subprocess.check_output(['go','run',str(Path(__file__).with_name('core_import_boundary.go')),tmp],env=env,text=True))
            self.assertEqual(len(rows),1)
            self.assertFalse(import_allowed(rows[0]['Import'],{}))
    def test_module_rules_reject_dependency_and_local_escape(self):
        from core_boundary import check_module_rules
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            mods={'chimera.dev/contracts':'chimera-core/contracts'}
            with self.assertRaises(SystemExit):
                check_module_rules(root,mods,[('chimera-core/contracts',{'Require':[{'Path':'golang.zx2c4.com/wireguard','Version':'v1.0.0'}]})])
            with self.assertRaises(SystemExit):
                check_module_rules(root,mods,[('chimera-core/contracts',{'Replace':[{'Old':{'Path':'chimera.dev/contracts'},'New':{'Path':'../../outside'}}]})])
    def test_check_fails_on_a_backend_import(self):
        # A core module that imports WireGuard, even in a file only built on
        # Windows, fails the whole check.
        from core_boundary import scan_core_imports, MODULES
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            m=root/MODULES[0]; m.mkdir(parents=True)
            (m/'leak_windows.go').write_text('//go:build windows\n\npackage leak\nimport _ "golang.zx2c4.com/wireguard/tun"\n')
            tools=root/'tools'; tools.mkdir()
            (tools/'core_import_boundary.go').write_text(Path(__file__).with_name('core_import_boundary.go').read_text())
            with self.assertRaisesRegex(SystemExit,'Forbidden import'):
                scan_core_imports(root,{})
    def test_current_tree_passes(self):
        from core_boundary import check_source
        check_source(Path(__file__).resolve().parent.parent)
if __name__=='__main__': unittest.main()
