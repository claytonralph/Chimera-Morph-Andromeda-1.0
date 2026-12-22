#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('package_extras', Path(__file__).parent / 'ci/package-extras.py')
package_extras = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package_extras)


class SourceArchiveTests(unittest.TestCase):
    def test_release_payloads_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(['git', 'init', '-q', tmp], check=True)
            (root / 'VERSION').write_text('1.0.0\n')
            (root / 'go.work').write_text('go 1.27.3\n')
            (root / 'Releases').mkdir()
            (root / 'Releases' / 'old-source.zip').write_bytes(b'old release')
            (root / 'tools').mkdir()
            (root / 'tools' / 'source.py').write_text('print("source")\n')
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=CI', '-c', 'user.email=ci@example.invalid', 'commit', '-qm', 'fixture'], cwd=root, check=True)
            old_root = package_extras.ROOT
            try:
                package_extras.ROOT = root
                archive = package_extras.archive_source('HEAD', 'chimera-1.0.0')
            finally:
                package_extras.ROOT = old_root
            with zipfile.ZipFile(io.BytesIO(archive)) as z:
                self.assertEqual(set(n for n in z.namelist() if not n.endswith('/')), {
                    'chimera-1.0.0/VERSION', 'chimera-1.0.0/go.work',
                    'chimera-1.0.0/tools/source.py',
                })


if __name__ == '__main__':
    unittest.main()
