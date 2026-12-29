"""Exercise release gates with local fixtures and a local Git remote."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from validate_release import validate, verify_source


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.write()

    def write(self, version='1.2.3-test.1', url='https://api-preprod.pwnagotch.link', override=''):
        (self.root / 'pwnagotchlink.py').write_text(
            f'class PwnagotchLink:\n    __version__ = {version!r}\n    BACKEND_BASE_URL = {url!r}\n    UPDATE_REPOSITORY = "tiimjcb/pwnagotchlink-plugin"\n')
        (self.root / 'config.toml').write_text('[main.plugins.pwnagotchlink]\nenabled = true\n' + override)

    def test_beta_and_stable(self):
        self.assertEqual(validate(self.root, 'preprod', 'v1.2.3-test.1'), '1.2.3-test.1')
        self.write('1.2.3', 'https://api.pwnagotch.link')
        self.assertEqual(validate(self.root, 'production', 'v1.2.3'), '1.2.3')

    def test_invalid_versions_and_tag_mismatch(self):
        for version in ['1.2.3', '1.2.3-test.0', '1.2.3-test', '1.2.3-dev.1', '01.2.3-test.1']:
            self.write(version)
            with self.subTest(version=version), self.assertRaises(ValueError):
                validate(self.root, 'preprod')
        self.write()
        for tag in ['1.2.3-test.1', 'v1.2.3-test.2', 'vv1.2.3-test.1', 'V1.2.3-test.1']:
            with self.assertRaises(ValueError):
                validate(self.root, 'preprod', tag)
        with self.assertRaises(ValueError):
            validate(self.root, 'production')

    def test_wrong_backend_or_override(self):
        self.write(url='https://api.pwnagotch.link')
        with self.assertRaises(ValueError):
            validate(self.root, 'preprod')
        self.write(override='backend_base_url = "https://api.pwnagotch.link"\n')
        with self.assertRaises(ValueError):
            validate(self.root, 'preprod')
        self.write('1.2.3')
        with self.assertRaises(ValueError):
            validate(self.root, 'production')

    def test_release_rejects_the_retired_test_update_repository(self):
        plugin = self.root / 'pwnagotchlink.py'
        plugin.write_text(plugin.read_text().replace('pwnagotchlink-plugin"', 'pwnagotchlink-plugin-test"'))
        with self.assertRaisesRegex(ValueError, 'common plugin repository'):
            validate(self.root, 'preprod')

    def test_remote_branch_tip_and_tag(self):
        def git(*args):
            return subprocess.check_output(['git', '-C', str(self.root), *args], stderr=subprocess.STDOUT)
        remote = self.root / 'remote.git'
        subprocess.run(['git', 'init', '--bare', str(remote)], check=True, capture_output=True)
        git('init', '-b', 'develop')
        git('config', 'user.name', 'Fixture')
        git('config', 'user.email', 'fixture@example.invalid')
        git('add', 'pwnagotchlink.py', 'config.toml')
        git('commit', '-m', 'fixture')
        git('remote', 'add', 'origin', str(remote))
        git('tag', '-a', 'v1.2.3-test.1', '-m', 'fixture')
        git('push', 'origin', 'develop', '--tags')
        verify_source(self.root, 'v1.2.3-test.1', 'develop')
        with self.assertRaises(ValueError):
            verify_source(self.root, 'v1.2.3-test.1', 'main')
        git('commit', '--allow-empty', '-m', 'next')
        git('push', 'origin', 'develop')
        git('checkout', 'v1.2.3-test.1')
        with self.assertRaises(ValueError):
            verify_source(self.root, 'v1.2.3-test.1', 'develop')
