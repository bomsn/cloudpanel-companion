import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / 'install-cache.py'


def load():
    spec = importlib.util.spec_from_file_location('install_cache', SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CacheInstallTests(unittest.TestCase):
    def test_plugin_release_ships_styles_and_leaves_development_files_out(self):
        installer = load()
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            for name in ('cache-manager-for-cloudpanel.php', 'src/Icons.php', 'assets/css/admin.css',
                         'assets/css/admin-bar.css', 'README.md', 'LICENSE.txt', 'tests/plugin_unit.php',
                         'docs/settings.png', 'server/cache-policy.vcl', '.git/config', '.gitattributes',
                         'assets/build.sh'):
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                (source / name).write_text('x')
            self.assertEqual([name for _, name in installer.plugin_files(source)],
                             ['LICENSE.txt', 'README.md', 'assets/css/admin-bar.css', 'assets/css/admin.css',
                              'cache-manager-for-cloudpanel.php', 'src/Icons.php'])

    def test_first_install_does_not_reset_units_that_never_failed(self):
        # A fresh server has no loaded cache-manager-control unit; resetting it failed setup.
        installer = load()
        states = {'varnish.service': 1, 'cache-manager-control.service': 0}
        checked = lambda arguments, **kwargs: mock.Mock(returncode=states[arguments[-1]])
        with mock.patch.object(installer.subprocess, 'run', side_effect=checked), \
                mock.patch.object(installer, 'run') as executed:
            installer.clear_failed('varnish.service', 'cache-manager-control.service')
        executed.assert_called_once_with(['systemctl', 'reset-failed', 'cache-manager-control.service'])

    def test_upgrade_refuses_a_website_without_the_page_cache(self):
        # A staging copy holds the plugin's files; upgrading it used to set it up for caching.
        installer = load()
        args = mock.Mock(host='stg.example.com', user='shopstaging', php='8.3')
        with tempfile.TemporaryDirectory() as folder:
            registry = Path(folder) / 'cache-sites.json'
            registry.write_text('{"backend_port": 8080, "sites": [{"host": "shop.example.com", "purge_key": "k"}]}')
            registry.chmod(0o600)
            for present in (False, True):
                with self.subTest(registry=present), mock.patch.object(installer, 'CACHE_SITES', registry if present else Path(folder) / 'none.json'), \
                        mock.patch.object(installer.pwd, 'getpwnam') as account:
                    with self.assertRaisesRegex(ValueError, 'no page cache to upgrade'):
                        installer.upgrade(args)
                    account.assert_not_called()
            with mock.patch.object(installer, 'CACHE_SITES', registry):
                self.assertTrue(installer.cache_installed('shop.example.com'))

    def test_install_refuses_a_staging_copy_before_changing_anything(self):
        installer = load()
        with tempfile.TemporaryDirectory() as folder:
            site = Path(folder).resolve() / 'htdocs' / 'stg.example.com'
            site.mkdir(parents=True)
            (site / 'wp-config.php').write_text('<?php')
            account = mock.Mock(pw_uid=1001, pw_dir=str(site.parents[1]))
            for answer, lab, error in ((b'staging\n', False, 'is a staging copy'),
                                       (b'Notice: something\n', False, 'Could not tell'),
                                       (b'Notice: something\n', True, 'Could not tell')):
                args = mock.Mock(host='stg.example.com', user='shopstaging', php='8.3', lab_public_cache=lab)
                answers = iter([b'https://stg.example.com\n', answer])
                with self.subTest(answer=answer, lab=lab), mock.patch.object(installer.pwd, 'getpwnam', return_value=account), \
                        mock.patch.object(installer, 'run', side_effect=lambda *a, **k: next(answers)) as executed:
                    with self.assertRaisesRegex(ValueError, error):
                        installer.install(args)
                    self.assertEqual(executed.call_count, 2)
            # A website goes on to install the plugin; staged here to stop at that step.
            args = mock.Mock(host='stg.example.com', user='shopstaging', php='8.3', lab_public_cache=False)
            answers = iter([b'https://stg.example.com\n', b'website\n'])
            def respond(arguments, **kwargs):
                if arguments[4] == '/usr/bin/python3':
                    raise RuntimeError('plugin install reached')
                return next(answers)
            with mock.patch.object(installer.pwd, 'getpwnam', return_value=account), \
                    mock.patch.object(installer, 'plugin_files', return_value=[]), \
                    mock.patch.object(installer, 'run', side_effect=respond):
                with self.assertRaisesRegex(RuntimeError, 'plugin install reached'):
                    installer.install(args)


if __name__ == '__main__':
    unittest.main()
