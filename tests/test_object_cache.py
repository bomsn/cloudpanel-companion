import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from companion import object_cache

INSTALLER = Path(__file__).resolve().parents[1] / 'install-object-cache.py'
WP = ['wp']


def load_installer():
    spec = importlib.util.spec_from_file_location('install_object_cache', INSTALLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def current_constants(user='shop', **changes):
    constants = {'WP_REDIS_PREFIX': user + ':' + 'a' * 32 + ':', **object_cache.wordpress_settings(user)}
    constants.update(changes)
    return {name: value for name, value in constants.items() if value is not None}


class ObjectCacheSettingsTests(unittest.TestCase):
    def test_redis_empties_the_cache_in_the_background(self):
        config = object_cache.redis_config('shop')
        self.assertIn('lazyfree-lazy-user-flush yes\n', config)
        self.assertIn('unixsocket /run/companion-redis-shop/cache.sock\n', config)
        self.assertIn('ExecStart=/usr/bin/redis-server /etc/cloudpanel-companion/companion-redis-shop.conf\n',
                      object_cache.systemd_unit('shop'))

    def test_wordpress_falls_back_to_the_database_when_redis_cannot_answer(self):
        settings = object_cache.wordpress_settings('shop')
        self.assertIs(settings['WP_REDIS_GRACEFUL'], True)
        self.assertEqual(settings['WP_REDIS_PATH'], object_cache.socket('shop'))
        self.assertNotIn('WP_REDIS_PREFIX', settings)

    def test_php_literals(self):
        self.assertEqual(object_cache.php_literal(True), 'true')
        self.assertEqual(object_cache.php_literal(False), 'false')
        self.assertEqual(object_cache.php_literal(0), '0')
        self.assertEqual(object_cache.php_literal(0.2), '0.2')
        self.assertEqual(object_cache.php_literal("it's a\\path"), "'it\\'s a\\\\path'")
        with self.assertRaises(TypeError):
            object_cache.php_literal(None)


class UpToDateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        for name in ('CONFIG_DIRECTORY', 'UNIT_DIRECTORY'):
            patcher = mock.patch.object(object_cache, name, self.directory)
            patcher.start()
            self.addCleanup(patcher.stop)
        object_cache.config_path('shop').write_text(object_cache.redis_config('shop'))
        object_cache.unit_path('shop').write_text(object_cache.systemd_unit('shop'))

    def up_to_date(self, constants):
        with mock.patch.object(object_cache, 'configured_constants', return_value=constants):
            return object_cache.up_to_date('shop', WP)

    def test_current_files_and_constants(self):
        self.assertTrue(self.up_to_date(current_constants()))

    def test_a_cache_installed_before_the_background_flush_is_out_of_date(self):
        config = object_cache.redis_config('shop').replace('lazyfree-lazy-user-flush yes\n', '')
        object_cache.config_path('shop').write_text(config)
        self.assertFalse(self.up_to_date(current_constants()))

    def test_a_changed_service_file_is_out_of_date(self):
        object_cache.unit_path('shop').write_text(object_cache.systemd_unit('shop').replace('256M', '512M'))
        self.assertFalse(self.up_to_date(current_constants()))

    def test_missing_daemon_files_are_out_of_date(self):
        object_cache.config_path('shop').unlink()
        self.assertFalse(self.up_to_date(current_constants()))

    def test_a_missing_or_different_constant_is_out_of_date(self):
        self.assertFalse(self.up_to_date(current_constants(WP_REDIS_GRACEFUL=None)))
        self.assertFalse(self.up_to_date(current_constants(WP_REDIS_READ_TIMEOUT=1)))
        # Only the exact value this checkout writes counts, not an equivalent one.
        self.assertFalse(self.up_to_date(current_constants(WP_REDIS_GRACEFUL=1)))

    def test_the_prefix_must_belong_to_the_website(self):
        self.assertFalse(self.up_to_date(current_constants(WP_REDIS_PREFIX=None)))
        self.assertFalse(self.up_to_date(current_constants(WP_REDIS_PREFIX='other:' + 'a' * 32 + ':')))

    def test_an_unreadable_wp_config_is_out_of_date_not_current(self):
        failure = subprocess.CalledProcessError(1, WP)
        with mock.patch.object(object_cache, 'configured_constants', side_effect=failure):
            self.assertFalse(object_cache.up_to_date('shop', WP))

class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.installer = load_installer()
        self.calls = []
        for name in ('configure_wordpress', 'write_daemon', 'start_daemon', 'check'):
            patcher = mock.patch.object(self.installer, name,
                                        side_effect=lambda *args, name=name, **kwargs: self.calls.append(name))
            patcher.start()
            self.addCleanup(patcher.stop)

    def update(self, current, daemon_files):
        with mock.patch.object(object_cache, 'up_to_date', return_value=current), \
                mock.patch.object(object_cache, 'daemon_files_current', return_value=daemon_files), \
                mock.patch('builtins.print'):
            self.installer.update('shop', WP)

    def test_current_settings_change_nothing(self):
        self.update(current=True, daemon_files=True)
        self.assertEqual(self.calls, [])

    def test_wordpress_falls_back_before_redis_restarts(self):
        self.update(current=False, daemon_files=False)
        self.assertEqual(self.calls, ['configure_wordpress', 'write_daemon', 'start_daemon', 'check'])

    def test_only_constants_changed_keeps_redis_running(self):
        self.update(current=False, daemon_files=True)
        self.assertEqual(self.calls, ['configure_wordpress', 'check'])

    def test_the_key_prefix_is_kept_on_update(self):
        installer = load_installer()
        with mock.patch.object(installer, 'run') as run:
            installer.configure_wordpress('shop', WP)
        names = [call.args[0][3] for call in run.call_args_list]
        self.assertNotIn('WP_REDIS_PREFIX', names)
        self.assertIn(['wp', 'config', 'set', 'WP_REDIS_GRACEFUL', 'true', '--raw', '--quiet',
                       "--anchor=require_once ABSPATH . 'wp-settings.php';"], [call.args[0] for call in run.call_args_list])


if __name__ == '__main__':
    unittest.main()
