from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from companion import compression

# CloudPanel's own lines, as its nginx.conf ships them.
CLOUDPANEL = """http {
    gzip on;
    gzip_comp_level 8;
    gzip_types text/plain text/css application/json application/x-javascript text/xml application/xml application/xml+rss text/javascript image/png image/gif image/jpeg application/javascript image/svg+xml;
    brotli on;
    brotli_static on;
    brotli_types text/plain text/css application/json application/x-javascript text/xml application/xml application/xml+rss text/javascript image/png image/gif image/jpeg application/javascript image/svg+xml;
    # gzip_types image/png stays in a comment
}
"""
TEXT_TYPES = ('text/plain text/css application/json application/x-javascript text/xml application/xml application/xml+rss '
              'text/javascript application/javascript image/svg+xml;')


class CompressionTests(unittest.TestCase):
    def test_images_leave_both_lists_and_nothing_else_changes(self):
        result = compression.without_images(CLOUDPANEL)
        self.assertIn('    gzip_types ' + TEXT_TYPES, result)
        self.assertIn('    brotli_types ' + TEXT_TYPES, result)
        self.assertIn('# gzip_types image/png stays in a comment', result)
        self.assertEqual(result.count('\n'), CLOUDPANEL.count('\n'))
        self.assertEqual(compression.without_images(result), result)

    def test_a_list_of_images_only_is_left_as_it_is(self):
        text = 'http {\n    gzip_types image/png;\n}\n'
        self.assertEqual(compression.without_images(text), text)

    def test_install_tests_reloads_and_restores_a_refused_file(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / 'nginx.conf'
            conf.write_text(CLOUDPANEL)
            calls = []

            def run(arguments, **kwargs):
                calls.append(arguments)
                return subprocess.CompletedProcess(arguments, 0, '', '')
            with mock.patch.object(compression, 'NGINX_CONF', conf), mock.patch('subprocess.run', side_effect=run):
                self.assertFalse(compression.ready())
                compression.install()
                self.assertTrue(compression.ready())
                self.assertEqual([call[-1] for call in calls], ['-t', 'nginx'])
                self.assertIn('Images were already', compression.install())

            conf.write_text(CLOUDPANEL)
            refused = lambda arguments, **kwargs: subprocess.CompletedProcess(arguments, 1, '', 'nginx: [emerg] test')
            with mock.patch.object(compression, 'NGINX_CONF', conf), mock.patch('subprocess.run', side_effect=refused), \
                    self.assertRaises(ValueError):
                compression.install()
            self.assertEqual(conf.read_text(), CLOUDPANEL)


if __name__ == '__main__':
    unittest.main()
