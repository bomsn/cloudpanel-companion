"""Destinations staging may reach by default, and package downloads through the relay."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from companion import relay
from companion.operations import Operations
from companion.relay import (Relay, RedirectRefused, default_policy, download_https, load_policy, normalize_policy,
                             permitted, request_https, request_seconds, stream_download)
from companion.staging_defaults import SAFE_GROUPS

LIVE = {'shop.example.com', 'stg.example.com'}


def saved_before_groups():
    """A policy file as releases before the default groups wrote it."""
    return {'mail_enabled': False, 'mail_recipients': [], 'http_enabled': True,
            'http_rules': [{'host': 'api.example.com', 'path': '/v3', 'methods': ['GET']}],
            'webhooks_enabled': False, 'webhook_rules': []}


class DefaultGroupTests(unittest.TestCase):
    def test_routine_update_and_licence_traffic_is_allowed_by_default(self):
        policy = normalize_policy(default_policy(), LIVE)
        for method, url in [('POST', 'https://api.wordpress.org/plugins/update-check/1.1/'),
                            ('GET', 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information'),
                            ('GET', 'https://downloads.wordpress.org/plugin/example.1.0.zip'),
                            ('GET', 'https://downloads.wordpress.org/translation/plugin/example/1.0/fr_FR.zip'),
                            ('GET', 'https://wordpress.org/news/feed/'), ('GET', 'https://planet.wordpress.org/feed/'),
                            ('POST', 'https://api.freemius.com/v1/plugins/1/installs.json'),
                            ('PUT', 'https://api.freemius.com/v1/installs/1.json'),
                            ('POST', 'https://wp.freemius.com/action/service/'),
                            ('GET', 'https://woocommerce.com/wp-json/wccom/updates/1.0/check'),
                            ('POST', 'https://my.elementor.com/api/v2/license/activate'),
                            ('POST', 'https://connect.advancedcustomfields.com/v2/plugins/update-check'),
                            ('GET', 'https://public-api.wordpress.com/wpcom/v2/wcpay/incentives'),
                            ('GET', 'https://update.yithemes.com/plugin-xml.php'),
                            ('GET', 'https://api.crocoblock.com/?ct_api_action=get_plugins'),
                            ('GET', 'https://webappick.com/wp-json/wp/v2/posts'),
                            ('GET', 'https://downloads.carticy.com/store-locator/places/v1/manifest.json'),
                            ('GET', 'https://downloads.carticy.com/store-locator/places/v1/GB.25c292fd2b8ad21a.json.gz')]:
            with self.subTest(url=url):
                self.assertTrue(permitted(policy, url, method))

    def test_everything_else_stays_blocked(self):
        policy = normalize_policy(default_policy(), LIVE)
        for method, url in [('POST', 'https://downloads.wordpress.org/plugin/example.zip'),
                            ('GET', 'https://wordpress.org/plugins/example/'),
                            ('DELETE', 'https://api.freemius.com/v1/installs/1.json'),
                            ('GET', 'https://api.cloudflare.com/client/v4/zones'),
                            ('POST', 'https://public-api.wordpress.com/wpcom/v2/sites'),
                            ('GET', 'https://public-api.wordpress.com/rest/v1.1/me'),
                            ('GET', 'https://webappick.com/checkout/'),
                            ('POST', 'https://downloads.carticy.com/store-locator/places/v1/manifest.json'),
                            ('GET', 'https://downloads.carticy.com/plugins/example.zip'),
                            ('POST', 'https://api.indexnow.org/indexnow'),
                            ('GET', 'https://pixel.wp.com/t.gif'),
                            ('POST', 'https://api.stripe.com/v1/charges'),
                            ('POST', 'https://api.createsend.com/api/v3.3/subscribers'),
                            ('GET', 'https://evil-wordpress.org/'), ('GET', 'https://shop.example.com/')]:
            with self.subTest(url=url):
                self.assertFalse(permitted(policy, url, method))

    def test_groups_switch_off_independently(self):
        policy = normalize_policy({**default_policy(), 'safe_groups': {'wordpress': True, 'vendors': False}}, LIVE)
        self.assertEqual(policy['safe_groups'], {'wordpress': True, 'vendors': False})
        self.assertTrue(permitted(policy, 'https://api.wordpress.org/core/version-check/1.7/', 'GET'))
        self.assertFalse(permitted(policy, 'https://api.freemius.com/v1/plugins.json', 'GET'))

    def test_policies_saved_before_the_groups_have_them_all_on(self):
        policy = normalize_policy(saved_before_groups(), LIVE)
        self.assertEqual(policy['safe_groups'], {key: True for key in SAFE_GROUPS})
        self.assertEqual(policy['http_rules'], saved_before_groups()['http_rules'])
        self.assertTrue(permitted(policy, 'https://downloads.wordpress.org/plugin/example.zip', 'GET'))
        # A group missing from a saved file is on, as for a new staging copy.
        self.assertTrue(normalize_policy({**saved_before_groups(), 'safe_groups': {'vendors': False}}, LIVE)['safe_groups']['wordpress'])

    def test_saved_rules_are_derived_never_trusted(self):
        policy = default_policy()
        policy['safe_rules'] = [{'host': 'attacker.example.net', 'path': '/', 'methods': ['POST']}]
        normalized = normalize_policy(policy, LIVE)
        self.assertNotIn('attacker.example.net', [rule['host'] for rule in normalized['safe_rules']])
        self.assertFalse(permitted(normalized, 'https://attacker.example.net/', 'POST'))

    def test_scheduled_tasks_are_on_by_default_and_keep_the_saved_switch(self):
        self.assertTrue(normalize_policy(default_policy(), LIVE)['tasks_enabled'])
        self.assertTrue(normalize_policy(saved_before_groups(), LIVE)['tasks_enabled'])
        self.assertFalse(normalize_policy({**default_policy(), 'tasks_enabled': False}, LIVE)['tasks_enabled'])
        for value in ('yes', 1, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_policy({**default_policy(), 'tasks_enabled': value}, LIVE)

    def test_group_states_are_validated(self):
        for groups in ({'unknown': True}, {'wordpress': 'yes'}, ['wordpress'], {'vendors': 1}):
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                normalize_policy({**default_policy(), 'safe_groups': groups}, LIVE)
        with self.assertRaises(ValueError):
            normalize_policy({**default_policy(), 'other': True}, LIVE)

    def test_the_live_website_is_never_a_default_destination(self):
        policy = normalize_policy(default_policy(), LIVE | {'woocommerce.com'})
        self.assertNotIn('woocommerce.com', [rule['host'] for rule in policy['safe_rules']])
        self.assertNotIn('woocommerce.com', [rule['host'] for rule in default_policy({'woocommerce.com'})['safe_rules']])

    def test_an_old_policy_file_loads_and_is_saved_in_the_current_form(self):
        with tempfile.NamedTemporaryFile('w', suffix='.json') as stream, \
                mock.patch('os.fstat', return_value=mock.Mock(st_mode=0o100640, st_uid=0, st_size=200)):
            json.dump(saved_before_groups(), stream)
            stream.flush()
            policy = load_policy(Path(stream.name), LIVE)
        self.assertEqual(set(policy), relay.POLICY_KEYS | relay.DEFAULT_KEYS)
        self.assertTrue(policy['tasks_enabled'])
        self.assertEqual(normalize_policy(json.loads(json.dumps(policy)), LIVE), policy)


class FakeResponse:
    def __init__(self, status, headers=(), body=b''):
        self.status, self.reason, self.headers, self.body = status, 'Reason', list(headers), io.BytesIO(body)

    def getheader(self, name, default=None):
        return next((value for key, value in self.headers if key.lower() == name.lower()), default)

    def getheaders(self):
        return self.headers

    def read1(self, size):
        return self.body.read(min(size, 4096))


class FakeConnection:
    sock = None

    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.policy = normalize_policy(default_policy(), LIVE)
        self.sent = []

    def serve(self, responses):
        """Answer each request in turn, recording the host, path and headers it was sent with."""
        responses = iter(responses)

        def open_response(parsed, method, headers, body, timeout):
            self.sent.append((parsed.hostname, parsed.path, dict(headers)))
            return FakeConnection(), next(responses)
        return mock.patch('companion.relay.open_response', side_effect=open_response)

    def request(self, url='https://api.wordpress.org/plugins/download/example', **headers):
        return {'operation': 'http', 'download': True, 'url': url, 'method': 'GET', 'headers': headers, 'body': ''}

    def test_permitted_redirects_are_followed_and_the_body_streamed(self):
        package = b'PK' + bytes(range(256)) * 100
        with self.serve([FakeResponse(302, [('Location', 'https://downloads.wordpress.org/plugin/example.zip')]),
                         FakeResponse(200, [('Content-Type', 'application/zip')], package)]):
            parts = list(download_https(self.policy, self.request(Authorization='Bearer licence')))
        self.assertEqual(parts[0]['status'], 200)
        self.assertEqual(parts[0]['url'], 'https://downloads.wordpress.org/plugin/example.zip')
        self.assertEqual(b''.join(parts[1:]), package)
        self.assertEqual([sent[0] for sent in self.sent], ['api.wordpress.org', 'downloads.wordpress.org'])
        # A licence header is for the host it was sent to, not the next one.
        self.assertIn('Authorization', self.sent[0][2])
        self.assertNotIn('Authorization', self.sent[1][2])

    def test_a_redirect_to_an_address_staging_may_not_reach_is_refused_and_named(self):
        with self.serve([FakeResponse(302, [('Location', 'https://packages.example.net/example.zip?signature=1')])]), \
                self.assertRaises(RedirectRefused) as refused:
            list(download_https(self.policy, self.request()))
        self.assertEqual(refused.exception.url, 'https://packages.example.net/example.zip?signature=1')
        for location in ('http://downloads.wordpress.org/plugin/example.zip', 'https://shop.example.com/wp-admin/'):
            with self.subTest(location=location), self.serve([FakeResponse(301, [('Location', location)])]), \
                    self.assertRaises(RedirectRefused):
                list(download_https(self.policy, self.request()))

    def test_redirects_are_limited(self):
        loop = [FakeResponse(302, [('Location', '/plugins/download/example')]) for _ in range(relay.REDIRECTS + 1)]
        with self.serve(loop), self.assertRaises(ValueError) as error:
            list(download_https(self.policy, self.request()))
        self.assertNotIsInstance(error.exception, RedirectRefused)
        self.assertEqual(len(self.sent), relay.REDIRECTS + 1)

    def test_the_size_cap_is_enforced_while_streaming_and_from_the_declared_length(self):
        with mock.patch('companion.relay.DOWNLOAD_LIMIT', 10000):
            with self.serve([FakeResponse(200, [], b'x' * 10001)]), self.assertRaises(ValueError):
                list(download_https(self.policy, self.request()))
            with self.serve([FakeResponse(200, [('Content-Length', '10001')], b'')]), self.assertRaises(ValueError):
                next(download_https(self.policy, self.request()))

    def test_only_permitted_gets_without_a_body_are_downloads(self):
        for request in ({**self.request(), 'method': 'POST'}, {**self.request(), 'body': 'eA=='},
                        self.request('https://api.example.net/package.zip')):
            with self.subTest(request=request), self.serve([]), self.assertRaises(ValueError):
                next(download_https(self.policy, request))
        self.assertEqual(self.sent, [])

    def test_the_worker_frames_the_body_and_ends_only_a_complete_stream(self):
        output = io.BytesIO()
        with self.serve([FakeResponse(200, [], b'a' * 70000)]):
            stream_download(self.policy, self.request(), output)
        header, body = output.getvalue().split(b'\n', 1)
        self.assertTrue(json.loads(header)['ok'])
        blocks, offset = [], 0
        while True:
            length = int(body[offset:offset + 8], 16)
            offset += 8
            if not length:
                break
            blocks.append(body[offset:offset + length])
            offset += length
        self.assertEqual(b''.join(blocks), b'a' * 70000)
        self.assertEqual(offset, len(body))
        output = io.BytesIO()
        with mock.patch('companion.relay.DOWNLOAD_LIMIT', 10000), self.serve([FakeResponse(200, [], b'a' * 20000)]), \
                self.assertRaises(SystemExit):
            stream_download(self.policy, self.request(), output)
        self.assertFalse(output.getvalue().endswith(b'00000000'))


class RelayDownloadTests(unittest.TestCase):
    """The relay server copies a download worker's stream to staging."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.relay = Relay({'staging_uid': 1005, 'policy_path': '/unused', 'forbidden_hosts': []}, Path(self.folder.name))
        popen = subprocess.Popen
        # The installed worker runs from the Companion's directory; here it is a stand-in.
        self.patch = mock.patch('companion.relay.subprocess.Popen', side_effect=lambda *a, **k: popen(*a, **{**k, 'cwd': None}))
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.folder.cleanup()

    def worker(self, output):
        self.relay.COMMAND = [sys.executable, '-c', 'import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(%r)' % output]

    def test_a_download_stream_is_copied_whole(self):
        stream = json.dumps({'ok': True, 'result': {'status': 200}}).encode() + b'\n' + b'00000003abc00000000'
        self.worker(stream)
        output = io.BytesIO()
        self.relay.download({'operation': 'http', 'download': True}, output)
        self.assertEqual(output.getvalue(), stream)

    def test_a_refused_redirect_reaches_staging_with_its_target(self):
        self.worker(json.dumps({'ok': False, 'redirect': 'https://cdn.example.net/a.zip'}).encode() + b'\n')
        with self.assertRaises(RedirectRefused) as refused:
            self.relay.download({'operation': 'http', 'download': True}, io.BytesIO())
        self.assertEqual(refused.exception.url, 'https://cdn.example.net/a.zip')
        self.worker(b'{"ok": false}\n')
        with self.assertRaises(ValueError) as error:
            self.relay.download({'operation': 'http', 'download': True}, io.BytesIO())
        self.assertNotIsInstance(error.exception, RedirectRefused)

    def test_downloads_and_requests_share_the_rate_limit_and_free_their_worker_slot(self):
        self.worker(b'{"ok": false}\n')
        for _ in range(relay.WORKERS + 1):
            with self.assertRaises(ValueError):
                self.relay.download({'operation': 'http', 'download': True}, io.BytesIO())
        done = subprocess.CompletedProcess([], 0, stdout=b'{"ok": true, "result": {"status": 200}}')
        with mock.patch('companion.relay.subprocess.run', return_value=done):
            for _ in range(relay.REQUESTS_PER_MINUTE - relay.WORKERS - 1):
                self.relay.action(1005, {'operation': 'http'})
            with self.assertRaises(ValueError):
                self.relay.action(1005, {'operation': 'http'})


class StopKeepsDefaultsTests(unittest.TestCase):
    """Turning all tests off stops tests, not update and licence checks."""

    def setUp(self):
        site = {'host': 'stg.example.com', 'source_host': 'shop.example.com', 'user': 'shopstg',
                'relay_socket': relay.socket_path('shopstg')}
        self.operations = Operations({'sites': {'shop': site}})
        include = 'include /etc/cloudpanel-companion/sites/shopstg-access.conf;'
        self.patches = [mock.patch.object(Path, 'read_text', return_value=include + '\n' + include),
                        mock.patch.object(Path, 'exists', return_value=True), mock.patch.object(Path, 'open', mock.mock_open()),
                        mock.patch('companion.operations.sites_directory'), mock.patch('os.chown'),
                        mock.patch('pwd.getpwnam', return_value=mock.Mock(pw_gid=1005))]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()

    def stop(self, saved):
        with mock.patch('companion.relay.load_policy', **saved), mock.patch('companion.operations.write_private') as write:
            self.operations.action({'site': 'shop', 'operation': 'external_stop', 'actor': 'operator'})
        return json.loads(write.call_args.args[1])

    def test_stop_keeps_the_groups_and_switches_tests_off(self):
        saved = normalize_policy({**saved_before_groups(), 'safe_groups': {'wordpress': True, 'vendors': False},
                                  'tasks_enabled': False}, LIVE)
        written = self.stop({'return_value': saved})
        self.assertEqual((written['http_enabled'], written['safe_groups'], written['tasks_enabled']),
                         (False, {'wordpress': True, 'vendors': False}, False))
        self.assertEqual(written['http_rules'], [])

    def test_stop_with_an_unreadable_policy_switches_the_groups_off_too(self):
        written = self.stop({'side_effect': ValueError('External policy must be operator-owned')})
        self.assertEqual((written['safe_groups'], written['safe_rules'], written['tasks_enabled']),
                         ({'wordpress': False, 'vendors': False}, [], False))


class RequestTimeoutTests(unittest.TestCase):
    def test_the_callers_timeout_is_honoured_within_the_cap(self):
        self.assertEqual(request_seconds({'timeout': 15}), 15.0)
        self.assertEqual(request_seconds({'timeout': 60}), float(relay.REQUEST_SECONDS))
        self.assertEqual(request_seconds({'timeout': 0.1}), 1.0)
        for request in ({}, {'timeout': True}, {'timeout': '5'}, {'timeout': None}, {'timeout': [5]}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                request_seconds(request)

    def test_a_request_waits_as_long_as_the_caller_asked(self):
        waits = []

        def open_response(parsed, method, headers, body, timeout, address=None):
            waits.append(timeout)
            return FakeConnection(), FakeResponse(200, [('X-Api-Server', '1')], b'{}')
        policy = normalize_policy(default_policy(), LIVE)
        with mock.patch('companion.relay.open_response', side_effect=open_response):
            result = request_https(policy, {'url': 'https://api.freemius.com/v1/ping.json', 'method': 'GET',
                                            'headers': {}, 'body': '', 'timeout': 25}, 'stg.example.com')
        self.assertEqual((waits, result['status']), ([25.0], 200))


if __name__ == '__main__':
    unittest.main()
