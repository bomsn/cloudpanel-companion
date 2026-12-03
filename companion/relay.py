"""Allowlisted staging HTTPS and private email capture over a Unix socket.

The website retains its kernel outbound deny. This separate unprivileged
identity can send only operator-approved HTTPS requests. DNS answers are
validated and the chosen public address is pinned through verified TLS.
"""
import argparse
import base64
from email.utils import getaddresses
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import urljoin, urlsplit
from .monitor import private_json
from .staging import HOSTNAME
from .staging_defaults import SAFE_GROUPS, safe_rules

REQUEST_LIMIT = 1024 * 1024
BODY_LIMIT = 512 * 1024
RESPONSE_LIMIT = 2 * 1024 * 1024
# A package download (a plugin, theme or translation) streams to a file instead of a
# response body. The largest commercial plugin packages are tens of megabytes.
DOWNLOAD_LIMIT = 256 * 1024 * 1024
DOWNLOAD_SECONDS = 300
# A request waits as long as the plugin asked (WordPress's `timeout` argument), up to this.
# Licence activations can take several seconds on the vendor's side.
REQUEST_SECONDS = 30
REDIRECTS = 5
METHODS = {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'}
# Where staging's requests to its own address go: this server's web server, which serves
# staging on every local address. Its access rules let this one past staging's password.
OWN_ADDRESS = '127.0.0.1'
# A plugins or updates screen checks WordPress.org, each paid plugin's licence server and
# translations together, and a bulk update downloads one package after another. 120 a
# minute covers a bulk update of dozens of plugins and still stops a runaway loop.
REQUESTS_PER_MINUTE = 120
# Relay workers running at once. Each is a short-lived Python process of about 25 MB, and
# with the server they stay within the relay unit's 128 MB (MemoryMax).
WORKERS = 3
POLICY_KEYS = {'mail_enabled', 'mail_recipients', 'http_enabled', 'http_rules', 'webhooks_enabled', 'webhook_rules'}
# What staging does without a test: the default groups' destinations (safe_rules is derived
# from safe_groups) and its scheduled tasks. Each is on unless the operator switches it off.
DEFAULT_KEYS = {'safe_groups', 'safe_rules', 'tasks_enabled'}
# Blocked-request log: distinct destinations kept, how long, and the shortest gap between
# writes of one entry. Reports from staging beyond REPORTS_PER_MINUTE are dropped.
BLOCKED_ENTRIES = 200
BLOCKED_RETENTION = 30 * 86400
BLOCKED_WRITE_INTERVAL = 60
REPORTS_PER_MINUTE = 600
BLOCKED_KEYS = ('kind', 'source_type', 'source', 'label', 'method', 'scheme', 'host', 'path')
BLOCKED_KINDS = ('http', 'webhook', 'failed')
SOURCE_TYPES = {'plugin', 'mu-plugin', 'theme', 'core'}
PATH_SEGMENT = r"[A-Za-z0-9._~!$&'()*+,;=:@-]+"


def socket_path(user):
    """A staging identity's relay socket, inside its relay unit's RuntimeDirectory."""
    return '/run/cloudpanel-companion-relay/' + user + '/transport.sock'


def default_policy(forbidden=frozenset()):
    """Nothing the operator approves is on; the default groups and scheduled tasks are."""
    groups = {key: True for key in SAFE_GROUPS}
    return {'mail_enabled': False, 'mail_recipients': [], 'http_enabled': False,
            'http_rules': [], 'webhooks_enabled': False, 'webhook_rules': [],
            'safe_groups': groups, 'safe_rules': safe_rules(groups, forbidden), 'tasks_enabled': True}


def operator_relay(socket_path, operation, identifier=None):
    """Root's calls to a staging relay: the test inbox and the blocked-request log."""
    if operation not in ('mail_list', 'mail_read', 'blocked_list', 'blocked_clear'):
        raise ValueError('Unsupported relay operation')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(22)
        connection.connect(str(socket_path))
        connection.sendall(json.dumps({'operation': operation, 'id': identifier}).encode() + b'\n')
        with connection.makefile('rb') as stream:
            raw = stream.readline(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024 or not raw.endswith(b'\n'):
        raise ValueError('Invalid inbox response')
    response = json.loads(raw)
    if not response.get('ok'):
        raise ValueError('The staging relay is unavailable')
    return response['result']


def destination(url):
    if not isinstance(url, str) or len(url) > 4096 or any(ord(char) < 33 or ord(char) > 126 for char in url):
        raise ValueError('Use an explicit ASCII HTTPS URL')
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or
            parsed.fragment or parsed.port not in (None, 443) or
            not re.fullmatch(HOSTNAME, parsed.hostname)):
        raise ValueError('Use an HTTPS hostname on port 443 without credentials or fragments')
    path = parsed.path or '/'
    if '%' in path or '\\' in path or any(part in ('.', '..') for part in path.split('/')) or '//' in path:
        raise ValueError('The destination path must be unambiguous')
    return parsed


def normalize_policy(data, forbidden):
    """The policy as saved and enforced. safe_rules is always derived from safe_groups here,
    never taken from the input, so a saved file cannot widen what the groups allow."""
    if not isinstance(data, dict) or not POLICY_KEYS <= set(data) or set(data) - POLICY_KEYS - DEFAULT_KEYS:
        raise ValueError('Supply the complete external test policy')
    result = {}
    for name in ('mail_enabled', 'http_enabled', 'webhooks_enabled'):
        if type(data[name]) is not bool:
            raise ValueError('Explicit enabled states are required')
        result[name] = data[name]
    recipients = data['mail_recipients']
    if not isinstance(recipients, list) or len(recipients) > 10:
        raise ValueError('Choose at most ten test recipients')
    if any(not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9.!#$%&\x27*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}', value) for value in recipients):
        raise ValueError('Use plain test email addresses')
    result['mail_recipients'] = sorted(set(value.lower() for value in recipients))
    if result['mail_enabled'] and not result['mail_recipients']:
        raise ValueError('Choose test recipients before enabling email capture')
    for category in ('http', 'webhook'):
        rules = data[category + '_rules']
        if not isinstance(rules, list) or len(rules) > 20:
            raise ValueError('Choose at most twenty destinations per category')
        normalized = []
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) != {'host', 'path', 'methods'}:
                raise ValueError('Each destination needs its hostname, path and methods')
            if not isinstance(rule['host'], str) or not isinstance(rule['path'], str):
                raise ValueError('Invalid destination')
            parsed = destination('https://' + rule['host'] + rule['path'])
            if parsed.hostname != rule['host'] or parsed.query or parsed.hostname in forbidden:
                raise ValueError('Live commerce sites and ambiguous destinations cannot be test targets')
            if not isinstance(rule['methods'], list) or not rule['methods'] or any(method not in METHODS for method in rule['methods']):
                raise ValueError('Choose explicit HTTP methods')
            normalized.append({'host': parsed.hostname, 'path': parsed.path or '/', 'methods': sorted(set(rule['methods']))})
        enabled = 'http_enabled' if category == 'http' else 'webhooks_enabled'
        if data[enabled] and not normalized:
            raise ValueError('Choose destinations before enabling external tests')
        result[category + '_rules'] = normalized
    # A policy saved before a default existed (safe_groups in 0.7.0, tasks_enabled in 0.8.0),
    # or a group added later, means on, as for a new staging copy.
    groups = data.get('safe_groups', {})
    if not isinstance(groups, dict) or set(groups) - set(SAFE_GROUPS) or any(type(value) is not bool for value in groups.values()):
        raise ValueError('Choose each default group by name and state')
    result['safe_groups'] = {key: groups.get(key, True) for key in SAFE_GROUPS}
    result['safe_rules'] = safe_rules(result['safe_groups'], forbidden)
    if type(data.get('tasks_enabled', True)) is not bool:
        raise ValueError('Explicit enabled states are required')
    result['tasks_enabled'] = data.get('tasks_enabled', True)
    return result


def load_policy(path, forbidden):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 65536:
            raise ValueError('External policy must be operator-owned')
        return normalize_policy(json.load(stream), forbidden)


def permitted(policy, url, method):
    parsed = destination(url)
    if method not in METHODS:
        return False
    rules = ((policy['http_rules'] if policy['http_enabled'] else []) +
             (policy['webhook_rules'] if policy['webhooks_enabled'] else []) + policy['safe_rules'])
    for rule in rules:
        prefix = rule['path'].rstrip('/')
        # HEAD reads what GET reads, without the body; WP-CLI checks a package this way.
        allowed = method in rule['methods'] or (method == 'HEAD' and 'GET' in rule['methods'])
        if parsed.hostname == rule['host'] and allowed and ((parsed.path or '/') == prefix or (parsed.path or '/').startswith(prefix + '/')):
            return True
    return False


def public_addresses(host):
    addresses = list(dict.fromkeys(answer[4][0] for answer in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)))
    if not addresses or len(addresses) > 20:
        raise ValueError('Unsupported destination DNS answer')
    for address in addresses:
        value = ipaddress.ip_address(address)
        mapped = isinstance(value, ipaddress.IPv6Address) and value.ipv4_mapped is not None
        if not value.is_global or value.is_multicast or value.is_reserved or value.is_unspecified or mapped:
            raise ValueError('Private and special-use destinations are forbidden')
    return addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, address, timeout):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, 443), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class RedirectRefused(ValueError):
    """A download redirected to an address staging may not reach. The address goes back to
    staging, which reports it as a blocked request the operator can allow."""

    def __init__(self, url):
        super().__init__('The download was redirected to a destination that is not enabled')
        self.url = url


def request_headers(headers):
    """The caller's headers without connection, length or proxy headers, asking for no compression."""
    if not isinstance(headers, dict) or len(headers) > 50:
        raise ValueError('Invalid request headers')
    blocked = {'host', 'connection', 'content-length', 'transfer-encoding', 'proxy-authorization', 'proxy-connection', 'upgrade', 'trailer', 'te'}
    clean, seen = {}, set()
    for key, value in headers.items():
        if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9!#$%&\x27*+.^_`|~-]{1,128}', key) or
                not isinstance(value, str) or len(value) > 8192 or any(ord(char) < 32 or ord(char) > 126 for char in value)):
            raise ValueError('Invalid request header')
        if key.lower() in seen:
            raise ValueError('Duplicate request header')
        seen.add(key.lower())
        if key.lower() not in blocked | {'accept-encoding'}:
            clean[key] = value
    if sum(len(key) + len(value) for key, value in clean.items()) > 32768:
        raise ValueError('Request headers exceed the limit')
    clean['Accept-Encoding'] = 'identity'
    return clean


def request_seconds(request):
    """The caller's timeout (staging always sends WordPress's), between 1 and REQUEST_SECONDS."""
    value = request.get('timeout')
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError('Invalid request timeout')
    return min(max(float(value), 1.0), REQUEST_SECONDS)


def open_response(parsed, method, headers, body, timeout, address=None):
    """Send one request to a validated public address of the host (or to `address`, staging's
    own on this server) and read its status and headers, waiting at most `timeout` seconds to
    connect and for each read."""
    connection = PinnedHTTPS(parsed.hostname, address or public_addresses(parsed.hostname)[0], timeout)
    try:
        path = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        if sum(len(key) + len(value) for key, value in response.getheaders()) > 32768:
            raise ValueError('External response headers exceed the limit')
        return connection, response
    except BaseException:
        connection.close()
        raise


def identity_encoded(response):
    if response.getheader('Content-Encoding', 'identity').lower() not in ('', 'identity'):
        raise ValueError('The approved endpoint ignored the identity encoding request')


def body_blocks(connection, response, limit, deadline):
    """The response body in blocks, failing past `limit` bytes or the deadline. Slow
    streaming peers cannot extend a request forever with tiny chunks."""
    length = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('External response deadline exceeded')
        if connection.sock:
            connection.sock.settimeout(min(5, remaining))
        block = response.read1(min(65536, limit + 1 - length))
        if not block:
            return
        length += len(block)
        if length > limit:
            raise ValueError('External response exceeds the limit')
        yield block


def request_https(policy, request, staging_host):
    """One request for staging. A request to staging's own address (a plugin starting its
    background queue, WordPress's loopback check) never leaves the server: it goes to this
    server's web server, and only while staging's scheduled tasks are on, the switch that
    governs its background work."""
    url, method = request.get('url'), request.get('method')
    parsed = destination(url)
    own = parsed.hostname == staging_host
    if own and not (policy['tasks_enabled'] and method in METHODS):
        raise ValueError("Staging reaches its own address only while its scheduled tasks are on")
    if not own and not permitted(policy, url, method):
        raise ValueError('This destination and method are not enabled for staging')
    headers = request_headers(request.get('headers', {}))
    body = base64.b64decode(request.get('body', ''), validate=True)
    if len(body) > BODY_LIMIT:
        raise ValueError('Request body exceeds the limit')
    seconds = request_seconds(request)
    deadline = time.monotonic() + seconds
    connection, response = open_response(parsed, method, headers, body, seconds, OWN_ADDRESS if own else None)
    try:
        content = b''.join(body_blocks(connection, response, RESPONSE_LIMIT, deadline))
        identity_encoded(response)
        return {'status': response.status, 'reason': response.reason[:128],
                'headers': response.getheaders(), 'body': base64.b64encode(content).decode()}
    finally:
        connection.close()


def reachable(policy, url):
    try:
        return permitted(policy, url, 'GET')
    except ValueError:
        return False


def download_https(policy, request):
    """A package download: yields the final response's status and headers, then its body in
    blocks. A redirect is followed, at most REDIRECTS times, only to an address the policy
    allows; any other target fails the download and is named in the error."""
    url = request.get('url')
    if request.get('method') != 'GET' or not permitted(policy, url, 'GET'):
        raise ValueError('This destination and method are not enabled for staging')
    if request.get('body', ''):
        raise ValueError('A download sends no request body')
    headers = request_headers(request.get('headers', {}))
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    for _ in range(REDIRECTS + 1):
        if time.monotonic() > deadline:
            raise TimeoutError('External response deadline exceeded')
        parsed = destination(url)
        connection, response = open_response(parsed, 'GET', headers, b'', min(REQUEST_SECONDS, deadline - time.monotonic()))
        try:
            location = response.getheader('Location')
            if response.status in (301, 302, 303, 307, 308) and location:
                target = urljoin(url, location)
                if len(target) > 4096 or any(ord(char) < 33 or ord(char) > 126 for char in target):
                    raise ValueError('The download was redirected to an invalid address')
                if not reachable(policy, target):
                    raise RedirectRefused(target)
                if destination(target).hostname != parsed.hostname:
                    # Credentials in headers belong to the host they were sent to.
                    headers = {key: value for key, value in headers.items() if key.lower() not in ('authorization', 'cookie')}
                url = target
                continue
            identity_encoded(response)
            length = response.getheader('Content-Length', '')
            if length.isdigit() and int(length) > DOWNLOAD_LIMIT:
                raise ValueError('The download exceeds the size limit')
            yield {'status': response.status, 'reason': response.reason[:128], 'headers': response.getheaders(), 'url': url}
            yield from body_blocks(connection, response, DOWNLOAD_LIMIT, deadline)
            return
        finally:
            connection.close()
    raise ValueError('The download was redirected too many times')


def stream_download(policy, request, output):
    """The worker's side of a download: a JSON header line, then the body in frames of an
    8-digit hexadecimal length and that many bytes, ending with a zero-length frame. A
    stream that stops without the end frame is incomplete, and staging discards it."""
    parts = download_https(policy, request)
    header = next(parts)
    output.write(json.dumps({'ok': True, 'result': header}).encode() + b'\n')
    try:
        for block in parts:
            output.write(b'%08x' % len(block) + block)
        output.write(b'00000000')
        output.flush()
    except Exception:
        raise SystemExit(1)


def capture_mail(policy, request, inbox):
    if not policy['mail_enabled']:
        raise ValueError('Test email capture is disabled')
    recipients = request.get('recipients')
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= 10 or any(not isinstance(value, str) for value in recipients):
        raise ValueError('Invalid test recipients')
    parsed = getaddresses(recipients)
    if len(parsed) != len(recipients) or any(address.lower() not in policy['mail_recipients'] for _, address in parsed):
        raise ValueError('Every recipient must be an approved test address')
    subject, body = request.get('subject'), request.get('body')
    if not isinstance(subject, str) or len(subject) > 255 or any(char in subject for char in '\r\n') or not isinstance(body, str) or len(body.encode()) > BODY_LIMIT:
        raise ValueError('Invalid test email content')
    inbox.mkdir(mode=0o700, exist_ok=True)
    identifier = str(time.time_ns()) + '-' + secrets.token_hex(8)
    encoded = json.dumps({'id': identifier, 'captured_at': int(time.time()), 'recipients': recipients, 'subject': subject, 'body': body}).encode()
    existing = sorted(inbox.glob('*.json'), key=lambda path: path.name)
    # Bound storage before adding the message; website identities cannot write
    # this directory, and contents are displayed as escaped text by the UI.
    total = sum(path.stat().st_size for path in existing)
    while existing and (len(existing) >= 50 or total + len(encoded) > 8 * 1024 * 1024):
        oldest = existing.pop(0)
        total -= oldest.stat().st_size
        oldest.unlink()
    path = inbox / (identifier + '.json')
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    return {'captured': True, 'id': identifier}


def blocked_entry(report):
    """Validate a staging report of a blocked request, or of an allowed one that failed in
    the relay (kind 'failed'). It names where the request was going and which code made it;
    it never carries a query string, body, header or credential."""
    if not isinstance(report, dict) or set(report) != set(BLOCKED_KEYS) or any(not isinstance(report[key], str) for key in BLOCKED_KEYS):
        raise ValueError('Invalid blocked-request report')
    if report['kind'] not in BLOCKED_KINDS or report['source_type'] not in SOURCE_TYPES:
        raise ValueError('Invalid blocked-request source')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', report['source']):
        raise ValueError('Invalid blocked-request source')
    if not report['label'] or len(report['label']) > 100 or any(ord(char) < 32 or ord(char) == 127 for char in report['label']):
        raise ValueError('Invalid blocked-request label')
    if not re.fullmatch(r'[A-Z]{1,10}', report['method']) or report['scheme'] not in ('http', 'https'):
        raise ValueError('Invalid blocked-request method')
    if not re.fullmatch(r'(?:[a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\])(?::[0-9]{1,5})?', report['host']):
        raise ValueError('Invalid blocked-request host')
    path = report['path']
    if (not re.fullmatch('/(?:' + PATH_SEGMENT + '(?:/' + PATH_SEGMENT + ')?)?', path) or
            any(part in ('.', '..') for part in path.split('/'))):
        raise ValueError('Invalid blocked-request path')
    return {key: report[key] for key in BLOCKED_KEYS}


class BlockedLog:
    """Requests staging controls refused, one entry per source, method and destination.

    Kept in the relay's private state, which the website's user cannot write, and bounded:
    at most BLOCKED_ENTRIES entries, none older than BLOCKED_RETENTION. Counts change in
    memory on every report; the file is rewritten when an entry first appears, and with an
    entry's later counts at most once a minute.
    """

    def __init__(self, path):
        self.path = path
        self.entries = {}
        self.written = {}
        self.reports = []
        try:
            with path.open() as stream:
                saved = json.load(stream)
            for entry in saved if isinstance(saved, list) else []:
                value = {**blocked_entry({key: entry[key] for key in BLOCKED_KEYS}),
                         'count': int(entry['count']), 'first_seen': int(entry['first_seen']), 'last_seen': int(entry['last_seen'])}
                self.entries[self.key(value)] = value
        except (OSError, ValueError, KeyError, TypeError):
            self.entries = {}

    @staticmethod
    def key(entry):
        return '|'.join(entry[name] for name in ('kind', 'source', 'method', 'scheme', 'host', 'path'))

    def prune(self, now):
        for key in [key for key, entry in self.entries.items() if now - entry['last_seen'] > BLOCKED_RETENTION]:
            del self.entries[key]
            self.written.pop(key, None)

    def record(self, report, now):
        entry = blocked_entry(report)
        self.reports = [value for value in self.reports if now - value < 60]
        if len(self.reports) >= REPORTS_PER_MINUTE:
            return {'recorded': False}
        self.reports.append(now)
        self.prune(now)
        key = self.key(entry)
        if key in self.entries:
            self.entries[key]['count'] += 1
            self.entries[key]['last_seen'] = int(now)
            # A plugin that repeats the same request keeps counting but writes rarely.
            if now - self.written.get(key, 0) < BLOCKED_WRITE_INTERVAL:
                return {'recorded': True}
        else:
            if len(self.entries) >= BLOCKED_ENTRIES:
                oldest = min(self.entries, key=lambda name: self.entries[name]['last_seen'])
                del self.entries[oldest]
                self.written.pop(oldest, None)
            self.entries[key] = {**entry, 'count': 1, 'first_seen': int(now), 'last_seen': int(now)}
        self.save(now)
        return {'recorded': True}

    def listing(self, now):
        self.prune(now)
        if any(now - self.written.get(key, 0) >= BLOCKED_WRITE_INTERVAL for key in self.entries):
            self.save(now)
        return sorted(self.entries.values(), key=lambda entry: entry['last_seen'], reverse=True)

    def clear(self, now):
        self.entries, self.written = {}, {}
        self.save(now)

    def save(self, now):
        temporary = self.path.with_name('.' + self.path.name + '-' + secrets.token_hex(8))
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(list(self.entries.values()), stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.path)
        self.written = {key: now for key in self.entries}


class Relay:
    """Answers staging's requests and root's inbox and log calls, several connections at once.

    A download holds its connection for minutes, so the server is threaded: the rate limit and
    the blocked-request log are shared under one lock, and at most WORKERS workers run.
    """

    COMMAND = [sys.executable, '-m', 'companion.relay', '--worker']

    def __init__(self, configuration, state):
        self.configuration, self.state = configuration, state
        self.events = []
        self.blocked = BlockedLog(state / 'blocked.json')
        self.lock = threading.Lock()
        self.workers = threading.BoundedSemaphore(WORKERS)

    def admit(self):
        """Count one staging request against the rate limit, then take a worker slot."""
        with self.lock:
            now = time.monotonic()
            self.events = [value for value in self.events if now - value < 60]
            if len(self.events) >= REQUESTS_PER_MINUTE:
                raise ValueError('Staging external requests are limited per minute')
            self.events.append(now)
        if not self.workers.acquire(timeout=2):
            raise ValueError('The staging relay is busy')

    def task(self, request):
        return json.dumps({'configuration': self.configuration, 'state': str(self.state), 'request': request}).encode()

    def action(self, uid, request):
        config = self.configuration
        if uid == config['staging_uid'] and request.get('operation') == 'blocked':
            # A report needs no network or worker and doesn't count as a test request.
            with self.lock:
                return self.blocked.record(request.get('entry'), time.time())
        if uid == config['staging_uid']:
            self.admit()
            try:
                # A child deadline also bounds DNS, TLS and a peer trickling bytes.
                # The worker shares this unprivileged identity, not root or PHP.
                result = subprocess.run(self.COMMAND, input=self.task(request), capture_output=True,
                                        timeout=REQUEST_SECONDS + 5, cwd='/opt/cloudpanel-companion')
            finally:
                self.workers.release()
            if result.returncode or len(result.stdout) > 4 * 1024 * 1024:
                raise ValueError('External test worker failed')
            response = json.loads(result.stdout)
            if not response.get('ok'):
                raise ValueError('External test worker refused the request')
            return response['result']
        elif uid == 0 and request.get('operation') == 'mail_list':
            inbox = self.state / 'mail'
            messages = []
            for path in sorted(inbox.glob('*.json'), reverse=True)[:50]:
                with path.open() as stream:
                    value = json.load(stream)
                    value.pop('body', None)
                    messages.append(value)
            return {'messages': messages}
        elif uid == 0 and request.get('operation') == 'blocked_list':
            with self.lock:
                return {'entries': self.blocked.listing(time.time())}
        elif uid == 0 and request.get('operation') == 'blocked_clear':
            with self.lock:
                self.blocked.clear(time.time())
            return {'cleared': True}
        elif uid == 0 and request.get('operation') == 'mail_read':
            identifier = request.get('id', '')
            if not isinstance(identifier, str) or not re.fullmatch(r'[0-9]{10,30}-[a-f0-9]{16}', identifier):
                raise ValueError('Invalid message identity')
            with (self.state / 'mail' / (identifier + '.json')).open() as stream:
                return json.load(stream)
        raise ValueError('This operation is not available to this Unix identity')

    def download(self, request, output):
        """Run a download worker and copy its stream to staging: the JSON header line, then
        the framed body. Failures before the header line raise; after it, the stream just
        ends early and staging, missing the end frame, discards the file."""
        self.admit()
        try:
            worker = subprocess.Popen(self.COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, cwd='/opt/cloudpanel-companion')
            # The worker keeps its own deadline; this one also bounds DNS and a stalled worker.
            timer = threading.Timer(DOWNLOAD_SECONDS + 15, worker.kill)
            timer.start()
            try:
                worker.stdin.write(self.task(request))
                worker.stdin.close()
                line = worker.stdout.readline(131072 + 1)
                if len(line) > 131072 or not line.endswith(b'\n'):
                    raise ValueError('External test worker failed')
                response = json.loads(line)
                if response.get('ok') is not True:
                    if isinstance(response.get('redirect'), str):
                        raise RedirectRefused(response['redirect'])
                    raise ValueError('External test worker refused the request')
                try:
                    output.write(line)
                    while block := worker.stdout.read1(65536):
                        output.write(block)
                    output.flush()
                except OSError:
                    # Staging stopped reading; the worker is stopped below.
                    pass
            finally:
                timer.cancel()
                worker.kill()
                worker.wait()
                worker.stdout.close()
        finally:
            self.workers.release()


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state', type=Path)
    parser.add_argument('--socket', type=Path)
    arguments = parser.parse_args()
    if arguments.worker:
        try:
            if os.geteuid() == 0:
                raise ValueError('A relay worker cannot run as root')
            raw = sys.stdin.buffer.read(REQUEST_LIMIT + 65536 + 1)
            if len(raw) > REQUEST_LIMIT + 65536:
                raise ValueError('Worker input too large')
            task = json.loads(raw)
            policy = load_policy(Path(task['configuration']['policy_path']), set(task['configuration']['forbidden_hosts']))
            if task['request'].get('operation') == 'http' and task['request'].get('download') is True:
                stream_download(policy, task['request'], sys.stdout.buffer)
                return
            if task['request'].get('operation') == 'http':
                result = request_https(policy, task['request'], task['configuration']['staging_host'])
            elif task['request'].get('operation') == 'mail':
                result = capture_mail(policy, task['request'], Path(task['state']) / 'mail')
            else:
                raise ValueError('Unsupported test request')
            print(json.dumps({'ok': True, 'result': result}))
        except RedirectRefused as error:
            print(json.dumps({'ok': False, 'redirect': error.url}))
            raise SystemExit(1)
        except Exception:
            print(json.dumps({'ok': False}))
            raise SystemExit(1)
        return
    if not arguments.config or not arguments.state or not arguments.socket:
        parser.error('Server requires configuration, state and socket paths')
    config = private_json(arguments.config)
    if (os.geteuid() == 0 or arguments.state.is_symlink() or arguments.state.stat().st_mode & 0o077 or
            arguments.state.stat().st_uid != os.geteuid() or
            type(config.get('staging_uid')) is not int or config['staging_uid'] < 1000):
        raise ValueError('Relay requires its own unprivileged identity and private state')
    relay = Relay(config, arguments.state)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(20)
            _, uid, _ = struct.unpack('3i', self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid not in (0, config['staging_uid']):
                return
            refused = 'The staging relay refused or could not complete this test request.'
            try:
                raw = self.rfile.readline(REQUEST_LIMIT + 1)
                if len(raw) > REQUEST_LIMIT or not raw.endswith(b'\n'):
                    raise ValueError('Invalid relay request size')
                request = json.loads(raw)
                if uid == config['staging_uid'] and request.get('operation') == 'http' and request.get('download') is True:
                    relay.download(request, self.wfile)
                    return
                response = {'ok': True, 'result': relay.action(uid, request)}
            except RedirectRefused as error:
                response = {'ok': False, 'error': refused, 'redirect': error.url}
            except Exception:
                response = {'ok': False, 'error': refused}
            try:
                self.wfile.write(json.dumps(response).encode() + b'\n')
            except (BrokenPipeError, ConnectionResetError):
                # A blocked-request report waits only briefly and may have gone already.
                pass

    if arguments.socket.exists():
        if not arguments.socket.is_socket():
            raise ValueError('Relay socket is occupied')
        arguments.socket.unlink()
    with Server(str(arguments.socket), Handler) as server:
        os.chmod(arguments.socket, 0o660)
        server.serve_forever()


if __name__ == '__main__':
    main()
