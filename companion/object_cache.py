"""A website's private Redis object cache, and the settings it runs with.

Each website gets its own Redis daemon on a Unix socket that only the website's user
may use, so emptying one website's cache can never clear another website or the
Companion's own state. WordPress reaches it through the maintained Redis Object Cache
plugin, configured by the wp-config constants below.

This module is the one source of those settings. `install-object-cache.py` writes them,
and guided setup's ready check compares a server with them, so an update that changes a
setting reaches websites installed before it: setup sees the difference and runs the
install again, which brings the existing cache up to date.
"""
import json
from pathlib import Path
import pwd
import subprocess

CONFIG_DIRECTORY = Path('/etc/cloudpanel-companion')
UNIT_DIRECTORY = Path('/etc/systemd/system')


def service(user):
    return 'companion-redis-' + user


def socket(user):
    return '/run/' + service(user) + '/cache.sock'


def config_path(user):
    return CONFIG_DIRECTORY / (service(user) + '.conf')


def unit_path(user):
    return UNIT_DIRECTORY / (service(user) + '.service')


def receipt_path(user):
    return CONFIG_DIRECTORY / ('object-cache-' + user + '.json')


def site_root(user, host):
    """The website's CloudPanel document root."""
    return Path(pwd.getpwnam(user).pw_dir) / 'htdocs' / host


def wp_command(user, host, php):
    """WP-CLI for the website, run as its own user."""
    return ['/usr/sbin/runuser', '-u', user, '--', '/usr/bin/php' + php, '/usr/bin/wp',
            '--path=' + str(site_root(user, host))]


def redis_config(user):
    """The daemon's configuration file. The cache is disposable: nothing is saved to disk."""
    return ''.join(line + '\n' for line in (
        'port 0',
        'bind 127.0.0.1',
        'protected-mode yes',
        'daemonize no',
        'supervised no',
        'unixsocket ' + socket(user),
        'unixsocketperm 770',
        'save ""',
        'appendonly no',
        'maxmemory 128mb',
        'maxmemory-policy allkeys-lru',
        # The plugin empties the cache with FLUSHDB. Run in the foreground, Redis answers
        # no request until every key is deleted (0.3 s for 50,000 keys, longer than
        # WordPress waits for a reply). In the background it answers at once and frees
        # the memory afterwards.
        'lazyfree-lazy-user-flush yes',
        'logfile ""',
    ))


def systemd_unit(user):
    """The daemon's service: the redis account, in the website's group for the socket."""
    return '''[Unit]
Description=Private WordPress object cache for ''' + user + '''
After=network.target
[Service]
User=redis
Group=''' + user + '''
RuntimeDirectory=''' + service(user) + '''
RuntimeDirectoryMode=0750
ExecStart=/usr/bin/redis-server ''' + str(config_path(user)) + '''
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
MemoryMax=256M
TasksMax=16
UMask=0007
[Install]
WantedBy=multi-user.target
'''


def wordpress_settings(user):
    """The plugin's wp-config constants, apart from the key prefix chosen at install."""
    return {
        'WP_REDIS_SCHEME': 'unix',
        'WP_REDIS_PATH': socket(user),
        'WP_REDIS_CLIENT': 'phpredis',
        'WP_REDIS_DATABASE': 0,
        # A local cache answers in microseconds; one that takes longer is stuck, and
        # the request should not wait for it.
        'WP_REDIS_TIMEOUT': 0.2,
        'WP_REDIS_READ_TIMEOUT': 0.2,
        # When Redis cannot answer, the request carries on with the database instead
        # of ending on the plugin's "Error establishing a Redis connection" screen.
        'WP_REDIS_GRACEFUL': True,
    }


def php_literal(value):
    """`value` as PHP source, for `wp config set --raw`."""
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return "'" + value.replace('\\', '\\\\').replace("'", "\\'") + "'"
    raise TypeError('Unsupported wp-config value: ' + type(value).__name__)


def configured_constants(wp):
    """The website's wp-config constants as WP-CLI reads them (values typed, never printed)."""
    result = subprocess.run(wp + ['config', 'list', '--format=json', '--fields=name,value,type', '--quiet'],
                            capture_output=True, timeout=60, check=True)
    return {item['name']: item['value'] for item in json.loads(result.stdout)
            if item['type'] == 'constant'}


def daemon_files_current(user):
    """Whether the daemon's configuration and service files are this checkout's."""
    try:
        return (config_path(user).read_text() == redis_config(user)
                and unit_path(user).read_text() == systemd_unit(user))
    except OSError:
        return False


def up_to_date(user, wp):
    """Whether the daemon's files and the website's constants match this checkout.

    The key prefix is not compared: it is chosen once per install, so only its presence is.
    """
    if not daemon_files_current(user):
        return False
    try:
        constants = configured_constants(wp)
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    wanted = wordpress_settings(user)
    return (str(constants.get('WP_REDIS_PREFIX', '')).startswith(user + ':')
            and all(name in constants and constants[name] == value and type(constants[name]) is type(value)
                    for name, value in wanted.items()))
