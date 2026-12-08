"""Provision a private Redis service and use WordPress's maintained provider.

Never replaces a foreign/existing object-cache drop-in. Provider controls remain
in Redis Object Cache, avoiding a second implementation of its file lifecycle.
Run again on an installed cache, it applies this checkout's settings
(companion/object_cache.py) and keeps the website's key prefix.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import subprocess
import time
from companion import object_cache
from companion.monitor import private_json
from companion.operations import write_private


def run(arguments, **kwargs):
    result = subprocess.run(arguments, capture_output=True, timeout=90, **kwargs)
    if result.returncode:
        raise RuntimeError(Path(arguments[0]).name + ' failed: ' + result.stderr.decode()[-1000:])
    return result.stdout.decode().strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', required=True)
    parser.add_argument('--user', required=True)
    parser.add_argument('--php', required=True, choices=['8.2', '8.3', '8.4'])
    args = parser.parse_args()
    if os.geteuid() != 0 or not re.fullmatch(r'[a-z][a-z0-9-]{1,30}', args.user) or not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', args.host):
        raise ValueError('Root invocation and explicit site identity required')
    from companion.maintenance import component_install
    with component_install(Path(__file__).resolve().parent):
        install(args)


def install(args):
    account = pwd.getpwnam(args.user)
    if account.pw_uid < 1000:
        raise ValueError('WordPress must run as a non-system website identity')
    root = object_cache.site_root(args.user, args.host)
    if root.resolve() != root or root.is_symlink():
        raise ValueError('Use a native CloudPanel website root')
    wp = object_cache.wp_command(args.user, args.host, args.php)
    if run(wp + ['option', 'get', 'home']) != 'https://' + args.host:
        raise ValueError('WordPress identity mismatch')
    provider = root / 'wp-content/plugins/redis-cache/includes/object-cache.php'
    if not provider.is_file() or provider.is_symlink():
        raise ValueError('Install the maintained Redis Object Cache plugin before provisioning')
    run(wp + ['plugin', 'is-active', 'redis-cache'])
    run(['/usr/bin/php' + args.php, '-r', 'if(!class_exists("Redis"))exit(1);'])
    os.umask(0o077)
    object_cache.CONFIG_DIRECTORY.mkdir(mode=0o711, exist_ok=True)
    receipt = object_cache.receipt_path(args.user)
    dropin = root / 'wp-content/object-cache.php'
    if dropin.exists() or dropin.is_symlink():
        if not receipt.exists():
            print('This website already has another object cache, so it was left as it is.')
            return
        previous = private_json(receipt)
        if previous.get('host') != args.host or previous.get('user') != args.user or dropin.is_symlink() or dropin.read_bytes() != provider.read_bytes():
            raise ValueError('Existing object cache does not match this owned provider; nothing replaced')
        update(args.user, wp)
        return
    write_daemon(args.user)
    start_daemon(args.user, 'enable', '--now')
    # A namespace is fresh on each explicit re-enable. Old in-flight PHP cannot
    # repopulate keys that this new generation will read.
    configure_wordpress(args.user, wp, prefix=args.user + ':' + secrets.token_hex(16) + ':')
    run(wp + ['redis', 'enable'])
    check(wp)
    write_private(receipt, json.dumps({'host': args.host, 'user': args.user, 'provider': 'redis-cache',
                                      'socket': object_cache.socket(args.user),
                                      'service': object_cache.service(args.user) + '.service'}))
    print('Private Redis object cache connected and checked. Manage it with the Redis Object Cache plugin in WordPress.')


def update(user, wp):
    """Brings an installed cache to this checkout's settings, keeping its key prefix."""
    if object_cache.up_to_date(user, wp):
        print('The Redis object cache already has the current settings. Nothing was changed or flushed.')
        return
    # WordPress first: with its fallback on, requests made while Redis restarts read the
    # database instead of failing.
    configure_wordpress(user, wp)
    restarted = not object_cache.daemon_files_current(user)
    if restarted:
        write_daemon(user)
        start_daemon(user, 'restart')
    check(wp)
    print('The Redis object cache now has the current settings and was checked.'
          + (' Its Redis restarted with them, so the cache started empty.' if restarted else ''))


def configure_wordpress(user, wp, prefix=None):
    settings = object_cache.wordpress_settings(user)
    if prefix:
        settings = {'WP_REDIS_PREFIX': prefix, **settings}
    for name, value in settings.items():
        run(wp + ['config', 'set', name, object_cache.php_literal(value), '--raw', '--quiet',
                  "--anchor=require_once ABSPATH . 'wp-settings.php';"])


def write_daemon(user):
    # One daemon/socket per site means the provider's flush cannot clear another
    # website or Companion authentication state. Cache data is disposable.
    write_private(object_cache.config_path(user), object_cache.redis_config(user), 0o644)
    write_private(object_cache.unit_path(user), object_cache.systemd_unit(user), 0o644)
    run(['systemd-analyze', 'verify', str(object_cache.unit_path(user))])
    run(['systemctl', 'daemon-reload'])


def start_daemon(user, *action):
    """Starts or restarts the daemon and waits until it answers on the website's socket."""
    run(['systemctl'] + list(action) + [object_cache.service(user) + '.service'])
    ping = ['/usr/sbin/runuser', '-u', user, '--', 'redis-cli', '-s', object_cache.socket(user), 'PING']
    deadline = time.monotonic() + 10
    while subprocess.run(ping, capture_output=True, timeout=10).stdout.strip() != b'PONG':
        if time.monotonic() > deadline:
            raise RuntimeError(object_cache.service(user) + ' did not answer on its socket')
        time.sleep(.1)


def check(wp):
    # Written in one process and read in another, so the value can only have come from Redis.
    run(wp + ['eval', 'if(!wp_using_ext_object_cache() || !wp_cache_set("companion_probe","ready","companion_probe",30))exit(1);'])
    run(wp + ['eval', 'if(wp_cache_get("companion_probe","companion_probe")!=="ready")exit(1); wp_cache_delete("companion_probe","companion_probe");'])

if __name__ == '__main__':
    main()
