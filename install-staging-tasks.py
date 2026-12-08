"""Run a registered staging copy's scheduled tasks from the server every minute."""
import argparse
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
from companion.monitor import private_json
from companion.staging import Site

UNITS = ('companion-staging-tasks@.service', 'companion-staging-tasks@.timer')
SYSTEMD = Path('/etc/systemd/system')


def run(arguments):
    return subprocess.run(arguments, check=True, capture_output=True, timeout=120)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--registry', type=Path, required=True)
    parser.add_argument('--site', required=True)
    arguments = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Run as root')
    from companion.maintenance import component_install
    with component_install(Path(__file__).resolve().parent):
        install(arguments)


def install(arguments):
    os.umask(0o077)
    registered = private_json(arguments.registry)['sites'][arguments.site]
    target = Site(**private_json(Path(registered['specification']))['target'])
    if registered['user'] != target.user or registered['host'] != target.host:
        raise ValueError('Staging registry does not match its specification')
    lock = os.open(Path('/var/lib/cloudpanel-companion-jobs/locks') / (target.user + '.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        # Tasks run only behind the outbound isolation; the unit also requires it.
        run(['systemctl', 'is-active', 'companion-isolation-' + target.user + '.service'])
        root = Path(__file__).resolve().parent
        for name in UNITS:
            shutil.copyfile(root / 'assets' / name, SYSTEMD / name)
            (SYSTEMD / name).chmod(0o644)
        run(['systemctl', 'daemon-reload'])
        # The instance, not the template: its isolation dependency exists only by the real user's name.
        instance = 'companion-staging-tasks@' + target.user
        run(['systemd-analyze', 'verify', instance + '.service', instance + '.timer'])
        run(['systemctl', 'enable', '--now', instance + '.timer'])
    finally:
        os.close(lock)
    print('Staging scheduled tasks run every minute. Switch them off under Staging > Safeguards.')


if __name__ == '__main__':
    main()
