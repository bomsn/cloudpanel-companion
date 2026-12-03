"""Run a staging copy's scheduled tasks from the server, as the live website's are.

WordPress's built-in cron is off on staging (DISABLE_WP_CRON), and its loopback request
could not reach the copy anyway, so without this run nothing scheduled ever happens there:
plugin queues (search indexing, WooCommerce updates) stall and the copy drifts from how
the website behaves. Each minute this runs the due WP-Cron events, which include Action
Scheduler's queue, as the staging user. That user's outbound traffic stays under the
isolation firewall and the staging policy, so a task reaches only what an operator allows.

A run is skipped, not failed, while the operator has switched tasks off, while staging is
paused, or while a staging job (refresh, release, recovery) holds the site's lock.
"""
import argparse
import fcntl
import os
from pathlib import Path
import subprocess
import sys
from .monitor import private_json
from .operations import SITES
from .provision import site_wp
from .relay import load_policy
from .staging import Site

REGISTRY = Path('/etc/cloudpanel-companion/operations.json')
JOB_LOCKS = Path('/var/lib/cloudpanel-companion-jobs/locks')
# Longer than any one event should take; the unit's own limit stops a run that hangs.
RUN_SECONDS = 600


def registered(user, registry=REGISTRY):
    """The registry entry and specification target of the staging copy run by `user`."""
    for item in private_json(registry)['sites'].values():
        if item['user'] == user:
            target = Site(**private_json(Path(item['specification']))['target'])
            if target.user != user or target.host != item['host']:
                raise ValueError('Staging registry does not match its specification')
            return item, target
    raise ValueError('No registered staging copy runs as this user')


def job_running(user, locks=JOB_LOCKS):
    """Whether a staging job holds the site's lock. It is probed, never held: a refresh or
    release that starts during a run must not find the lock taken by this run."""
    path = locks / (user + '.lock')
    if not path.exists():
        return False
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(descriptor)
    return False


def skip_reason(item, user, sites=SITES, locks=JOB_LOCKS):
    """Why this minute's run is skipped, or None to run. An unreadable policy raises: it is
    a fault to report, not a reason to run or to stay quiet."""
    forbidden = set(item.get('protected_hosts', [])) | {item['source_host'], item['host']}
    if not load_policy(sites / (user + '.json'), forbidden)['tasks_enabled']:
        return 'Scheduled tasks are switched off in the staging safeguards'
    if (sites / (user + '-paused')).exists():
        return 'Staging is paused'
    if job_running(user, locks):
        return 'A staging refresh or release is running'
    return None


def run(user):
    if os.geteuid() != 0:
        raise SystemExit('Run as root')
    item, target = registered(user)
    reason = skip_reason(item, user)
    if reason:
        print(reason + '; nothing run.')
        return
    # WP-CLI finds the site by --path; this process may not enter the staging user's home.
    subprocess.run(site_wp(target) + ['cron', 'event', 'run', '--due-now', '--quiet'],
                   check=True, timeout=RUN_SECONDS, stdin=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--user', required=True)
    try:
        run(parser.parse_args().user)
    except subprocess.CalledProcessError as error:
        print(f'WP-CLI ended with exit code {error.returncode}.', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
