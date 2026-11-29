"""Staging's scheduled tasks: when a minute's run is skipped, and what it runs."""
import fcntl
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from companion import staging_tasks
from companion.provision import site_wp
from companion.staging import Site

ROOT = Path(__file__).resolve().parents[1]
TARGET = Site('stg.example.com', 'shopstg', 'shopstg', '8.3')
ITEM = {'host': 'stg.example.com', 'source_host': 'shop.example.com', 'user': 'shopstg', 'protected_hosts': ['shop.example.com']}


class StagingTasksTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sites, self.locks = self.folder / 'sites', self.folder / 'locks'
        self.sites.mkdir()
        self.locks.mkdir()
        self.policy = self.enterContext(mock.patch('companion.staging_tasks.load_policy', return_value={'tasks_enabled': True}))

    def reason(self):
        return staging_tasks.skip_reason(ITEM, 'shopstg', self.sites, self.locks)

    def test_a_run_happens_only_with_tasks_on_staging_open_and_no_job_running(self):
        self.assertIsNone(self.reason())
        # The policy is read for the live and staging hosts, which no task may reach.
        self.assertEqual(self.policy.call_args.args, (self.sites / 'shopstg.json', {'shop.example.com', 'stg.example.com'}))
        self.policy.return_value = {'tasks_enabled': False}
        self.assertEqual(self.reason(), 'Scheduled tasks are switched off in the staging safeguards')
        self.policy.return_value = {'tasks_enabled': True}
        (self.sites / 'shopstg-paused').touch()
        self.assertEqual(self.reason(), 'Staging is paused')
        (self.sites / 'shopstg-paused').unlink()
        held = os.open(self.locks / 'shopstg.lock', os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.reason(), 'A staging refresh or release is running')
        finally:
            os.close(held)
        self.assertIsNone(self.reason())

    def test_the_job_lock_is_probed_and_never_kept(self):
        self.assertFalse(staging_tasks.job_running('shopstg', self.locks))
        (self.locks / 'shopstg.lock').touch()
        self.assertFalse(staging_tasks.job_running('shopstg', self.locks))
        # A refresh starting right after the probe still gets the lock.
        job = os.open(self.locks / 'shopstg.lock', os.O_RDWR)
        try:
            fcntl.flock(job, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(job)

    def test_an_unreadable_policy_is_a_fault_not_a_reason_to_run(self):
        self.policy.side_effect = ValueError('External policy must be operator-owned')
        with self.assertRaises(ValueError):
            self.reason()

    def test_due_events_run_as_the_staging_user(self):
        with mock.patch('os.geteuid', return_value=0), \
                mock.patch('companion.staging_tasks.registered', return_value=(ITEM, TARGET)), \
                mock.patch('companion.staging_tasks.skip_reason', return_value=None), \
                mock.patch('companion.staging_tasks.subprocess.run') as run:
            staging_tasks.run('shopstg')
        command = run.call_args.args[0]
        self.assertEqual(command, site_wp(TARGET) + ['cron', 'event', 'run', '--due-now', '--quiet'])
        self.assertEqual(command[:3], ['/usr/sbin/runuser', '-u', 'shopstg'])
        self.assertTrue(run.call_args.kwargs['check'])

    def test_a_skipped_minute_runs_nothing(self):
        with mock.patch('os.geteuid', return_value=0), \
                mock.patch('companion.staging_tasks.registered', return_value=(ITEM, TARGET)), \
                mock.patch('companion.staging_tasks.skip_reason', return_value='Staging is paused'), \
                mock.patch('companion.staging_tasks.subprocess.run') as run:
            staging_tasks.run('shopstg')
        run.assert_not_called()

    def test_the_registered_copy_is_found_by_its_user_and_checked_against_its_specification(self):
        specification = self.folder / 'spec.json'
        specification.write_text(json.dumps({'target': {'host': 'stg.example.com', 'user': 'shopstg', 'database': 'shopstg',
                                                        'php_version': '8.3'}}))
        specification.chmod(0o600)
        registry = self.folder / 'operations.json'
        registry.write_text(json.dumps({'sites': {'shop': {**ITEM, 'specification': str(specification)}}}))
        registry.chmod(0o600)
        self.assertEqual(staging_tasks.registered('shopstg', registry), ({**ITEM, 'specification': str(specification)}, TARGET))
        with self.assertRaises(ValueError):
            staging_tasks.registered('othersite', registry)
        registry.write_text(json.dumps({'sites': {'shop': {**ITEM, 'host': 'other.example.com', 'specification': str(specification)}}}))
        with self.assertRaises(ValueError):
            staging_tasks.registered('shopstg', registry)


class StagingTaskUnitTests(unittest.TestCase):
    def test_runs_never_overlap_and_never_run_without_the_outbound_isolation(self):
        service = (ROOT / 'assets/companion-staging-tasks@.service').read_text()
        timer = (ROOT / 'assets/companion-staging-tasks@.timer').read_text()
        self.assertIn('Requisite=companion-isolation-%i.service', service)
        # Files a task creates (thumbnails, caches) stay servable, and only the user switch is kept from root.
        self.assertIn('UMask=0022', service)
        self.assertIn('CapabilityBoundingSet=CAP_SETUID CAP_SETGID', service)
        self.assertIn('ExecStart=/usr/bin/python3 -m companion.staging_tasks --user %i', service)
        # Counted from the end of the previous run, so a long run delays the next instead of overlapping it.
        self.assertIn('OnUnitInactiveSec=60s', timer)
        self.assertNotIn('OnCalendar', timer)


if __name__ == '__main__':
    unittest.main()
