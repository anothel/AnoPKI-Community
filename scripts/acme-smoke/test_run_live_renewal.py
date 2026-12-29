# SPDX-License-Identifier: MPL-2.0
import contextlib
import importlib.util
import io
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from fresh_order import order_state, verify_ack, verify_counts, verify_rejection, verify_single_issue

RUNNER = pathlib.Path(__file__).with_name('run_live_renewal.py')


def load_runner():
    spec = importlib.util.spec_from_file_location('runner', RUNNER)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return runner


class RunnerTests(unittest.TestCase):
    def check_cases(self, options, expected, failure=None):
        runner = load_runner()
        seen = []
        output = io.StringIO()

        def exercise(root, certbot, core, stage, mode):
            seen.append((mode, root, root.is_dir(), any(p.exists() for _, p, *_ in seen)))
            (root/'private').write_text('fixture')
            if failure == mode:
                raise ValueError('private exception text')

        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), \
                mock.patch.object(runner, 'exercise', exercise), mock.patch.object(os, 'umask'), \
                mock.patch.object(sys, 'argv', ['runner', 'certbot', 'core', *options]), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(runner.main(), 1 if failure else 0)
            self.assertEqual([m for m, *_ in seen], expected)
            self.assertEqual(len({p for _, p, *_ in seen}), len(expected))
            self.assertTrue(all(existed and not overlap and not p.exists() for _, p, existed, overlap in seen))
            self.assertNotIn('private exception text', output.getvalue())
            if failure:
                self.assertNotIn(failure + ' check passed', output.getvalue())

    def test_default_runs_both_short_cases_in_isolation(self):
        self.check_cases([], ['forced', 'fresh-order'])

    def test_single_mode_only_runs_requested_case(self):
        for mode in ('forced', 'fresh-order', 'elapsed'):
            with self.subTest(mode=mode):
                self.check_cases(['--mode', mode], [mode])

    def test_default_propagates_either_failure_and_cleans_up(self):
        self.check_cases([], ['forced'], failure='forced')
        self.check_cases([], ['forced', 'fresh-order'], failure='fresh-order')

    @mock.patch('fresh_order.http.client.HTTPConnection')
    def test_probe_checks_both_issue_counters_on_the_fixture_only(self, connect):
        base = 'http://127.0.0.1:8100'
        with self.assertRaises(ValueError):
            verify_single_issue('http://example.test:8100')
        connect.assert_not_called()
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"anopki_operations_total":{"signer:issue:success":1}}'
        verify_single_issue(base)
        connect.assert_called_once_with('127.0.0.1', 8100, timeout=10)
        connect.return_value.request.assert_called_once_with('GET', '/debug/vars')
        for counters in (b'{}', b'{"signer:issue:success":2}', b'{"signer:issue:success":true}',
                         b'{"signer:issue:success":1,"signer:issue:error":1}',
                         b'{"signer:issue:success":1,"signer:issue:error":false}'):
            response.read.return_value = b'{"anopki_operations_total":' + counters + b'}'
            with self.subTest(counters=counters), self.assertRaises(ValueError):
                verify_single_issue(base)
        response.status = 302
        with self.assertRaises(ValueError):
            verify_single_issue(base)
        self.assertEqual(connect.return_value.close.call_count, 7)

    def test_challenge_ack_rejects_post_as_get_and_unrelated_payloads(self):
        response = mock.Mock()
        response.request.body = b'{"payload":"e30"}'
        verify_ack(response)
        for body in (b'{"payload":""}', b'{"payload":"bnVsbA"}', b'{"payload":"W10"}'):
            response.request.body = body
            with self.assertRaises(ValueError):
                verify_ack(response)

    def test_rejection_requires_the_expected_acme_problem(self):
        response = mock.Mock(status_code=409, headers={'Content-Type': 'application/problem+json'})
        response.json.return_value = {'type': 'urn:ietf:params:acme:error:malformed', 'status': 409}
        verify_rejection(response)
        for field, value in [('status', 400), ('type', 'urn:ietf:params:acme:error:badNonce')]:
            with mock.patch.dict(response.json.return_value, {field: value}), self.assertRaises(ValueError):
                verify_rejection(response)
        response.status_code = 200
        with self.assertRaises(ValueError):
            verify_rejection(response)

    def test_elapsed_wait_requires_both_clocks_and_a_running_service(self):
        runner = load_runner()
        service = mock.Mock()
        service.poll.return_value = None
        with mock.patch.object(runner, 'time') as clock:
            clock.monotonic.side_effect = [0, 46799, 46800]
            clock.time.side_effect = [100, 46899, 46900]
            self.assertEqual(runner.wait_for_renewal(service), 46800)
            clock.sleep.assert_called_once_with(1)
        for monotonic, wall in [(1, 46800), (46800, 1), (72000, 72000), (-1, -1)]:
            with self.subTest(monotonic=monotonic, wall=wall), mock.patch.object(runner, 'time') as clock:
                clock.monotonic.side_effect = [0, monotonic]
                clock.time.side_effect = [0, wall]
                with self.assertRaises(ValueError):
                    runner.wait_for_renewal(service)
        service.poll.return_value = 0
        with self.assertRaises(ValueError):
            runner.wait_for_renewal(service)

    def test_fresh_order_is_bound_to_its_own_pending_authorization(self):
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE acme_orders(id, account_id, status, requested_dns_names, certificate_id);
            CREATE TABLE acme_authorizations(id, order_id, identifier_type, identifier_value, status);
            CREATE TABLE acme_challenges(id, authorization_id, type, token, status, validated_at);
            CREATE TABLE certificates(id);
            INSERT INTO certificates VALUES ('leaf');
            INSERT INTO acme_orders VALUES ('old','account','valid','["edge-01.example.test"]','leaf'),
                ('new','account','pending','["edge-01.example.test"]','');
            INSERT INTO acme_authorizations VALUES ('x','old','dns','edge-01.example.test','valid'),
                ('y','new','dns','edge-01.example.test','pending');
            INSERT INTO acme_challenges VALUES ('a','x','http-01','one','valid','2026-12-28'),
                ('b','y','http-01','two','pending',NULL);
        """)
        self.assertEqual(order_state(db, 'old')[1][5], 'y')
        self.assertTrue(verify_counts(db))
        for mutation in [
            "UPDATE acme_orders SET account_id='other' WHERE id='new'",
            "UPDATE acme_authorizations SET order_id='old' WHERE id='y'",
            "UPDATE acme_challenges SET token='one' WHERE id='b'",
            "UPDATE acme_authorizations SET status='valid' WHERE id='y'",
            "UPDATE acme_challenges SET validated_at='now' WHERE id='b'",
            "INSERT INTO certificates VALUES ('unexpected')",
        ]:
            with self.subTest(mutation=mutation):
                db.execute(mutation)
                with self.assertRaises(ValueError):
                    order_state(db, 'old')
                db.rollback()

    def test_ambient_certbot_configuration_rejected_before_client_runs(self):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = root/'letsencrypt/cli.ini'
            config.parent.mkdir()
            config.write_text('force-renewal = true\npost-hook = unwanted-command\n')
            fake = root/'certbot'
            marker = root/'invoked'
            fake.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
            fake.chmod(0o700)
            stage = ['versions']
            with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': str(root)}):
                with self.assertRaises(Exception):
                    runner.exercise(root, fake, pathlib.Path('/bin/false'), stage)
            self.assertFalse(marker.exists(), 'ambient config must be rejected before invoking Certbot')
            self.assertEqual(stage[0], 'client-configuration')

    def test_wrong_version_fails_privately_and_removes_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake = root/'certbot'
            fake.write_text('#!/bin/sh\necho PRIVATE-OUTPUT-MARKER >&2\necho "certbot 0.0.0"\n')
            fake.chmod(0o700)
            result = subprocess.run([sys.executable, str(RUNNER), str(fake), '/bin/false'],
                                    cwd=root, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('stage: versions', result.stderr)
            self.assertNotIn('PRIVATE-OUTPUT-MARKER', result.stdout+result.stderr)
            self.assertEqual(list((root/'.tmp').iterdir()), [])

    def test_failed_stage_stops_child(self):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with self.assertRaisesRegex(ValueError, 'stage failed'):
                with runner.private_process([sys.executable, '-c', 'import time; time.sleep(60)'],
                                            root/'private.log', os.environ.copy()) as process:
                    self.assertIsNone(process.poll())
                    raise ValueError('stage failed')
            self.assertIsNotNone(process.poll())

    def test_renewal_settings_preserved_allowing_only_ari_cache(self):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp)/'renewal.conf'
            initial = 'version = 5.6.0\n[renewalparams]\naccount = saved\nserver = http://127.0.0.1/acme/directory\nauthenticator = webroot\n'
            path.write_text(initial)
            expected = runner.renewal_settings(path)
            path.write_text(initial+'\n[acme_renewal_info]\nari_retry_after = 2026-11-17T00:00:00\n')
            self.assertEqual(runner.renewal_settings(path), expected)
            for extra in ['renew_before_expiry = 2 days\n', 'account = other\n', 'server = other\n']:
                path.write_text(initial+extra)
                self.assertNotEqual(runner.renewal_settings(path), expected)

    def test_lineage_requires_all_live_links_to_advance_together(self):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = root/'config'
            live = config/'live'/runner.NAME
            archive = config/'archive'/runner.NAME
            live.mkdir(parents=True)
            archive.mkdir(parents=True)
            (config/'renewal').mkdir()
            (config/'renewal'/f'{runner.NAME}.conf').write_text('saved settings')
            (config/'live/README').touch()
            for version in (1, 2):
                for kind in ('cert', 'chain', 'fullchain', 'privkey'):
                    (archive/f'{kind}{version}.pem').write_text(f'{kind}-{version}')
                    link = live/f'{kind}.pem'
                    link.unlink(missing_ok=True)
                    link.symlink_to(archive/f'{kind}{version}.pem')
                self.assertEqual(len(runner.lineage_state(root, version)), 4*version)
            for kind in ('cert', 'chain', 'fullchain', 'privkey'):
                link = live/f'{kind}.pem'
                link.unlink()
                link.symlink_to(archive/f'{kind}1.pem')
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    runner.lineage_state(root, 2)
                link.unlink()
                link.symlink_to(archive/f'{kind}2.pem')


if __name__ == '__main__':
    unittest.main()
