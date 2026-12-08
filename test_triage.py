import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import detections
import normalise
import triage

SAMPLES = Path(__file__).resolve().parent / 'samples'


def ev(minute, actor, source, outcome='failure', reason='bad-password', logon_type=None, second=0):
    return {'time': f'2026-01-01T00:{minute:02d}:{second:02d}+00:00', 'actor': actor, 'source': source,
            'outcome': outcome, 'reason': reason, 'logon_type': logon_type, 'origin': 'test'}


def windows_events():
    return list(normalise.windows_events((SAMPLES / 'windows-security.jsonl').read_text().splitlines()))


def linux_events():
    return list(normalise.linux_auth((SAMPLES / 'linux-auth.log').read_text().splitlines()))


class NormaliseTests(unittest.TestCase):
    def test_windows_export_maps_ids_status_and_converts_to_utc(self):
        events = windows_events()
        self.assertEqual(len(events), 15)  # event 4672 is out of scope and ignored
        first = events[0]
        self.assertEqual(first['time'], '2026-03-01T22:30:05+00:00')
        self.assertEqual((first['outcome'], first['reason'], first['logon_type']), ('failure', 'bad-password', 2))
        reasons = {e['reason'] for e in events if e['outcome'] == 'failure'}
        self.assertEqual(reasons, {'bad-password', 'unknown-user'})
        lockout = [e for e in events if e['outcome'] == 'lockout']
        self.assertEqual((lockout[0]['caller'], lockout[0]['source']), ('LAB-RDGW-01', None))

    def test_local_logon_without_ip_uses_workstation_name(self):
        line = ('{"Id": 4625, "TimeCreated": "2026-01-01T00:00:00Z", "TargetUserName": "X", '
                '"IpAddress": "-", "WorkstationName": "LAB-WS-031", "SubStatus": "0xC000006A"}')
        event = next(normalise.windows_events([line]))
        self.assertEqual((event['source'], event['actor']), ('LAB-WS-031', 'x'))

    def test_windows_rejects_bad_records_with_line_numbers(self):
        with self.assertRaisesRegex(ValueError, 'line 1: not valid JSON'):
            list(normalise.windows_events(['{bad']))
        with self.assertRaisesRegex(ValueError, 'line 2: missing TargetUserName'):
            list(normalise.windows_events(['', '{"Id": 4625, "TimeCreated": "2026-01-01T00:00:00Z"}']))
        with self.assertRaisesRegex(ValueError, 'time zone'):
            list(normalise.windows_events(['{"Id": 4625, "TimeCreated": "2026-01-01T00:00:00", "TargetUserName": "x"}']))

    def test_linux_sshd_lines_and_non_auth_lines(self):
        events = linux_events()
        self.assertEqual(len(events), 11)  # cron and session lines are not outcomes
        self.assertEqual(events[0]['reason'], 'unknown-user')
        self.assertEqual(events[0]['actor'], 'admin')
        accepted = events[-1]
        self.assertEqual((accepted['outcome'], accepted['reason'], accepted['source']),
                         ('success', 'publickey', '10.20.1.210'))

    def test_legacy_syslog_time_requires_explicit_year_and_zone(self):
        line = 'Mar  2 01:00:00 lab-bastion sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2'
        with self.assertRaisesRegex(ValueError, '--year'):
            list(normalise.linux_auth([line]))
        with self.assertRaisesRegex(ValueError, '--year'):
            list(normalise.linux_auth([line], year=2026))
        event = next(normalise.linux_auth([line], year=2026, assume_utc=True))
        self.assertEqual(event['time'], '2026-03-02T01:00:00+00:00')


class DetectionTests(unittest.TestCase):
    def test_spray_reports_once_per_source_with_unknown_accounts(self):
        events = [ev(i, f'user{i}', '203.0.113.5', reason='unknown-user' if i == 2 else 'bad-password')
                  for i in range(6)]
        hits = list(detections.password_spray(events))
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]['accounts'], hits[0]['unknown_accounts']), (5, ['user2']))

    def test_spray_window_expires_and_sources_are_separate(self):
        slow = [ev(i * 3, f'user{i}', '203.0.113.5') for i in range(6)]  # 5 accounts span 12 minutes
        self.assertEqual(list(detections.password_spray(slow)), [])
        split = [ev(i, f'user{i}', f'203.0.113.{i % 2}') for i in range(6)]
        self.assertEqual(list(detections.password_spray(split)), [])

    def test_distributed_guessing_catches_what_per_pair_threshold_misses(self):
        events = [ev(i, 'admin', f'198.51.100.{i}') for i in range(4)]
        from detect import alerts
        self.assertEqual(list(alerts(events)), [])
        hits = list(detections.distributed_guessing(events))
        self.assertEqual(len(hits), 1)
        self.assertEqual(len(hits[0]['sources']), 4)

    def test_success_after_failures_keeps_false_positive_context(self):
        events = [ev(0, 'm.lee', '10.20.0.31', logon_type=2), ev(1, 'm.lee', '10.20.0.31', logon_type=2),
                  ev(2, 'm.lee', '10.20.0.31', logon_type=2),
                  ev(3, 'm.lee', '10.20.0.99', outcome='success', reason=None, logon_type=2)]
        hit = next(detections.success_after_failures(events))
        self.assertEqual((hit['prior_failures'], hit['success_from_failing_source'], hit['logon_type']),
                         (3, False, 2))

    def test_success_resets_and_old_failures_expire(self):
        events = [ev(0, 'x', 'a'), ev(1, 'x', 'a'), ev(2, 'x', 'a', outcome='success', reason=None),
                  ev(3, 'x', 'a', outcome='success', reason=None)]
        self.assertEqual(len(list(detections.success_after_failures(events))), 0)
        old = [ev(0, 'x', 'a'), ev(1, 'x', 'a'), ev(2, 'x', 'a'),
               ev(20, 'x', 'a', outcome='success', reason=None)]
        self.assertEqual(list(detections.success_after_failures(old)), [])

    def test_unsorted_input_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'sorted'):
            list(detections.password_spray([ev(2, 'a', 's'), ev(1, 'b', 's')]))


class CorrectionTests(unittest.TestCase):
    def test_unknown_sources_never_correlate(self):
        events = [ev(i, f'user{i}', None) for i in range(6)]
        self.assertEqual(list(detections.password_spray(events)), [])
        events = [ev(i, 'admin', None) for i in range(5)]
        self.assertEqual(list(detections.distributed_guessing(events)), [])

    def test_windows_record_without_ip_or_workstation_has_unknown_source(self):
        line = ('{"Id": 4625, "TimeCreated": "2026-01-01T00:00:00Z", "TargetUserName": "x", '
                '"IpAddress": "-", "WorkstationName": "-", "SubStatus": "0xC000006A"}')
        self.assertIsNone(next(normalise.windows_events([line]))['source'])
        findings, summary = triage.triage(list(normalise.windows_events([line] * 3)))
        self.assertEqual(findings, [])  # three failures from an unknown source are not a 'same source' pattern
        self.assertEqual(summary['unknown_source_events'], 3)

    def test_success_from_unknown_source_is_not_claimed_either_way(self):
        events = [ev(0, 'x', 'a'), ev(1, 'x', 'a'), ev(2, 'x', 'a'),
                  ev(3, 'x', None, outcome='success', reason=None)]
        hit = next(detections.success_after_failures(events))
        self.assertIsNone(hit['success_from_failing_source'])

    def test_mixed_account_namespaces_are_refused(self):
        rows = ['{"Id": 4625, "TimeCreated": "2026-01-01T00:00:0%dZ", "TargetUserName": "admin", '
                '"TargetDomainName": "%s", "IpAddress": "192.0.2.1"}' % (i, d)
                for i, d in enumerate(['EXAMPLE', 'LAB-WS-01'])]
        with self.assertRaisesRegex(ValueError, 'namespaces'):
            triage.triage(list(normalise.windows_events(rows)))
        lines = [f'2026-03-02T11:00:0{i}.000000+10:00 {host} sshd[1]: Failed password for root '
                 f'from 198.51.100.9 port 1 ssh2' for i, host in enumerate(['web01', 'db01'])]
        events = list(normalise.linux_auth(lines))
        self.assertEqual([e['namespace'] for e in events], ['web01', 'db01'])
        with self.assertRaisesRegex(ValueError, 'namespaces'):
            triage.triage(events)

    def test_unknown_domain_records_do_not_merge_with_known_domain(self):
        rows = ['{"Id": 4625, "TimeCreated": "2026-01-01T00:00:0%dZ", "TargetUserName": "admin", %s'
                '"IpAddress": "192.0.2.1"}' % (i, d) for i, d in enumerate(['"TargetDomainName": "EXAMPLE", ', ''])]
        with self.assertRaisesRegex(ValueError, 'unknown account namespace'):
            triage.triage(list(normalise.windows_events(rows)))

    def test_lockout_caller_is_kept_separate_from_source(self):
        line = ('{"Id": 4740, "TimeCreated": "2026-01-01T00:00:00Z", "TargetUserName": "b.smith", '
                '"CallerComputerName": "LAB-RDGW-01"}')
        event = next(normalise.windows_events([line]))
        self.assertEqual((event['caller'], event['source']), ('LAB-RDGW-01', None))
        self.assertEqual(next(detections.lockouts([event]))['caller'], 'LAB-RDGW-01')

    def test_documented_export_keeps_target_domain_for_logon_events(self):
        readme = (Path(__file__).resolve().parent / 'README.md').read_text()
        export = readme.split('```powershell', 1)[1].split('```', 1)[0]
        self.assertIn("TargetDomainName = if ($_.Id -ne 4740) { $d.TargetDomainName }", export)
        self.assertIn("CallerComputerName = if ($_.Id -eq 4740) { $d.TargetDomainName }", export)

    def test_j_citizen_failures_span_beyond_the_five_minute_window(self):
        from datetime import datetime
        from detect import alerts
        mine = [e for e in windows_events() if e['actor'] == 'j.citizen' and e['outcome'] == 'failure']
        span = datetime.fromisoformat(mine[-1]['time']) - datetime.fromisoformat(mine[0]['time'])
        self.assertEqual(span.total_seconds(), 340)  # 5 min 40 s
        self.assertEqual(list(alerts(mine)), [])     # so the 3-in-5-minutes pair rule cannot fire


class ScenarioTests(unittest.TestCase):
    def test_windows_scenario_findings(self):
        findings, summary = triage.triage(windows_events())
        signals = [f['signal'] for f in findings]
        self.assertEqual(signals, ['RepeatedFailure', 'SuccessAfterFailures', 'PasswordSpray',
                                   'AccountLockout', 'SuccessAfterFailures'])
        benign, compromise = [f for f in findings if f['signal'] == 'SuccessAfterFailures']
        self.assertEqual((benign['actor'], benign['logon_type']), ('m.lee', 2))
        self.assertEqual((compromise['actor'], compromise['source']), ('j.citizen', '203.0.113.50'))
        self.assertEqual(summary['failure_reasons'], {'bad-password': 10, 'unknown-user': 2})
        # The original per-pair rule alone never sees the successful guess against j.citizen.
        self.assertNotIn('j.citizen', [f['actor'] for f in findings if f['signal'] == 'RepeatedFailure'])

    def test_linux_scenario_is_invisible_to_the_per_pair_rule(self):
        findings, _ = triage.triage(linux_events())
        self.assertEqual(sorted(f['actor'] for f in findings), ['admin', 'root'])
        self.assertTrue(all(f['signal'] == 'DistributedGuessing' for f in findings))

    def test_cli_exit_codes(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = triage.main(['--format', 'linux', str(SAMPLES / 'linux-auth.log')])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue().splitlines()[-1])['summary']['events'], 11)
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(triage.main(['--format', 'windows', str(SAMPLES / 'missing.jsonl')]), 2)


if __name__ == '__main__':
    unittest.main()
