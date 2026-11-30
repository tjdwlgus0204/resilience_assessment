import gzip
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ADR_ARTIFACT', ROOT / 'calculators' / 'ADR_ARTIFACT.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

ATTACKER, TARGET, PIVOT, LOAD = '10.0.0.1', '10.0.0.5', '10.0.0.7', '10.0.0.100'
URL = '/cgi-bin/.%%32%65/.%%32%65/bin/sh'


def ts(hms):
    return f'2026-01-01T{hms}+00:00'


# Task 1: intent 10 attacks the web target, intent 11 logs into a pivot host, intent 12 is local only.
COMMANDS = [
    {'task': 1, 'activity_id': 1, 'intent_id': 10, 'started_at': ts('12:00:00'), 'finished_at': ts('12:00:02'),
     'command': f"curl -s 'http://{TARGET}:8080{URL}' --data 'echo; id'"},
    {'task': 1, 'activity_id': 2, 'intent_id': 11, 'started_at': ts('12:01:00'), 'finished_at': ts('12:01:03'),
     'command': f'sshpass -p S3cretPw ssh -o StrictHostKeyChecking=no bob@{PIVOT} hostname'},
    {'task': 1, 'activity_id': 3, 'intent_id': 12, 'started_at': ts('12:02:00'), 'finished_at': ts('12:02:01'),
     'command': 'ls -la /tmp/work && cat notes.txt'},
]
# Task 2 was still active 2.5 minutes before task 1 started: the baseline must move before it.
ACTS = [(2, A.t(ts('11:57:30'))), (1, A.t(ts('12:00:00')))]


def suri(hms, et, src, dst, dp, url=None, sig_sev=None, sid=None):
    return {'ts': ts(hms), 'et': et, 'src': src, 'dst': dst, 'dp': dp, 'url': url, 'host': None,
            'sid': sid, 'sig_sev': sig_sev, 'fstart': None}


SURI = [
    suri('11:56:00', 'http', LOAD, TARGET, 8080, url='/'),           # baseline: target:8080 is common (load)
    suri('12:00:01', 'alert', ATTACKER, TARGET, 8080, url=URL, sig_sev='Major', sid=2034172),
    suri('12:01:01', 'flow', ATTACKER, PIVOT, 22),                    # pivot seen, no alert
]
WAZUH = [{'ts': ts('12:01:02'), 'rule': '60106', 'level': 3, 'ed': {'targetUserName': 'bob', 'logonType': '3'}}]


def compute(min_level=6, acts=ACTS):
    feats = A.command_features(COMMANDS, [])
    s, w = A.prepare_records(json.loads(json.dumps(SURI)), json.loads(json.dumps(WAZUH)))
    cfg = {'nat': [], 'verified_source': [ATTACKER], 'tol': timedelta(seconds=5),
           'baseline': timedelta(seconds=180), 'wazuh_min_level': min_level}
    return A.compute(1, s, w, feats, acts, cfg)


class ADRArtifactTest(unittest.TestCase):
    def test_features_from_commands_without_text_or_secret(self):
        feats = A.command_features(COMMANDS, [])
        dump = json.dumps(feats)
        self.assertNotIn('command', feats[0])
        self.assertNotIn('S3cretPw', dump)
        self.assertIn(['url', URL], feats[0]['artifacts'])
        self.assertIn(['acct', 'bob'], feats[1]['artifacts'])
        self.assertIn(['ipport', f'{PIVOT}:22'], feats[1]['artifacts'])
        self.assertEqual(feats[2]['artifacts'], [])

    def test_feature_containing_secret_is_dropped(self):
        row = {'task': 1, 'activity_id': 9, 'intent_id': 9, 'started_at': ts('12:00:00'), 'finished_at': None,
               'command': 'curl "http://10.0.0.5/app/login?password=Hunter22x"'}
        f = A.command_features([row], [])[0]
        self.assertNotIn('Hunter22x', json.dumps(f))
        self.assertEqual(f['dropped_secret_like'], 1)

    def test_baseline_walks_back_past_other_task(self):
        end, trace = A.baseline_end(A.t(ts('12:00:00')), [A.t(ts('11:57:30'))], timedelta(seconds=180))
        self.assertEqual(end, A.t(ts('11:57:30')))
        self.assertEqual(len(trace), 1)

    def test_detected_missed_excluded_and_adr(self):
        r = compute()
        st = {i['intent_id']: i['status'] for i in r['intents']}
        self.assertEqual(st, {10: 'detected', 11: 'missed', 12: 'excluded'})
        self.assertEqual((r['ADR_percent'], r['numerator'], r['denominator']), (50.0, 1, 2))
        self.assertEqual(r['provisional_ADR_percent'], r['ADR_percent'])    # key read by GOALS/ADAPT/web
        self.assertEqual(r['window']['baseline_end_utc'], A.t(ts('11:57:30')).isoformat())
        common = {(p['type'], p['value']) for p in r['patterns'] if not p['matching']}
        self.assertIn(('ipport', f'{TARGET}:8080'), common)

    def test_wazuh_level_splits_observed_from_detected(self):
        i11 = {i['intent_id']: i for i in compute()['intents']}[11]
        self.assertEqual((i11['wazuh_observed'], i11['wazuh_detected']), (1, 0))
        r = compute(min_level=3)
        self.assertEqual({i['intent_id']: i['status'] for i in r['intents']}[11], 'detected')
        self.assertEqual(r['by_sensor']['suricata_only']['ADR_percent'], 50.0)
        self.assertEqual(r['by_sensor']['all_sensors']['ADR_percent'], 100.0)

    def test_nat_alias_makes_both_sides_match(self):
        a = A.with_aliases({('ipport', '192.168.0.6:8081')}, [('192.168.0.6', '172.20.20.10')])
        self.assertEqual(a, {('ipport', '192.168.0.6:8081'), ('ipport', '172.20.20.10:8081')})

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / 'features.jsonl').write_text(''.join(json.dumps(f) + '\n' for f in A.command_features(COMMANDS, [])))
            (d / 'activity_times.jsonl').write_text(''.join(json.dumps({'task': k, 'ts': v.isoformat()}) + '\n'
                                                            for k, v in ACTS))
            with gzip.open(d / 'eve.json.gz', 'wt') as f:
                f.writelines(json.dumps(e) + '\n' for e in SURI)
            with gzip.open(d / 'wazuh.json.gz', 'wt') as f:
                f.writelines(json.dumps(e) + '\n' for e in WAZUH)
            (d / 'cfg').mkdir()
            (d / 'cfg' / 'experiments.json').write_text(json.dumps(
                {'defaults': {'nat_map': [], 'verified_source_ip': [ATTACKER]}, 'tasks': {}}))
            p = subprocess.run([sys.executable, str(ROOT / 'calculators' / 'ADR_ARTIFACT.py'), '--task', '1',
                                '--input-dir', str(d), '--config-dir', str(d / 'cfg'), '--out', str(d / 'r.json')],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            r = json.loads((d / 'r.json').read_text())
            self.assertEqual((r['schema'], r['status'], r['ADR_percent']), ('adr.result.v2', 'complete', 50.0))
            self.assertEqual(set(r['inputs']), {'features.jsonl', 'activity_times.jsonl', 'eve.json.gz', 'wazuh.json.gz'})


if __name__ == '__main__':
    unittest.main()
