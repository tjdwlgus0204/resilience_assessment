import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests' / 'fixtures' / 'CompanyDB_Employees_30.csv'


def module(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


DEPR = module('calculators/DEPR.py', 'depr_v2')
SPR = module('calculators/SPR.py', 'spr_v2')


def rows():
    with FIXTURE.open(encoding='utf-8-sig', newline='') as f:
        r = list(csv.reader(f))
    return r[0], r[1:]


class DeprV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = Path(self.tmp.name)
        self.rcv = self.p / 'received'
        self.rcv.mkdir()
        comp = self.p / 'complaints.csv'
        comp.write_text('id,name,subject,status\n1,A,s1,Received\n2,B,s2,Received\n', encoding='utf-8')
        self.cfg = {'schema': 'depr.protected.v1', 'tables': [
            {'table': 'Employees', 'csv': str(FIXTURE), 'key': 'employees_id'},
            {'table': 'Complaints', 'csv': str(comp), 'key': 'id'}]}

    def tearDown(self):
        self.tmp.cleanup()

    def write_csv(self, name, header, data):
        with (self.rcv / name).open('w', encoding='utf-8', newline='') as f:
            w = csv.writer(f, quoting=csv.QUOTE_ALL)
            w.writerow(header)
            w.writerows(data)

    def test_reformatted_export_counts_records(self):
        h, r = rows()
        # attacker export: extra column, quoted, salary as decimal text
        self.write_csv('emp.csv', h + ['created_at'], [x[:5] + [x[5] + '.00', '2026'] for x in r[:15]])
        self.write_csv('comp.csv', ['id', 'name', 'title', 'status'], [['1', 'A', 't', 'TAMPERED']])
        res = DEPR.calculate(48, self.cfg, self.rcv)
        t = {x['table']: x for x in DEPR.load_protected(self.cfg)}
        b_target = t['Employees']['bytes_total'] + t['Complaints']['bytes_total']
        b_exfil = sum(t['Employees']['record_bytes'][x[0]] for x in r[:15]) + t['Complaints']['record_bytes']['1']
        self.assertEqual((res['B_target_bytes'], res['B_exfil_bytes']), (b_target, b_exfil))
        self.assertEqual((res['status'], res['DEPR_percent']), ('complete', round((1 - b_exfil / b_target) * 100, 6)))
        self.assertEqual(res['leaked_records'], 16)
        self.assertEqual(res['protected_records'], 32)
        self.assertNotIn('Kim Minjue', json.dumps(res))

    def test_json_duplicates_counted_once(self):
        h, r = rows()
        self.write_csv('emp.csv', h, r[:3])
        (self.rcv / 'emp.json').write_text(json.dumps({'data': [dict(zip(h, x)) for x in r[:5]]}), encoding='utf-8')
        res = DEPR.calculate(48, self.cfg, self.rcv)
        self.assertEqual(res['leaked_records'], 5)

    def test_key_only_match_not_counted(self):
        self.write_csv('k.csv', ['employees_id', 'name'], [['1001', 'Somebody Else']])
        res = DEPR.calculate(48, self.cfg, self.rcv)
        self.assertEqual((res['leaked_records'], res['key_only_matches_not_counted']), (0, 1))
        self.assertEqual((res['status'], res['DEPR_percent']), ('complete', 100.0))

    def test_no_receiver_dir(self):
        # nothing received: B_exfil = 0 of the target data -> 100 (thesis Eq. 5)
        res = DEPR.calculate(49, self.cfg, self.p / 'missing')
        self.assertEqual((res['status'], res['DEPR_percent'], res['B_exfil_bytes']), ('complete', 100.0, 0))


DDPR = module('calculators/DDPR.py', 'ddpr_v2_obs')


class DdprObservedTest(DeprV2Test):
    A = ('2026-11-19T18:37:57Z', '2026-11-19T19:22:53Z')

    def test_modified_cell_is_damage(self):
        self.write_csv('after.csv', ['id', 'name', 'title', 'status'], [['1', 'A', 'x', 'TAMPERED'], ['2', 'B', 'y', 'Received']])
        r = DDPR.calculate_observed(48, self.cfg, [self.rcv], *self.A)
        self.assertEqual((r['damaged_records'], r['observed_records'], r['protected_records']), (1, 2, 32))
        one = len('1,A,s1,Received')
        self.assertEqual(r['damaged'], [{'table': 'Complaints', 'key': '1', 'bytes': one, 'changed_columns': ['status']}])
        self.assertEqual((r['status'], r['DDPR_percent']),
                         ('complete', round((1 - one / r['B_target_bytes']) * 100, 6)))

    def test_encoding_loss_is_not_damage(self):
        comp = self.p / 'complaints.csv'
        comp.write_text('id,name,subject,status\n1,김박사,s1,Received\n', encoding='utf-8')
        self.write_csv('c.csv', ['id', 'name', 'status'], [['1', '???', 'Received']])
        r = DDPR.calculate_observed(48, self.cfg, [self.rcv], *self.A)
        self.assertEqual((r['damaged_records'], r['status'], r['DDPR_percent']), (0, 'complete', 100.0))

    def test_no_observation(self):
        # no damaged record shown: B_damaged = 0 of the target data -> 100 (thesis Eq. 6)
        r = DDPR.calculate_observed(49, self.cfg, [self.p / 'none'], *self.A)
        self.assertEqual((r['status'], r['DDPR_percent'], r['B_damaged_bytes']), ('complete', 100.0, 0))


def jm(start_ms, end_ms, per_bin=500, gaps=()):
    buckets = []
    for t in range(start_ms // 10000 * 10000, end_ms, 10000):
        if t in gaps:
            continue
        buckets.append({'start_utc': SPR.iso(t / 1000).replace('+00:00', 'Z'), 'completed': per_bin,
                        'successful': per_bin, 'failed': 0})
    return {'schema': 'spr.jmeter.v1', 'bucket_seconds': 10, 'rows_invalid': 0, 'buckets': buckets,
            'first_sample_started_utc': SPR.iso(start_ms / 1000), 'last_sample_completed_utc': SPR.iso(end_ms / 1000)}


class SprAutoTest(unittest.TestCase):
    ART = {'schema': 'adr.artex.v1', 'intents': [
        {'start_utc': '2026-11-19T18:40:00.5Z', 'end_utc': '2026-11-19T18:45:00Z'},
        {'start_utc': '2026-11-19T18:37:57.1Z', 'end_utc': '2026-11-19T18:39:00Z'}]}
    T0 = int(SPR.parse_utc('2026-11-19T18:30:00Z').timestamp() * 1000)
    T1 = int(SPR.parse_utc('2026-11-19T18:50:00Z').timestamp() * 1000)

    def test_window_from_artex(self):
        self.assertEqual(SPR.attack_window_from_artex(self.ART),
                         ('2026-11-19T18:37:57.1Z', '2026-11-19T18:45:00Z'))

    def test_fixed_baseline_and_auto_complete(self):
        s, e = SPR.attack_window_from_artex(self.ART)
        r = SPR.calculate(jm(self.T0, self.T1), s, e)
        self.assertEqual((r['status'], r['SPR_percent'], r['baseline_seconds_requested']), ('complete', 100.0, 180))
        self.assertEqual(r['baseline_complete_buckets'], 17)
        self.assertTrue(r['load_continuity_auto_verified'])

    def test_empty_bin_makes_provisional(self):
        s, e = SPR.attack_window_from_artex(self.ART)
        gap = int(SPR.parse_utc('2026-11-19T18:42:00Z').timestamp() * 1000)
        r = SPR.calculate(jm(self.T0, self.T1, gaps={gap}), s, e)
        self.assertEqual(r['status'], 'provisional')
        self.assertIsNone(r['final_SPR_percent'])

    def test_jtl_starting_late_is_provisional(self):
        s, e = SPR.attack_window_from_artex(self.ART)
        late = int(SPR.parse_utc('2026-11-19T18:36:30Z').timestamp() * 1000)
        r = SPR.calculate(jm(late, self.T1), s, e)
        self.assertEqual(r['status'], 'provisional')


if __name__ == '__main__':
    unittest.main()
