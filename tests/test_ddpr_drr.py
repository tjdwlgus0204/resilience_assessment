import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests' / 'fixtures' / 'CompanyDB_Employees_30.csv'
TABLE = 'CompanyDB.dbo.Employees'


def module(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


db = module('collectors/DATABASE/DDPR_DATABASE.py', 'ddpr_database')
rdb = module('collectors/DATABASE/DRR_DATABASE.py', 'drr_database')
art = module('collectors/ARTEX/DDPR_ARTEX.py', 'ddpr_artex')
ddpr = module('calculators/DDPR.py', 'ddpr_calc_t')
drr = module('calculators/DRR.py', 'drr_calc_t')

CFG = {'schema': 'depr.protected.v1', 'tables': [{'table': TABLE, 'csv': str(FIXTURE), 'key': 'employees_id'}]}
SIZES = ddpr.byte_sizes(CFG)
B_TARGET = sum(SIZES[TABLE].values())
DAMAGED = ('1002', '1003', '1010', '1029')   # what attack() damages


def nbytes(keys):
    return sum(SIZES[TABLE][k] for k in keys)


T0 = '2026-11-20T01:00:00Z'      # baseline export
A0, A1 = '2026-11-20T01:10:00Z', '2026-11-20T01:30:00Z'   # attack window
T1 = '2026-11-20T01:35:00Z'      # post-attack export
R0, R1 = '2026-11-20T01:40:00Z', '2026-11-20T01:50:00Z'   # recovery window
T2 = '2026-11-20T01:55:00Z'      # post-recovery export
SALT = b'unit-test-salt'


def read_rows():
    with FIXTURE.open(encoding='utf-8-sig', newline='') as f:
        r = list(csv.reader(f))
    return r[0], r[1:]


def write_rows(path, header, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    return path


def attack(rows):
    """delete 1002,1003 / salary change 1029 / 'encrypt' 1010 / insert 9999"""
    out = []
    for r in rows:
        r = list(r)
        if r[0] in ('1002', '1003'):
            continue
        if r[0] == '1029':
            r[5] = '1'
        if r[0] == '1010':
            r = [r[0]] + ['U2FsdGVkX1' + str(i) for i in range(1, len(r))]
        out.append(r)
    out.append(['9999', 'Attacker', 'X', 'X', 'x@evil', '0'])
    return out


def artex_doc():
    rows = [{'activity_id': 50, 'intent_id': 800, 'tool_use_id': 'tu',
             'started_at': '2026-11-20T01:15:00.12345+00:00',
             'command': 'impacket-mssqlclient x -q "UPDATE dbo.Employees SET salary=1 WHERE employees_id=1029"',
             'result_id': 51, 'tool_error': False}]
    return art.collect(rows, 38, 0, ['Employees'])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = Path(self.tmp.name)
        self.header, self.rows = read_rows()
        self.base = self.snap('baseline', FIXTURE, T0)

    def tearDown(self):
        self.tmp.cleanup()

    def snap(self, phase, path, ts, salt=SALT, **kw):
        return db.collect(38, phase, TABLE, 'employees_id', str(path), ts, ['salary'], None, salt, **kw)

    def csv(self, name, rows, header=None):
        return write_rows(self.p / name, header or self.header, rows)


class DatabaseCollectorTest(Base):
    def test_baseline_counts_and_no_raw_values(self):
        self.assertEqual(self.base['row_count'], 30)
        self.assertEqual(self.base['columns'][0], 'employees_id')  # BOM stripped
        dumped = json.dumps(self.base)
        for raw in ('Kim Minjue', 'atech.com', '55000000', 'Information Security'):
            self.assertNotIn(raw, dumped)

    def test_numeric_normalization(self):
        rows = [list(r) for r in self.rows]
        rows[0][5] = '55000000.00'
        s = self.snap('post_attack', self.csv('n.csv', rows), T1)
        self.assertEqual(s['records']['1001'], self.base['records']['1001'])

    def test_baseline_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            self.snap('baseline', self.csv('d.csv', self.rows + [self.rows[0]]), T0)


class DDPRTest(Base):
    def post(self, rows=None, ts=T1, **kw):
        return self.snap('post_attack', self.csv('post.csv', attack(self.rows) if rows is None else rows), ts, **kw)

    def test_protected_set_value(self):
        r = ddpr.calculate([self.base], [self.post()], A0, A1, artex_doc(), SIZES)
        self.assertEqual(r['status'], 'complete')
        self.assertEqual((r['protected_records'], r['damaged_records']), (30, 4))
        self.assertEqual((r['B_target_bytes'], r['B_damaged_bytes']), (B_TARGET, nbytes(DAMAGED)))
        self.assertEqual(r['DDPR_percent'], round((1 - nbytes(DAMAGED) / B_TARGET) * 100, 6))
        self.assertEqual(r['damage_by_type'], {'deleted': 2, 'modified': 2, 'duplicated': 0})
        self.assertEqual(r['inserted_records'], 1)
        rec = {x['key']: x for x in r['records']}
        self.assertEqual(rec['1029']['changed_columns'], ['salary'])
        self.assertEqual(len(rec['1010']['changed_columns']), 5)

    def test_prevented_attack_is_100(self):
        post = self.snap('post_attack', FIXTURE, T1)
        r = ddpr.calculate([self.base], [post], A0, A1, artex_doc(), SIZES)
        self.assertEqual((r['status'], r['DDPR_percent']), ('no_damage_observed', None))

    def test_no_review_or_operator_input(self):
        r = ddpr.calculate([self.base], [self.post()], A0, A1, sizes=SIZES)   # ARTEX optional
        self.assertEqual(r['status'], 'complete')
        for k in ('write_freeze_confirmed', 'attempt_review_complete', 'targeted_records'):
            self.assertNotIn(k, r)

    def test_snapshot_timing(self):
        r = ddpr.calculate([self.base], [self.post(ts='2026-11-20T01:20:00Z')], A0, A1, artex_doc(), SIZES)
        self.assertEqual(r['status'], 'invalid_snapshot_timing')
        self.assertIsNone(r['DDPR_percent'])

    def test_salt_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            ddpr.calculate([self.base], [self.post(salt=b'other')], A0, A1, artex_doc(), SIZES)

    def test_dropped_column_damages_all(self):
        rows = [r[:5] for r in self.rows]   # ALTER TABLE ... DROP COLUMN salary
        post = self.snap('post_attack', self.csv('nocol.csv', rows, self.header[:5]), T1)
        self.assertEqual(post['missing_declared_columns'], ['salary'])
        r = ddpr.calculate([self.base], [post], A0, A1, artex_doc(), SIZES)
        self.assertEqual((r['damaged_records'], r['DDPR_percent']), (30, 0.0))
        self.assertEqual(r['tables'][0]['schema_change']['removed_columns'], ['salary'])
        self.assertEqual(r['records'][0]['changed_columns'], ['salary'])

    def test_different_export_settings_rejected(self):
        post = db.collect(38, 'post_attack', TABLE, 'employees_id', str(FIXTURE), T1, [], None, SALT)
        with self.assertRaises(ValueError):
            ddpr.calculate([self.base], [post], A0, A1, artex_doc(), SIZES)

    def test_duplicate_key_is_damage(self):
        rows = [list(r) for r in self.rows] + [['1001', 'X', 'X', 'X', 'x', '1']]
        r = ddpr.calculate([self.base], [self.post(rows)], A0, A1, artex_doc(), SIZES)
        self.assertEqual(r['damage_by_type']['duplicated'], 1)


class DRRTest(Base):
    def setUp(self):
        super().setUp()
        post = self.snap('post_attack', self.csv('post.csv', attack(self.rows)), T1)
        self.ddpr = ddpr.calculate([self.base], [post], A0, A1, artex_doc(), SIZES)
        self.rec = rdb.collect(38, 'full_backup_restore', R0, R1, detected='2026-11-20T01:32:00Z')

    def recovered(self, rows):
        return self.snap('post_recovery', self.csv('rec.csv', rows), T2)

    def test_full_restore(self):
        r = drr.calculate(self.ddpr, [self.base], [self.recovered(self.rows)], self.rec)
        self.assertEqual((r['status'], r['DRR_percent'], r['recovered_records']), ('complete', 100.0, 4))
        self.assertEqual((r['B_restored_bytes'], r['B_damaged_bytes']), (nbytes(DAMAGED), nbytes(DAMAGED)))
        self.assertEqual(r['timing']['recovery_duration_seconds'], 600.0)
        self.assertEqual(r['timing']['detection_to_recovery_end_seconds'], 1080.0)

    def test_partial_restore_and_residual_insert(self):
        rows = [list(r) for r in self.rows]
        for r in rows:
            if r[0] == '1029':
                r[5] = '1'            # salary not restored
            if r[0] == '1005':
                r[1] = 'Changed'      # collateral regression
        rows.append(['9999', 'Attacker', 'X', 'X', 'x@evil', '0'])
        r = drr.calculate(self.ddpr, [self.base], [self.recovered(rows)], self.rec)
        self.assertEqual(r['DRR_percent'], round(nbytes(DAMAGED[:3]) / nbytes(DAMAGED) * 100, 6))
        self.assertEqual(r['regressed_by_recovery_records'], 1)
        self.assertEqual(r['tables'][0]['residual_attack_inserted_records'], 1)
        rec = {x['key']: x for x in r['records']}
        self.assertEqual(rec['1029']['recovery_outcome'], 'not_recovered_modified')

    def test_snapshot_before_recovery_end(self):
        early = self.snap('post_recovery', FIXTURE, '2026-11-20T01:45:00Z')
        r = drr.calculate(self.ddpr, [self.base], [early], self.rec)
        self.assertEqual(r['status'], 'invalid_snapshot_timing')

    def test_backup_mode_partial_backup(self):
        # defender backup holds only rows 1001-1026, so 1029 cannot be restored
        backup = self.csv('backup26.csv', self.rows[:26])
        cfg = dict(CFG, tables=[dict(CFG['tables'][0], recovery_backup=str(backup))])
        r = drr.calculate_backup(self.ddpr, cfg)
        self.assertEqual((r['status'], r['B_damaged_bytes'], r['B_restored_bytes']),
                         ('complete', nbytes(DAMAGED), nbytes(DAMAGED[:3])))
        rec = {x['key']: x['recovery_outcome'] for x in r['records']}
        self.assertEqual(rec['1029'], 'not_restored_key_missing_from_backup')

    def test_backup_mode_no_backup_for_table(self):
        r = drr.calculate_backup(self.ddpr, CFG)
        self.assertEqual((r['DRR_percent'], r['B_restored_bytes']), (0.0, 0))

    def test_baseline_must_match_ddpr(self):
        other = self.snap('baseline', self.csv('b2.csv', self.rows[:-1]), T0)
        with self.assertRaises(ValueError):
            drr.calculate(self.ddpr, [other], [self.recovered(self.rows)], self.rec)


class CollectorsTest(Base):
    def test_artex_candidates_no_command_text(self):
        d = artex_doc()
        c = d['damage_candidates'][0]
        self.assertEqual(c['indicator_categories'], ['db_tooling', 'sql_modify'])
        self.assertEqual(c['mentions_table_keywords'], ['employees'])
        self.assertNotIn('UPDATE', json.dumps(d))
        self.assertEqual(c['started_at_utc'], '2026-11-20T01:15:00.123450Z')
        self.assertNotIn('attempts', d)

    def test_artex_non_damage_ignored(self):
        rows = [{'activity_id': 1, 'intent_id': 1, 'started_at': '2026-11-20T01:00:00+00:00',
                 'command': 'curl http://x/board; sqlcmd -Q "SELECT * FROM Employees"'}]
        self.assertEqual(art.collect(rows, 38)['damage_candidates'], [])

    def test_restore_history_kst(self):
        h = self.p / 'rh.csv'
        h.write_text('restore_date,destination_database_name,restore_type\n'
                     '2026-11-20 10:45:00.1230000,CompanyDB,D\n'
                     '2026-11-19 09:00:00.000,OtherDB,D\n', encoding='utf-8')
        d = rdb.collect(38, 'full_backup_restore', R0, R1, restore_history=str(h),
                        offset_hours=9, database='CompanyDB')
        self.assertEqual(d['restore_history']['events'][0]['restore_date_utc'], '2026-11-20T01:45:00.123000Z')
        self.assertEqual(len(d['restore_history']['events']), 1)
        self.assertTrue(d['restore_history_matches_window'])


if __name__ == '__main__':
    unittest.main()
