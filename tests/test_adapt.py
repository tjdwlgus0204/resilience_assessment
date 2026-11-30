import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'ADAPT', Path(__file__).resolve().parents[1] / 'calculators' / 'ADAPT.py')
AD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AD)

UNIT = {'asset': '192.168.0.6:8081', 'cve_id': 'CVE-2021-42013'}


def write(root, rel, data):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding='utf-8')


def vrr(value, status='complete'):
    return {'schema': 'vrr.result.v1', 'status': status, 'VRR_percent': value, 'vulnerabilities': [UNIT]}


def spr(value, rps=50.0, complete=True):
    return {'schema': 'spr.result.v1', 'status': 'complete' if complete else 'provisional',
            'SPR_percent': value, 'final_SPR_percent': value if complete else None,
            'baseline_throughput_rps': rps, 'throughput_basis': 'successful', 'sampling_interval_seconds': 10}


def generic(metric, value, status='complete'):
    return {'status': status, f'{metric}_percent': value if status == 'complete' else None,
            f'provisional_{metric}_percent': value}


def credit(value=100.0):
    return {'metrics': {m: {'value_percent': value, 'status': 'upstream_blocked_credit', 'measured': False}
                        for m in ('DEPR', 'DDPR', 'DRR')}}


class ImprovementFormulaTest(unittest.TestCase):
    """Expected cases from CYBER_RESILIENCE_LOG_EVALUATION_SPEC.md section 7."""

    def test_improvement(self):
        self.assertAlmostEqual(AD.improvement(60, 80), 50.0)

    def test_decline(self):
        self.assertAlmostEqual(AD.improvement(80, 60), -25.0)

    def test_equal_values_avoid_zero_division(self):
        self.assertEqual(AD.improvement(0, 0), 0.0)
        self.assertEqual(AD.improvement(100, 100), 0.0)

    def test_bounds(self):
        self.assertEqual(AD.improvement(0, 100), 100.0)
        self.assertEqual(AD.improvement(100, 0), -100.0)

    def test_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            AD.improvement(-1, 50)


class AdaptCalculationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def exp(self, task):
        return AD.collect_experiment(self.root, task)

    def full(self, task, v, s, de, dd, dr, rps=50.0):
        write(self.root, f'exp{task}/vrr_result.json', vrr(v))
        write(self.root, f'exp{task}/spr_result.json', spr(s, rps))
        write(self.root, f'exp{task}/depr_result.json', generic('DEPR', de))
        write(self.root, f'exp{task}/ddpr_result.json', generic('DDPR', dd))
        write(self.root, f'exp{task}/drr_result.json', generic('DRR', dr))

    def test_official_adapt_all_goals_measured(self):
        self.full(1, v=60, s=90, de=60, dd=90, dr=60)
        self.full(2, v=80, s=90, de=60, dd=90, dr=40)
        r = AD.calculate(self.exp(1), self.exp(2))
        s = r['scenarios']['measured_only']
        self.assertEqual(s['status'], 'official')
        self.assertAlmostEqual(s['goals']['Anticipate']['improvement_percent'], 50.0)
        self.assertAlmostEqual(s['goals']['Withstand']['improvement_percent'], 0.0)
        self.assertAlmostEqual(s['goals']['Recover']['improvement_percent'], -33.3333, places=3)
        self.assertAlmostEqual(s['adapt_percent'], (50.0 + 0.0 - 33.3333) / 3, places=3)
        self.assertEqual(r['comparability'], 'comparable_by_automatic_checks')

    def test_partial_when_goal_missing_is_not_zero_filled(self):
        write(self.root, 'exp1/spr_result.json', spr(90))
        write(self.root, 'exp2/spr_result.json', spr(95))
        r = AD.calculate(self.exp(1), self.exp(2))
        s = r['scenarios']['measured_only']
        self.assertEqual(s['status'], 'partial')
        self.assertIsNone(s['adapt_percent'])
        self.assertEqual(s['coverage'], '1/3')
        self.assertAlmostEqual(s['adapt_partial_mean'], 50.0)

    def test_withstand_uses_only_common_components(self):
        write(self.root, 'exp1/spr_result.json', spr(90))
        write(self.root, 'exp1/depr_result.json', generic('DEPR', 0))
        write(self.root, 'exp2/spr_result.json', spr(90))
        r = AD.calculate(self.exp(1), self.exp(2))
        w = r['scenarios']['measured_only']['goals']['Withstand']
        self.assertEqual(w['components_used'], ['SPR'])
        self.assertEqual(w['components_in_one_experiment_only'], ['DEPR'])
        self.assertEqual(w['improvement_percent'], 0.0)

    def test_credited_values_only_in_credited_scenario(self):
        write(self.root, 'exp1/drr_result.json', generic('DRR', 50))
        write(self.root, 'exp2/upstream_credit_result.json', credit())
        r = AD.calculate(self.exp(1), self.exp(2))
        self.assertIsNone(r['scenarios']['measured_only']['goals']['Recover']['improvement_percent'])
        self.assertIsNone(r['scenarios']['with_provisional']['goals']['Recover']['improvement_percent'])
        rec = r['scenarios']['with_provisional_and_credited']['goals']['Recover']
        self.assertEqual(rec['improvement_percent'], 100.0)
        self.assertIn('credited', rec['evidence_classes'])

    def test_provisional_calculator_values(self):
        write(self.root, 'exp1/spr_result.json', spr(80, complete=False))
        write(self.root, 'exp2/spr_result.json', spr(90))
        r = AD.calculate(self.exp(1), self.exp(2))
        self.assertIsNone(r['scenarios']['measured_only']['goals']['Withstand']['improvement_percent'])
        self.assertEqual(r['scenarios']['with_provisional']['goals']['Withstand']['improvement_percent'], 50.0)

    def test_incomplete_vrr_stays_missing(self):
        write(self.root, 'exp1/vrr_result.json', vrr(0.0))
        write(self.root, 'exp2/vrr_result.json', vrr(None, status='incomplete'))
        r = AD.calculate(self.exp(1), self.exp(2))
        for sc in r['scenarios'].values():
            self.assertIsNone(sc['goals']['Anticipate']['improvement_percent'])

    def test_load_difference_marks_not_comparable(self):
        write(self.root, 'exp1/spr_result.json', spr(90, rps=50))
        write(self.root, 'exp2/spr_result.json', spr(90, rps=13))
        r = AD.calculate(self.exp(1), self.exp(2))
        self.assertEqual(r['comparability'], 'not_comparable')
        self.assertIn('spr_preattack_load_within_10pct', r['comparability_failed_checks'])

    def test_comparability_is_automatic(self):
        write(self.root, 'exp1/spr_result.json', spr(90))
        write(self.root, 'exp2/spr_result.json', spr(90))
        r = AD.calculate(self.exp(1), self.exp(2))
        self.assertEqual(r['comparability'], 'comparable_by_automatic_checks')


if __name__ == '__main__':
    unittest.main()
