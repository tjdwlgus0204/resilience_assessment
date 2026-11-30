import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('GOALS', Path(__file__).resolve().parents[1] / 'calculators' / 'GOALS.py')
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)


def write(root, task, name, doc):
    p = Path(root) / f'exp{task}' / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc))


class GoalsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_arithmetic_mean_and_missing_not_zero(self):
        write(self.r, 1, 'vrr_result.json', {'status': 'complete', 'VRR_percent': 50.0})
        write(self.r, 1, 'spr_result.json', {'status': 'complete', 'SPR_percent': 90.0, 'final_SPR_percent': 90.0})
        write(self.r, 1, 'depr_result.json', {'status': 'complete', 'DEPR_percent': 0.0})
        write(self.r, 1, 'ddpr_result.json', {'status': 'no_damage_observed', 'DDPR_percent': None})
        res = G.calculate(self.r, 1)['scenarios']['measured_only']
        self.assertEqual(res['Anticipate']['score_percent'], 50.0)
        self.assertEqual(res['Withstand']['score_percent'], 45.0)        # (90 + 0) / 2
        self.assertEqual(res['Withstand']['coverage'], '2/3')
        self.assertIsNone(res['Recover']['score_percent'])

    def test_credited_only_in_credited_scenario(self):
        write(self.r, 2, 'spr_result.json', {'status': 'complete', 'final_SPR_percent': 99.0})
        for m in ('DEPR', 'DDPR', 'DRR'):
            write(self.r, 2, f'{m.lower()}_result.json', {'status': 'upstream_blocked_credit', f'{m}_percent': 100.0})
        r = G.calculate(self.r, 2)['scenarios']
        self.assertEqual(r['measured_only']['Withstand']['score_percent'], 99.0)
        self.assertIsNone(r['measured_only']['Recover']['score_percent'])
        self.assertAlmostEqual(r['with_credited']['Withstand']['score_percent'], 99.6667, places=4)
        self.assertEqual(r['with_credited']['Recover']['score_percent'], 100.0)

    def test_anticipate_is_mean_of_adr_and_vrr(self):
        write(self.r, 4, 'adr_result.json', {'provisional_ADR_percent': 100.0, 'final_ADR_percent': None})
        write(self.r, 4, 'vrr_result.json', {'status': 'complete', 'VRR_percent': 50.0})
        a = G.calculate(self.r, 4)['scenarios']['measured_only']['Anticipate']
        self.assertEqual((a['score_percent'], a['components_used']), (75.0, ['ADR', 'VRR']))

    def test_provisional_spr_not_measured(self):
        write(self.r, 3, 'spr_result.json', {'status': 'provisional', 'SPR_percent': 80.0, 'final_SPR_percent': None})
        self.assertIsNone(G.calculate(self.r, 3)['scenarios']['measured_only']['Withstand']['score_percent'])


if __name__ == '__main__':
    unittest.main()
