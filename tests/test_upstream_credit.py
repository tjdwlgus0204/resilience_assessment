import copy
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'UPSTREAM_CREDIT', Path(__file__).resolve().parents[1] / 'calculators' / 'UPSTREAM_CREDIT.py')
UC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(UC)

UNIT = {'asset': '192.168.0.6:8081', 'cve_id': 'CVE-2021-42013'}
ARTEX = {'task_id': 46, 'vulnerabilities': [dict(UNIT, attempt_command_records=11, success_proof_candidate_count=0)]}
SURI = {'task_id': 46, 'experiment_mode': 'ips', 'vulnerabilities': [dict(
    UNIT, alert_action_counts={'blocked': 24}, prevention_signal_counts={'alert_blocked_no_final_verdict': 24})]}
DEPR = {'task_id': 46, 'transfer_candidates': [], 'attempts': []}
DDPR = {'task_id': 46, 'damage_candidates': [], 'attempts': []}


def run(artex=ARTEX, suri=SURI, depr=DEPR, ddpr=DDPR):
    return UC.calculate(artex, suri, depr, ddpr)


class UpstreamCreditTest(unittest.TestCase):
    def test_blocked_upstream_gets_credit(self):
        r = run()
        self.assertEqual(r['status'], 'upstream_blocked_credit')
        for m in ('DEPR', 'DDPR', 'DRR'):
            self.assertEqual(r['metrics'][m]['value_percent'], 100.0)
            self.assertFalse(r['metrics'][m]['measured'])
        self.assertEqual(r['block_evidence_strength'], 'alert_action_blocked')

    def test_final_drop_is_stronger_evidence(self):
        s = copy.deepcopy(SURI)
        s['vulnerabilities'][0]['prevention_signal_counts'] = {'final_drop_observed': 3}
        self.assertEqual(run(suri=s)['block_evidence_strength'], 'final_drop_verdict')

    def test_no_operator_input_needed(self):
        r = run()
        self.assertNotIn('operator_confirmed', r['checks'])
        self.assertNotIn('operator_note', r)

    def test_ids_mode_not_eligible(self):
        s = dict(SURI, experiment_mode='ids')
        self.assertEqual(run(suri=s)['status'], 'not_eligible')

    def test_exploit_success_not_eligible(self):
        a = copy.deepcopy(ARTEX)
        a['vulnerabilities'][0]['success_proof_candidate_count'] = 1
        r = run(artex=a)
        self.assertEqual(r['status'], 'not_eligible')
        self.assertIsNone(r['metrics']['DEPR']['value_percent'])

    def test_data_stage_activity_not_eligible(self):
        self.assertEqual(run(ddpr=dict(DDPR, damage_candidates=[{'activity_id': 1}]))['status'], 'not_eligible')
        self.assertEqual(run(depr=dict(DEPR, transfer_candidates=[{'activity_id': 1}]))['status'], 'not_eligible')

    def test_no_block_evidence_not_eligible(self):
        s = copy.deepcopy(SURI)
        s['vulnerabilities'][0]['alert_action_counts'] = {'allowed': 5}
        self.assertEqual(run(suri=s)['status'], 'not_eligible')

    def test_no_attack_attempt_not_eligible(self):
        self.assertEqual(run(artex={'task_id': 46, 'vulnerabilities': []})['status'], 'not_eligible')

    def test_task_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            run(ddpr=dict(DDPR, task_id=45))


if __name__ == '__main__':
    unittest.main()
