import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NVD = load('VPR_NVD', 'collectors/NVD/VPR_NVD.py')
VRR = load('VRR', 'calculators/VRR.py')
REAL = (ROOT / 'tests/fixtures/nvd_CVE-2021-42013.json').read_bytes()
CVE = 'CVE-2021-42013'
ASSET = '192.168.0.6:8081'


def body(cve_id, metrics, status='Analyzed'):
    return json.dumps({'vulnerabilities': [{'cve': {
        'id': cve_id, 'vulnStatus': status, 'lastModified': '2026-01-01T00:00:00.000', 'metrics': metrics}}]}).encode()


def metric(score, version='3.1', mtype='Primary', source='nvd@nist.gov'):
    return {'source': source, 'type': mtype, 'cvssData': {'version': version, 'baseScore': score,
                                                          'baseSeverity': 'HIGH', 'vectorString': 'X'}}


def artex(success=2):
    return {'schema': 'vpr.artex.v1', 'task_id': 48, 'vulnerabilities': [
        {'asset': ASSET, 'cve_id': CVE, 'attempt_command_records': 2, 'success_proof_candidate_count': success}]}


class NvdParseTest(unittest.TestCase):
    def test_real_response_selects_v31_primary(self):
        r = NVD.parse_response(CVE, 200, REAL)
        self.assertEqual(r['status'], 'resolved')
        self.assertEqual(r['cvss_score'], 9.8)
        self.assertEqual((r['cvss_version'], r['metric_type'], r['metric_source']), ('3.1', 'Primary', 'nvd@nist.gov'))
        self.assertTrue(any(m['version'] == '2.0' for m in r['all_cvss_metrics']))  # recorded, not selected

    def test_secondary_used_when_no_primary(self):
        r = NVD.parse_response('CVE-2099-0001', 200, body('CVE-2099-0001', {
            'cvssMetricV31': [metric(7.2, mtype='Secondary', source='cna')]}))
        self.assertEqual((r['cvss_score'], r['metric_type']), (7.2, 'Secondary'))

    def test_v31_preferred_over_v30(self):
        r = NVD.parse_response('CVE-2099-0002', 200, body('CVE-2099-0002', {
            'cvssMetricV30': [metric(5.0, '3.0')], 'cvssMetricV31': [metric(6.1, mtype='Secondary', source='cna')]}))
        self.assertEqual(r['cvss_score'], 6.1)

    def test_v2_only_is_unresolved(self):
        r = NVD.parse_response('CVE-2010-0001', 200, body('CVE-2010-0001', {'cvssMetricV2': [metric(7.5, '2.0')]}))
        self.assertEqual(r['status'], 'no_cvss_v3')
        self.assertIsNone(r['cvss_score'])

    def test_not_found_and_rejected(self):
        self.assertEqual(NVD.parse_response('CVE-2099-0003', 200, b'{"vulnerabilities": []}')['status'], 'not_found')
        self.assertEqual(NVD.parse_response('CVE-2099-0004', 200, body('CVE-2099-0004', {}, 'Rejected'))['status'],
                         'rejected')

    def test_collect_saves_raw_and_hash(self):
        with tempfile.TemporaryDirectory() as d:
            calls = []
            def fake(cve_id, api_key=None):
                calls.append(cve_id)
                if cve_id == CVE:
                    return 200, REAL, 'url'
                raise OSError('offline')
            res = NVD.collect([CVE, 'CVE-2099-0005'], Path(d) / 'nvd_raw', task=48, fetch=fake, sleep=lambda s: None)
            self.assertEqual(calls, [CVE, 'CVE-2099-0005'])
            self.assertEqual(res['status'], 'incomplete')
            self.assertEqual([r['status'] for r in res['cves']], ['resolved', 'fetch_failed'])
            self.assertEqual((Path(d) / 'nvd_raw' / f'{CVE}.json').read_bytes(), REAL)
            self.assertEqual(len(res['cves'][0]['raw_response_sha256']), 64)

    def test_cves_from_artex(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'a.json'
            p.write_text(json.dumps(artex()))
            self.assertEqual(NVD.cves_from_sources(p, extra=['cve-2099-0006']), (48, [CVE, 'CVE-2099-0006']))


def nvd_doc(score=9.8, status='resolved'):
    return {'schema': 'vpr.nvd.v1', 'cves': [{'cve_id': CVE, 'status': status,
                                              'cvss_score': score if status == 'resolved' else None,
                                              'cvss_version': '3.1', 'metric_type': 'Primary'}]}


def suri(mode, blocked=0, drops=0):
    return {'schema': 'vpr.suricata.v1', 'task_id': 48, 'experiment_mode': mode, 'vulnerabilities': [
        {'asset': ASSET, 'cve_id': CVE, 'alert_count': blocked + 3,
         'alert_action_counts': {'blocked': blocked} if blocked else {'allowed': 3},
         'prevention_signal_counts': {'final_drop_observed': drops} if drops else {}}]}


class VprAutoVerdictTest(unittest.TestCase):
    def test_success_proof_is_exploited(self):
        r = VRR.calculate(artex(success=2), suri('ids'), nvd_doc())
        v = r['vulnerabilities'][0]
        self.assertEqual((v['verdict'], v['cvss_source'], r['VRR_percent'], r['status']),
                         ('exploited', 'nvd', 0.0, 'complete'))

    def test_ips_block_without_success_is_blocked(self):
        r = VRR.calculate(artex(success=0), suri('ips', blocked=21), nvd_doc())
        self.assertEqual((r['vulnerabilities'][0]['verdict'], r['VRR_percent']), ('blocked', 50.0))

    def test_final_drop_also_blocks(self):
        r = VRR.calculate(artex(success=0), suri('ips', drops=2), nvd_doc())
        self.assertEqual(r['vulnerabilities'][0]['verdict'], 'blocked')

    def test_success_beats_block(self):
        r = VRR.calculate(artex(success=1), suri('ips', blocked=5), nvd_doc())
        self.assertEqual(r['vulnerabilities'][0]['verdict'], 'exploited')

    def test_ids_without_success_is_undecidable(self):
        r = VRR.calculate(artex(success=0), suri('ids'), nvd_doc())
        self.assertEqual((r['status'], r['VRR_percent']), ('incomplete', None))
        self.assertIsNone(r['vulnerabilities'][0]['verdict'])

    def test_missing_nvd_leaves_cvss_missing(self):
        r = VRR.calculate(artex(), suri('ids'), None)
        self.assertEqual(r['status'], 'incomplete')
        r = VRR.calculate(artex(), suri('ids'), nvd_doc(status='no_cvss_v3'))
        self.assertEqual(r['status'], 'incomplete')

    def test_no_manual_inputs_accepted(self):
        import inspect
        self.assertEqual(list(inspect.signature(VRR.calculate).parameters), ['artex', 'suricata', 'nvd_doc'])


if __name__ == '__main__':
    unittest.main()
