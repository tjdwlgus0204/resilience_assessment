import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('clock_shift', ROOT / 'tools' / 'CLOCK_SHIFT.py')
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


class ClockShiftTest(unittest.TestCase):
    def test_shift_events_not_metadata(self):
        doc = {'schema': 'adr.suricata.v1', 'generated_at_utc': '2026-11-19T16:08:00Z',
               'window_start_utc': '2026-11-19T15:06:51Z',
               'alerts': [{'timestamp_utc': '2026-11-19T15:08:49.441888Z', 'signature_id': 1}],
               'traffic_observations': [{'bucket_start_utc': '2026-11-19T15:08:50Z'}],
               'note': '2026-11-19T15:08:49Z'}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'in.json'
            p.write_text(json.dumps(doc))
            out = cs.run(str(p), -94.5, 'test', 'test')
        self.assertEqual(out['alerts'][0]['timestamp_utc'], '2026-11-19T15:07:14.941888Z')
        self.assertEqual(out['traffic_observations'][0]['bucket_start_utc'], '2026-11-19T15:07:15Z')
        self.assertEqual(out['window_start_utc'], '2026-11-19T15:05:16Z')
        self.assertEqual(out['generated_at_utc'], doc['generated_at_utc'])
        self.assertEqual(out['note'], doc['note'])
        self.assertEqual(out['clock_shift']['timestamps_shifted'], 3)

    def test_refuse_double_shift(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'in.json'
            p.write_text(json.dumps({'clock_shift': {}}))
            with self.assertRaises(ValueError):
                cs.run(str(p), 1, 'x', 'x')


if __name__ == '__main__':
    unittest.main()
