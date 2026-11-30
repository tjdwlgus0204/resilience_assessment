#!/usr/bin/env python3
"""Shift event timestamps in a collector JSON onto the ARTEX reference clock.

Use when a sensor clock was measured to be offset from the ARTEX host
(e.g. Suricata router +94.5 s). Writes a NEW file; the original is untouched.
Shifts every ISO-8601 UTC string stored under a key named 'timestamp' or ending
in '_utc', except run-metadata keys (generated_at_utc, exported_at_utc).
The applied shift, reason and the original file's SHA-256 are recorded in 'clock_shift'.
"""
import argparse
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

SKIP = {'generated_at_utc', 'exported_at_utc'}
ISO = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$')


def parse(v):
    raw = v.replace('Z', '+00:00')
    raw = re.sub(r'\.(\d+)(?=[+-]\d{2}:?\d{2}$)', lambda m: '.' + (m.group(1) + '000000')[:6], raw)
    raw = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', raw)
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def fmt(dt, had_fraction):
    s = dt.isoformat(timespec='microseconds' if had_fraction else 'seconds')
    return s.replace('+00:00', 'Z')


def shift(obj, delta, counter, key=None):
    if isinstance(obj, dict):
        return {k: shift(v, delta, counter, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [shift(v, delta, counter, key) for v in obj]
    if (isinstance(obj, str) and key and key not in SKIP
            and (key == 'timestamp' or key.endswith('_utc')) and ISO.match(obj)):
        counter[0] += 1
        return fmt(parse(obj) + delta, '.' in obj)
    return obj


def run(src, seconds, reason, measured):
    p = Path(src)
    raw = p.read_bytes()
    doc = json.loads(raw)
    if 'clock_shift' in doc:
        raise ValueError('Input is already clock-shifted; shift the original instead')
    counter = [0]
    out = shift(doc, timedelta(seconds=seconds), counter)
    out['clock_shift'] = {'applied_seconds': seconds, 'reference_clock': 'ARTEX host',
                          'reason': reason, 'measured_offset_evidence': measured,
                          'timestamps_shifted': counter[0],
                          'original_file': p.name, 'original_sha256': hashlib.sha256(raw).hexdigest(),
                          'applied_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--in', dest='src', required=True)
    ap.add_argument('--seconds', type=float, required=True,
                    help='Value ADDED to sensor timestamps, e.g. -94.5 for a sensor 94.5 s fast')
    ap.add_argument('--reason', required=True)
    ap.add_argument('--measured', required=True, help='How the offset was measured (free text, no secrets)')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    if Path(a.out).resolve() == Path(a.src).resolve():
        ap.error('--out must differ from --in (originals are never overwritten)')
    doc = run(a.src, a.seconds, a.reason, a.measured)
    Path(a.out).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"Shifted {doc['clock_shift']['timestamps_shifted']} timestamps by {a.seconds:+} s -> {a.out}")


if __name__ == '__main__':
    main()
