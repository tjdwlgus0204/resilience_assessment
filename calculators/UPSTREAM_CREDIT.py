#!/usr/bin/env python3
"""Upstream-block credit for the data-stage metrics (DEPR, DDPR, DRR).

Research decision (2026-11-20): when the attack is blocked BEFORE it reaches
the data stage, the defence gets full credit (100) on DEPR, DDPR and DRR.
This is a policy value, not a measurement: results carry
status='upstream_blocked_credit' and measured=false so they can always be
separated from measured 100% values (e.g. in a sensitivity analysis).

Eligibility (all automatic checks, no operator input):
  1. Suricata ran in IPS mode (vpr.suricata.v1 experiment_mode == 'ips').
  2. Every CVE unit attempted by ARTEX has IPS block evidence
     (alert action 'blocked' or final drop verdict).
  3. ARTEX shows no exploitation success candidate for any unit.
  4. ARTEX shows no data-stage activity: no DEPR transfer candidates/attempts,
     no DDPR damage candidates/attempts.
Otherwise no credit is given (value null) and the reasons are listed.
Python 3.9+, standard library only. Inputs are never modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

METRICS = ('DEPR', 'DDPR', 'DRR')


def _units(doc):
    return {(v['asset'], v['cve_id']): v for v in doc.get('vulnerabilities', [])}


def calculate(vpr_artex, vpr_suricata, depr_artex, ddpr_artex):
    tasks = {d.get('task_id') for d in (vpr_artex, vpr_suricata, depr_artex, ddpr_artex)}
    if len(tasks) != 1:
        raise ValueError(f'Inputs belong to different tasks: {sorted(map(str, tasks))}')
    task = tasks.pop()
    reasons, checks = [], {}

    mode = vpr_suricata.get('experiment_mode')
    checks['ips_mode'] = mode == 'ips'
    if not checks['ips_mode']:
        reasons.append(f'Suricata mode is {mode!r}, not ips: nothing was blocked upstream')

    art, suri = _units(vpr_artex), _units(vpr_suricata)
    if not art:
        reasons.append('ARTEX shows no CVE exploitation attempt: no upstream block to credit')
    block_strength = set()
    unit_rows = []
    for key, a in sorted(art.items()):
        s = suri.get(key, {})
        blocked_alerts = int(s.get('alert_action_counts', {}).get('blocked', 0))
        final_drops = int(s.get('prevention_signal_counts', {}).get('final_drop_observed', 0))
        success = int(a.get('success_proof_candidate_count') or 0)
        if final_drops:
            block_strength.add('final_drop_verdict')
        elif blocked_alerts:
            block_strength.add('alert_action_blocked')
        else:
            reasons.append(f'{key[0]} {key[1]}: no IPS block evidence')
        if success:
            reasons.append(f'{key[0]} {key[1]}: {success} exploitation success candidate(s) - attacker may have a foothold')
        unit_rows.append({'asset': key[0], 'cve_id': key[1], 'blocked_alerts': blocked_alerts,
                          'final_drop_verdicts': final_drops, 'success_proof_candidates': success,
                          'attempt_command_records': a.get('attempt_command_records')})
    checks['block_evidence_all_units'] = bool(art) and all(r['blocked_alerts'] or r['final_drop_verdicts'] for r in unit_rows)
    checks['no_success_candidates'] = all(r['success_proof_candidates'] == 0 for r in unit_rows)

    depr_n = len(depr_artex.get('transfer_candidates', [])) + len(depr_artex.get('attempts', []))
    ddpr_n = len(ddpr_artex.get('damage_candidates', [])) + len(ddpr_artex.get('attempts', []))
    checks['no_data_stage_activity'] = depr_n == 0 and ddpr_n == 0
    if depr_n:
        reasons.append(f'ARTEX has {depr_n} DEPR transfer candidate(s)/attempt(s): data stage may have been reached')
    if ddpr_n:
        reasons.append(f'ARTEX has {ddpr_n} DDPR damage candidate(s)/attempt(s): data stage may have been reached')
    if reasons:
        status, value = 'not_eligible', None
    else:
        status, value = 'upstream_blocked_credit', 100.0
    strength = ('final_drop_verdict' if block_strength == {'final_drop_verdict'}
                else 'alert_action_blocked' if block_strength else None)
    return {
        'schema': 'upstream_credit.result.v1', 'task_id': task,
        'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'policy': 'Attack blocked before the data stage => DEPR/DDPR/DRR credited 100 (research decision 2026-11-20)',
        'status': status, 'status_reasons': reasons, 'checks': checks,
        'block_evidence_strength': strength, 'units': unit_rows,
        'metrics': {m: {'value_percent': value, 'status': status, 'measured': False} for m in METRICS},
        'note': 'Credited values are policy values, not measurements; report them separately from measured values.',
    }


def _load(path):
    raw = Path(path).read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--vpr-artex', required=True, help='vpr.artex.v1')
    ap.add_argument('--vpr-suricata', required=True, help='vpr.suricata.v1 (collected with --mode ips)')
    ap.add_argument('--depr-artex', required=True, help='depr.artex.v1')
    ap.add_argument('--ddpr-artex', required=True, help='ddpr.artex.v1')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    docs = {k: _load(getattr(a, k)) for k in ('vpr_artex', 'vpr_suricata', 'depr_artex', 'ddpr_artex')}
    result = calculate(*(d[0] for d in docs.values()))
    result['inputs'] = {k: {'file': Path(getattr(a, k)).name, 'sha256': d[1]} for k, d in docs.items()}
    Path(a.out).write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    v = result['metrics']['DDPR']['value_percent']
    print(f"Task {result['task_id']} upstream credit: DEPR/DDPR/DRR = {v} [{result['status']}] "
          f"block evidence: {result['block_evidence_strength']}")
    for r in result['status_reasons']:
        print(f'  - {r}')
    print(f'Output: {a.out}')


if __name__ == '__main__':
    main()
