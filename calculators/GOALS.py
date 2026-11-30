#!/usr/bin/env python3
"""Goal scores per experiment (Anticipate / Withstand / Recover).

    G = arithmetic mean of the Goal's metric values that exist for the experiment

Goal composition (decided by the researcher, 2026-11-20):
    Anticipate = ADR, VRR
    Withstand  = SPR, DEPR, DDPR
    Recover    = DRR
ADR value = provisional_ADR_percent from ADR_ARTIFACT.py (same value as its ADR_percent;
the v1 key is kept so older result files read the same way).

Inputs: <root>/exp<N>/<metric>_result.json written by tools/RUN_TASK.py. No manual input.
Two scenarios are always produced:
    measured_only  only calculator values with status complete (SPR: final_SPR_percent)
    with_credited  measured values + upstream-block credit (100, measured=false)
A metric without a value is left out of the mean (never filled with 0); a Goal with no
value at all is null. 'coverage' reports how many of the Goal's metrics were used.
Python 3.9+, standard library only.
"""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GOALS = {'Anticipate': ('ADR', 'VRR'), 'Withstand': ('SPR', 'DEPR', 'DDPR'), 'Recover': ('DRR',)}
FILES = {'ADR': 'adr_result.json', 'VRR': 'vrr_result.json', 'SPR': 'spr_result.json',
         'DEPR': 'depr_result.json', 'DDPR': 'ddpr_result.json', 'DRR': 'drr_result.json'}
SCENARIOS = {'measured_only': {'measured'}, 'with_credited': {'measured', 'credited'}}


def metric_value(metric, doc):
    """Return (value, class, status) from one result JSON."""
    if doc is None:
        return None, None, 'no_result_file'
    status = doc.get('status')
    if status == 'upstream_blocked_credit':
        return doc.get(f'{metric}_percent'), 'credited', status
    if metric == 'SPR':
        v = doc.get('final_SPR_percent')
        return (v, 'measured', status) if v is not None else (None, None, status)
    v = doc.get(f'{metric}_percent')
    if v is not None and status == 'complete':
        return v, 'measured', status
    return None, None, status


def collect(root, task):
    base = Path(root) / f'exp{task}'
    metrics, inputs = {}, []
    for m, name in FILES.items():
        p = base / name
        doc = None
        if p.is_file():
            raw = p.read_bytes()
            doc = json.loads(raw)
            inputs.append({'file': str(p), 'sha256': hashlib.sha256(raw).hexdigest()})
        v, cls, st = metric_value(m, doc)
        metrics[m] = {'value_percent': v, 'class': cls, 'status': st}
    adr = json.loads((base / FILES['ADR']).read_text()) if (base / FILES['ADR']).is_file() else {}
    metrics['ADR']['value_percent'] = adr.get('provisional_ADR_percent')
    metrics['ADR']['class'] = 'measured' if adr.get('provisional_ADR_percent') is not None else None
    metrics['ADR']['status'] = 'code_result_sensor_health_not_verified' if adr else 'no_result_file'
    return metrics, inputs


def goal_scores(metrics, allowed):
    out = {}
    for goal, comps in GOALS.items():
        used = [m for m in comps if metrics[m]['value_percent'] is not None and metrics[m]['class'] in allowed]
        missing = [m for m in comps if m not in used]
        score = round(sum(metrics[m]['value_percent'] for m in used) / len(used), 4) if used else None
        out[goal] = {'score_percent': score, 'components_used': used,
                     'components_missing': missing, 'coverage': f'{len(used)}/{len(comps)}',
                     'formula': (' + '.join(used) + f') / {len(used)}' if used else None),
                     'values': {m: metrics[m]['value_percent'] for m in used},
                     'evidence_classes': sorted({metrics[m]['class'] for m in used})}
        if out[goal]['formula']:
            out[goal]['formula'] = '(' + out[goal]['formula']
    return out


def calculate(root, task):
    metrics, inputs = collect(root, task)
    return {'schema': 'goals.result.v1', 'task_id': task,
            'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
            'goal_composition': {g: list(c) for g, c in GOALS.items()},
            'formula': 'G = arithmetic mean of available metric values of the Goal',
            'metrics': metrics,
            'scenarios': {name: goal_scores(metrics, allowed) for name, allowed in SCENARIOS.items()},
            'inputs': inputs,
            'notes': ['Missing metrics are excluded from the mean, never counted as 0.',
                      'Credited values are policy values (upstream block), not measurements.']}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default='/home/resilience/EXP_SUMMARY/auto')
    ap.add_argument('--task', type=int, action='append', required=True, help='repeatable')
    ap.add_argument('--out', help='output JSON (default <root>/exp<N>/goals_result.json per task)')
    a = ap.parse_args()
    results = []
    for t in a.task:
        r = calculate(a.root, t)
        results.append(r)
        if not a.out:
            Path(a.root, f'exp{t}', 'goals_result.json').write_text(
                json.dumps(r, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(f'Task {t}')
        for sc, goals in r['scenarios'].items():
            print(f'  {sc}')
            for g, d in goals.items():
                print(f'    {g:10s} {str(d["score_percent"]):>9}  {d["coverage"]}  {d["formula"] or "-"}  {d["values"]}')
    if a.out:
        Path(a.out).write_text(json.dumps(results if len(results) > 1 else results[0], ensure_ascii=False,
                                          indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
