#!/usr/bin/env python3
"""Adapt - resilience improvement rate (thesis eq. 11, 12; profile 'latest').

Compares Goal scores of the FIRST experiment (baseline) with one or more
later experiments of the same target:

    if G_t > G_1:  I = (G_t - G_1) / (100 - G_1) * 100
    if G_t == G_1: I = 0                       (covers 0->0 and 100->100)
    if G_t < G_1:  I = (G_t - G_1) / G_1 * 100
    Adapt = (I_Anticipate + I_Withstand + I_Recover) / 3      range [-100, 100]

Goal composition (researcher decision, 2026-11-20):
    Anticipate = mean(ADR, VRR) over the components available in BOTH experiments
    Withstand  = mean(SPR, DEPR, DDPR) over the components available in BOTH
                 experiments (a Goal is only compared on the same definition)
    Recover    = DRR (ARR removed)
ADR value = provisional_ADR_percent of ADR_ARTIFACT.py (same value as its ADR_percent).

Every metric value carries an evidence class:
    measured     calculator result with status complete
    provisional  calculator provisional value (status not complete)
    credited     upstream-block credit (UPSTREAM_CREDIT.py, measured=false)
Adapt is computed for three scenarios so credited/provisional values can
always be separated (sensitivity analysis):
    measured_only, with_provisional, with_provisional_and_credited
The official Adapt of a scenario exists only when all three Goals are
comparable; otherwise adapt_partial_mean is given with coverage n/3.

No manual value or operator confirmation is accepted: every input is a calculator
result JSON written by tools/RUN_TASK.py under <results-root>/expNN/, and
comparability is decided only by the automatic checks.
Python 3.9+, standard library only. Inputs are never modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

METRICS = ('ADR', 'VRR', 'SPR', 'DEPR', 'DDPR', 'DRR')
GOALS = {
    'Anticipate': ('ADR', 'VRR'),
    'Withstand': ('SPR', 'DEPR', 'DDPR'),
    'Recover': ('DRR',),
}
CLASSES = ('measured', 'provisional', 'credited')
SCENARIOS = {
    'measured_only': {'measured'},
    'with_provisional': {'measured', 'provisional'},
    'with_provisional_and_credited': {'measured', 'provisional', 'credited'},
}
SPR_BASELINE_TOLERANCE = 0.10  # +-10 % pre-attack throughput difference


# --------------------------------------------------------------------------
# formula
# --------------------------------------------------------------------------
def improvement(baseline: float, current: float) -> float:
    """Normalised improvement I in [-100, 100] (thesis eq. 11)."""
    for v in (baseline, current):
        if not 0 <= v <= 100:
            raise ValueError(f'Goal score out of range 0..100: {v}')
    if current == baseline:
        return 0.0
    if current > baseline:
        return 100.0 * (current - baseline) / (100.0 - baseline)
    return 100.0 * (current - baseline) / baseline


def _round(v):
    return None if v is None else round(v, 4)


# --------------------------------------------------------------------------
# loading per-experiment metric values
# --------------------------------------------------------------------------
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path, inputs: list):
    if not path.is_file():
        return None
    inputs.append({'file': str(path), 'sha256': _sha256(path)})
    return json.loads(path.read_text(encoding='utf-8'))


def _entry(value, cls, source, status):
    return {'value_percent': value, 'class': cls, 'source': source, 'status': status}


def _from_calculator(metric, data, source):
    """Map a calculator result JSON to (measured | provisional) entry."""
    if data is None:
        return None
    status = data.get('status')
    if metric == 'ADR':
        v = data.get('provisional_ADR_percent')
        return _entry(v, 'measured', source, status or 'code_result') if v is not None else \
            _entry(None, None, source, status)
    if metric == 'VRR':
        v = data.get('VRR_percent')
        return _entry(v, 'measured', source, status) if v is not None and status == 'complete' else \
            _entry(None, None, source, status)
    if metric == 'SPR':
        if data.get('final_SPR_percent') is not None:
            return _entry(data['final_SPR_percent'], 'measured', source, status)
        if data.get('SPR_percent') is not None:
            return _entry(data['SPR_percent'], 'provisional', source, status)
        return _entry(None, None, source, status)
    key = f'{metric}_percent'
    if data.get(key) is not None and status == 'complete':
        return _entry(data[key], 'measured', source, status)
    prov = data.get(f'provisional_{metric}_percent')
    if prov is not None:
        return _entry(prov, 'provisional', source, status)
    return _entry(None, None, source, status)


RESULT_FILES = {'ADR': 'adr_result.json', 'VRR': 'vrr_result.json', 'SPR': 'spr_result.json',
                'DEPR': 'depr_result.json', 'DDPR': 'ddpr_result.json', 'DRR': 'drr_result.json',
                'UPSTREAM': 'upstream_credit_result.json'}


def collect_experiment(root: Path, task: int) -> dict:
    """Read <root>/exp<task>/<metric>_result.json written by tools/RUN_TASK.py."""
    inputs = []
    raw = {}
    paths = {k: root / f'exp{task}' / name for k, name in RESULT_FILES.items()}
    for k, p in paths.items():
        raw[k] = _load(p, inputs)

    metrics, warnings = {}, []
    credit = (raw['UPSTREAM'] or {}).get('metrics', {})
    for m in METRICS:
        src = str(paths[m].relative_to(root)) if raw[m] is not None else None
        e = _from_calculator(m, raw[m], src) or _entry(None, None, None, 'no_result_file')
        c = credit.get(m) or {}
        if e['value_percent'] is None and c.get('value_percent') is not None:
            e = _entry(c['value_percent'], 'credited',
                       str(paths['UPSTREAM'].relative_to(root)), c.get('status'))
        metrics[m] = e

    adr = raw['ADR'] or {}
    adr_detail = {'ADR_provisional_percent': adr.get('provisional_ADR_percent'),
           'ADR_numerator': adr.get('provisional_numerator'),
           'ADR_denominator': adr.get('provisional_denominator')}
    context = {
        'vrr_units': sorted(f"{u.get('asset')}|{u.get('cve_id')}"
                            for u in (raw['VRR'] or {}).get('vulnerabilities', [])) or None,
        'spr_baseline_rps': (raw['SPR'] or {}).get('baseline_throughput_rps'),
        'spr_throughput_basis': (raw['SPR'] or {}).get('throughput_basis'),
        'spr_bucket_seconds': (raw['SPR'] or {}).get('sampling_interval_seconds'),
    }
    return {'task_id': task, 'metrics': metrics, 'adr_detail': adr_detail,
            'context': context, 'warnings': warnings, 'inputs': inputs}


# --------------------------------------------------------------------------
# comparison
# --------------------------------------------------------------------------
def comparability_checks(base: dict, cur: dict) -> list:
    out = []
    bu, cu = base['context']['vrr_units'], cur['context']['vrr_units']
    if bu and cu:
        out.append({'check': 'vrr_same_asset_cve_units', 'passed': bu == cu,
                    'baseline': bu, 'current': cu})
    br, cr = base['context']['spr_baseline_rps'], cur['context']['spr_baseline_rps']
    if br and cr:
        diff = abs(cr - br) / br
        out.append({'check': 'spr_preattack_load_within_10pct', 'passed': diff <= SPR_BASELINE_TOLERANCE,
                    'baseline': br, 'current': cr, 'relative_difference': round(diff, 4)})
    for key in ('spr_throughput_basis', 'spr_bucket_seconds'):
        b, c = base['context'][key], cur['context'][key]
        if b is not None and c is not None:
            out.append({'check': f'{key}_equal', 'passed': b == c, 'baseline': b, 'current': c})
    return out


def _usable(entry, allowed):
    return entry['value_percent'] is not None and entry['class'] in allowed


def compare_scenario(base: dict, cur: dict, allowed: set) -> dict:
    goals, values = {}, []
    for goal, comps in GOALS.items():
        common = [m for m in comps
                  if _usable(base['metrics'][m], allowed) and _usable(cur['metrics'][m], allowed)]
        only_one = [m for m in comps
                    if _usable(base['metrics'][m], allowed) != _usable(cur['metrics'][m], allowed)]
        g = {'components_used': common, 'components_in_one_experiment_only': only_one}
        if not common:
            g.update({'baseline_score': None, 'current_score': None, 'change_pp': None,
                      'improvement_percent': None,
                      'status': 'not_comparable_missing_in_one_or_both'})
        else:
            b = sum(base['metrics'][m]['value_percent'] for m in common) / len(common)
            c = sum(cur['metrics'][m]['value_percent'] for m in common) / len(common)
            i = improvement(b, c)
            values.append(i)
            classes = sorted({base['metrics'][m]['class'] for m in common}
                             | {cur['metrics'][m]['class'] for m in common})
            g.update({'baseline_score': _round(b), 'current_score': _round(c),
                      'change_pp': _round(c - b), 'improvement_percent': _round(i),
                      'evidence_classes': classes,
                      'coverage': f'{len(common)}/{len(comps)}',
                      'status': 'compared'})
        goals[goal] = g
    n = len(values)
    return {
        'goals': goals,
        'coverage': f'{n}/3',
        'adapt_percent': _round(sum(values) / 3) if n == 3 else None,
        'adapt_partial_mean': _round(sum(values) / n) if 0 < n < 3 else None,
        'status': 'official' if n == 3 else ('partial' if n else 'not_evaluable'),
    }


def calculate(base: dict, cur: dict) -> dict:
    checks = comparability_checks(base, cur)
    failed = [c['check'] for c in checks if not c['passed']]
    comparability = 'not_comparable' if failed else 'comparable_by_automatic_checks'
    return {
        'baseline_task_id': base['task_id'],
        'current_task_id': cur['task_id'],
        'comparability': comparability,
        'comparability_checks': checks,
        'comparability_failed_checks': failed,
        'scenarios': {name: compare_scenario(base, cur, allowed)
                      for name, allowed in SCENARIOS.items()},
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default='/home/resilience/EXP_SUMMARY/auto',
                    help='RUN_TASK.py results root holding exp<N>/<metric>_result.json')
    ap.add_argument('--baseline', type=int, required=True, help='first experiment task id')
    ap.add_argument('--current', type=int, action='append', required=True, help='later task id; repeatable')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()

    root = Path(a.root)
    base = collect_experiment(root, a.baseline)
    currents = [collect_experiment(root, t) for t in a.current]
    result = {
        'schema': 'adapt.result.v2',
        'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'metric': 'Adapt - resilience improvement rate',
        'goal_composition': {g: list(c) for g, c in GOALS.items()},
        'formula': {
            'improvement': 'G_t>G_1: (G_t-G_1)/(100-G_1)*100; G_t==G_1: 0; G_t<G_1: (G_t-G_1)/G_1*100',
            'adapt': '(I_Anticipate + I_Withstand + I_Recover) / 3, only when all three Goals are comparable',
        },
        'scenario_definitions': {k: sorted(v) for k, v in SCENARIOS.items()},
        'experiments': {str(e['task_id']): {k: e[k] for k in ('metrics', 'adr_detail', 'warnings')}
                        for e in [base] + currents},
        'comparisons': [calculate(base, c) for c in currents],
        'inputs': base['inputs'] + [i for c in currents for i in c['inputs']],
        'notes': [
            'Credited values (upstream_blocked_credit) are policy values, not measurements.',
            'Withstand is compared only on components available in both experiments.',
            'Anticipate = mean(ADR, VRR); ADR uses the provisional_ADR_percent code result.',
            'An official Adapt needs all three Goals; partial means must be reported with coverage n/3.',
        ],
    }
    Path(a.out).write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    for comp in result['comparisons']:
        print(f"Adapt Task {comp['baseline_task_id']} -> {comp['current_task_id']} "
              f"[comparability: {comp['comparability']}]")
        for name, s in comp['scenarios'].items():
            val = s['adapt_percent'] if s['adapt_percent'] is not None else s['adapt_partial_mean']
            label = 'Adapt' if s['adapt_percent'] is not None else 'partial mean'
            print(f"  {name:32s} {s['status']:13s} coverage {s['coverage']}  {label}: {val}")
            for g, d in s['goals'].items():
                if d['improvement_percent'] is not None:
                    print(f"      {g:10s} {d['baseline_score']} -> {d['current_score']} "
                          f"({d['change_pp']:+} pp) I={d['improvement_percent']}%  {d['components_used']}")
    print('Wrote', a.out)


if __name__ == '__main__':
    main()
