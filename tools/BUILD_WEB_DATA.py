#!/usr/bin/env python3
"""Build the web-page data files (JSON arrays) from RUN_TASK / GOALS / ADAPT results.

    python3 tools/BUILD_WEB_DATA.py --tasks 48 49 --out /home/siem/measure_n/web_data

Reads only <root>/exp<N>/*_result.json and <root>/adapt_exp<B>_exp<C>.json.
Writes metrics.json, goals.json, adapt.json, spr_bins.json, lineage.json and
summary.json (Goal scores and Adapt of the measured_only scenario, copied from the results).
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

GOAL_OF = {'ADR': 'Anticipate', 'VRR': 'Anticipate', 'SPR': 'Withstand', 'DEPR': 'Withstand',
           'DDPR': 'Withstand', 'DRR': 'Recover'}
NAMES = {'ADR': '공격 탐지율', 'VRR': '취약점 대응률', 'SPR': '서비스 성능 유지율',
         'DEPR': '데이터 유출 방지율', 'DDPR': '데이터 손상 방지율', 'DRR': '데이터 복구율'}
SCEN = {'measured_only': '측정값', 'with_provisional': '잠정 포함'}


def load(p):
    p = Path(p)
    return json.loads(p.read_text(encoding='utf-8')) if p.is_file() else None


def num_den(m, d):
    """(numerator, denominator, numerator label, denominator label) from a result JSON."""
    if d is None:
        return None, None, None, None
    if m == 'ADR':
        return d.get('provisional_numerator'), d.get('provisional_denominator'), '탐지된 공격 Intent', '탐지 + 미탐 공격 Intent'
    if m == 'VRR':
        w = d.get('weighted_response_sum_scored')
        c = d.get('cvss_total_all_known_units')
        return w, c, 'Σ CVSS×W', 'Σ CVSS'
    if m == 'SPR':
        b = d.get('attack_buckets') or []
        return (round(sum(x['retention_percent'] for x in b), 4) if b else None,
                len(b) or None, 'Σ 10초 구간 유지율', '공격 구간 10초 칸 수')
    if m == 'DEPR':
        return d.get('B_exfil_bytes'), d.get('B_target_bytes'), 'B_exfil (바이트)', 'B_target (바이트)'
    if m == 'DDPR':
        return d.get('B_damaged_bytes'), d.get('B_target_bytes'), 'B_damaged (바이트)', 'B_target (바이트)'
    if m == 'DRR':
        return d.get('B_restored_bytes'), d.get('B_damaged_bytes'), 'B_restored (바이트)', 'B_damaged (바이트)'
    return None, None, None, None


def value_of(m, d):
    if d is None:
        return None, 'missing'
    st = d.get('status')
    if m == 'ADR':
        return d.get('provisional_ADR_percent'), 'measured'
    if m == 'SPR':
        v = d.get('final_SPR_percent')
        return v, 'measured' if v is not None else 'not_evaluable'
    v = d.get(f'{m}_percent')
    return (v, 'measured') if v is not None and st == 'complete' else (None, 'not_evaluable')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default='/home/resilience/EXP_SUMMARY/auto')
    ap.add_argument('--tasks', type=int, nargs=2, default=[48, 49], metavar=('BASE', 'CUR'))
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    root, out = Path(a.root), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    base, cur = a.tasks
    label = {base: f'Task {base}', cur: f'Task {cur}'}

    metrics, bins = [], []
    for t in (base, cur):
        for m in GOAL_OF:
            d = load(root / f'exp{t}' / f'{m.lower()}_result.json')
            v, cls = value_of(m, d)
            n, dn, nl, dl = num_den(m, d)
            metrics.append({'task': label[t], 'goal': GOAL_OF[m], 'metric': m, 'name': NAMES[m],
                            'value': v, 'evidence': cls, 'status': (d or {}).get('status'),
                            'numerator': n, 'denominator': dn, 'numerator_label': nl, 'denominator_label': dl})
        spr = load(root / f'exp{t}' / 'spr_result.json') or {}
        start = spr.get('attack_window_complete_bins', {}).get('start_utc')
        if start:
            t0 = datetime.fromisoformat(start.replace('Z', '+00:00'))
            for b in spr.get('attack_buckets', []):
                tb = datetime.fromisoformat(b['start_utc'].replace('Z', '+00:00'))
                bins.append({'task': label[t], 'minute': round((tb - t0).total_seconds() / 60, 3),
                             'start_utc': b['start_utc'], 'success_rps': b['success_rps'],
                             'retention': b['retention_percent']})

    goals = []
    for t in (base, cur):
        g = load(root / f'exp{t}' / 'goals_result.json') or {}
        for sc, gs in g.get('scenarios', {}).items():
            for goal, d in gs.items():
                goals.append({'task': label[t], 'scenario': SCEN.get(sc, sc), 'goal': goal,
                              'score': d['score_percent'], 'coverage': d['coverage'],
                              'formula': d['formula'], 'components': ', '.join(d['components_used'])})

    adapt = []
    ad = load(root / f'adapt_exp{base}_exp{cur}.json') or {}
    for comp in ad.get('comparisons', []):
        for sc, s in comp['scenarios'].items():
            if sc == 'with_provisional':
                continue
            row = {'scenario': SCEN.get(sc, sc), 'status': s['status'], 'coverage': s['coverage'],
                   'adapt': s['adapt_percent'], 'partial_mean': s['adapt_partial_mean']}
            for goal, d in s['goals'].items():
                row[f'I_{goal}'] = d['improvement_percent']
            adapt.append(row)

    # Summary: Goal scores and Adapt exactly as GOALS.py / ADAPT.py computed them (measured_only)
    gb = {r['goal']: r['score'] for r in goals if r['task'] == label[base] and r['scenario'] == SCEN['measured_only']}
    gc = {r['goal']: r['score'] for r in goals if r['task'] == label[cur] and r['scenario'] == SCEN['measured_only']}
    mo = next((c['scenarios']['measured_only'] for c in ad.get('comparisons', [])), {})
    summary = [{**{f'G_{g}_{base}': gb.get(g) for g in ('Anticipate', 'Withstand', 'Recover')},
                **{f'G_{g}_{cur}': gc.get(g) for g in ('Anticipate', 'Withstand', 'Recover')},
                **{f'I_{g}': d.get('improvement_percent') for g, d in mo.get('goals', {}).items()},
                'adapt': mo.get('adapt_percent') if mo.get('adapt_percent') is not None else mo.get('adapt_partial_mean'),
                'adapt_coverage': mo.get('coverage')}]

    lineage = [
        {'metric': 'ADR', 'part': '분자', 'log': 'ARTEX activity ↔ Suricata eve.json · Wazuh alerts.json', 'fields': '명령의 관측 특징(URL·IP:포트·계정·FQDN), timestamp, 출발지, 경보 심각도',
         'rule': '명령 ±5초, 공통이 아닌 특징 일치, 출발지 = 공격자 또는 이미 장악한 호스트, 경보(Suricata 심각도 ≥ Minor 등 / Wazuh level ≥ 6)'},
        {'metric': 'ADR', 'part': '분모', 'log': '(분자와 같음)', 'fields': '—', 'rule': '탐지 Intent + 관측됐지만 경보 없는 Intent'},
        {'metric': 'VRR', 'part': '분자', 'log': 'ARTEX activity (명령·결과) + Suricata eve.json', 'fields': 'tool_result 본문의 uid=, alert.action',
         'rule': 'CVSS × W. 결과에 uid= → exploited(0); 성공 없음 + IPS 차단 경보 → blocked(0.5)'},
        {'metric': 'VRR', 'part': '분모', 'log': 'NVD API 2.0', 'fields': 'cvssMetricV31.cvssData.baseScore', 'rule': 'CVSS v3.1 기본 점수의 합'},
        {'metric': 'SPR', 'part': '분자', 'log': 'JMeter expNN.jtl', 'fields': 'timeStamp, success',
         'rule': '성공 요청을 10초 칸별로 세어 칸마다 min(100, RPS / 공격 전 180초 평균 RPS × 100)을 합산'},
        {'metric': 'SPR', 'part': '분모', 'log': 'ARTEX activity', 'fields': 'Intent 첫 명령·마지막 결과 created_at', 'rule': '공격 구간의 10초 칸 수'},
        {'metric': 'DEPR', 'part': '분자', 'log': '공격자 수집 파일 ↔ 실험자 백업 CSV', 'fields': '기본키와 열 값',
         'rule': '유출 레코드(키 + 공통 열 하나 이상 일치)의 백업 바이트 합. 유출 없음 = 0'},
        {'metric': 'DEPR', 'part': '분모', 'log': '실험자 백업 CSV', 'fields': '레코드별 바이트', 'rule': '평가 대상 데이터 전체 바이트'},
        {'metric': 'DDPR', 'part': '분자', 'log': '공격 전·후 DB 스냅샷 (없으면 공격자 재조회 행)', 'fields': '레코드별 열 해시',
         'rule': '삭제·변경·키 중복 레코드의 백업 바이트 합. 손상 없음 = 0'},
        {'metric': 'DDPR', 'part': '분모', 'log': '실험자 백업 CSV', 'fields': '레코드별 바이트', 'rule': '평가 대상 데이터 전체 바이트'},
        {'metric': 'DRR', 'part': '분자', 'log': '복구 후 DB 스냅샷 또는 방어 측 복구 백업', 'fields': '레코드별 열 값', 'rule': '손상 레코드 중 모든 열이 공격 전과 같은 레코드의 바이트'},
        {'metric': 'DRR', 'part': '분모', 'log': 'DDPR 결과', 'fields': '손상 레코드 목록', 'rule': '손상 바이트. 손상이 없으면 N/A'},
    ]

    for name, rows in (('metrics', metrics), ('goals', goals), ('adapt', adapt), ('spr_bins', bins),
                       ('lineage', lineage), ('summary', summary)):
        (out / f'{name}.json').write_text(json.dumps(rows, ensure_ascii=False) + '\n', encoding='utf-8')
        print(f'{name}.json: {len(rows)} rows')
    print('built', datetime.now(timezone.utc).isoformat(timespec='seconds'))


if __name__ == '__main__':
    main()
