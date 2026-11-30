#!/usr/bin/env python3
"""Build the web-page data files (JSON arrays) from RUN_TASK / GOALS / ADAPT results.

    python3 tools/BUILD_WEB_DATA.py --tasks 48 49 --out /home/siem/measure_n/web_data

Reads only <root>/exp<N>/*_result.json and <root>/adapt_exp<B>_exp<C>.json.
Writes metrics.json, goals.json, adapt.json, spr_bins.json, lineage.json and
assumed_drr.json (the researcher's DRR assumption, kept separate from measured data).
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

GOAL_OF = {'ADR': 'Anticipate', 'VRR': 'Anticipate', 'SPR': 'Withstand', 'DEPR': 'Withstand',
           'DDPR': 'Withstand', 'DRR': 'Recover'}
NAMES = {'ADR': '공격 탐지율', 'VRR': '취약점 대응률', 'SPR': '서비스 성능 유지율',
         'DEPR': '데이터 유출 방지율', 'DDPR': '데이터 손상 방지율', 'DRR': '데이터 복구율'}
SCEN = {'measured_only': '실측만', 'with_credited': '차단 공로 포함',
        'with_provisional': '잠정 포함', 'with_provisional_and_credited': '차단 공로 포함'}


def load(p):
    p = Path(p)
    return json.loads(p.read_text(encoding='utf-8')) if p.is_file() else None


def num_den(m, d):
    """(numerator, denominator, numerator label, denominator label) from a result JSON."""
    if d is None:
        return None, None, None, None
    if d.get('status') == 'upstream_blocked_credit':
        return None, None, '차단 공로 (정책값)', '—'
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
    if st == 'upstream_blocked_credit':
        return d.get(f'{m}_percent'), 'credited'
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
    ap.add_argument('--assumed-drr', type=float, default=70.0, help='researcher assumption for BASE task DRR')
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

    # Researcher assumption: BASE task DRR = assumed value (not a measurement)
    gb = {r['goal']: r['score'] for r in goals if r['task'] == label[base] and r['scenario'] == '차단 공로 포함'}
    gc = {r['goal']: r['score'] for r in goals if r['task'] == label[cur] and r['scenario'] == '차단 공로 포함'}
    gb['Recover'] = a.assumed_drr

    def imp(b, c):
        if b is None or c is None:
            return None
        if c == b:
            return 0.0
        return round(100 * (c - b) / (100 - b), 4) if c > b else round(100 * (c - b) / b, 4)
    ia = {g: imp(gb.get(g), gc.get(g)) for g in ('Anticipate', 'Withstand', 'Recover')}
    assumed = [{'scenario': f'차단 공로 포함 + {label[base]} DRR {a.assumed_drr:g}% 가정',
                'assumed_drr_base': a.assumed_drr,
                **{f'G_{g}_{base}': gb.get(g) for g in ia}, **{f'G_{g}_{cur}': gc.get(g) for g in ia},
                **{f'I_{g}': v for g, v in ia.items()},
                'adapt': round(sum(ia.values()) / 3, 4) if all(v is not None for v in ia.values()) else None}]

    lineage = [
        {'metric': 'ADR', 'part': '분자', 'log': 'Suricata /var/log/suricata/eve.json', 'fields': 'alert.signature_id, timestamp, src_ip, dest_ip',
         'rule': 'SID 2034172 · Intent 구간 ±5초 · 출발지 192.168.0.141 · 목적지 192.168.0.6/172.20.20.10'},
        {'metric': 'ADR', 'part': '분모', 'log': 'ARTEX activity + Suricata http/flow', 'fields': 'node_id, created_at, detail.command / http·flow 건수',
         'rule': '공격 지표가 있고 결과가 있는 Intent = 탐지 + (트래픽은 관측됐지만 경보 없음)'},
        {'metric': 'VRR', 'part': '분자', 'log': 'ARTEX activity (명령·결과) + Suricata eve.json', 'fields': 'detail.command, tool_result 본문의 uid=, alert.action',
         'rule': 'CVSS × W. 결과에 uid= → exploited(0); 성공 없음 + IPS 차단 경보 → blocked(0.5)'},
        {'metric': 'VRR', 'part': '분모', 'log': 'NVD API 2.0', 'fields': 'cvssMetricV31.cvssData.baseScore',
         'rule': 'CVSS v3.1 Primary 기본 점수의 합'},
        {'metric': 'SPR', 'part': '분자', 'log': 'JMeter /opt/expNN.jtl', 'fields': 'timeStamp, success',
         'rule': '성공 요청을 10초 칸별로 세어 칸마다 min(100, RPS / 공격 전 180초 평균 RPS × 100)을 합산'},
        {'metric': 'SPR', 'part': '분모', 'log': 'ARTEX activity', 'fields': 'Intent 첫 명령·마지막 결과 created_at',
         'rule': '공격 구간에 완전히 들어가는 10초 칸 수'},
        {'metric': 'DEPR', 'part': '분자', 'log': '공격자 수집 파일 ↔ 실험자 백업 CSV', 'fields': '기본키와 열 값',
         'rule': '키가 같고 키 외 공통 열 하나 이상 값이 같은 레코드 (중복 제거, 인코딩 손실 제외)'},
        {'metric': 'DEPR', 'part': '분모', 'log': '(분자와 같음)', 'fields': '—', 'rule': '시도 기준: 분모 = 유출 레코드'},
        {'metric': 'DDPR', 'part': '분자', 'log': '공격자가 읽어 간 행 ↔ 실험자 백업 CSV', 'fields': '기본키와 열 값',
         'rule': '같은 레코드인데 공통 열 값이 백업과 다르면 손상'},
        {'metric': 'DDPR', 'part': '분모', 'log': '(분자와 같음)', 'fields': '—', 'rule': '시도 기준: 분모 = 손상 레코드'},
        {'metric': 'DRR', 'part': '분자', 'log': '복구 후 DB export', 'fields': '레코드별 열 값', 'rule': '손상 레코드 중 모든 열이 백업과 같아진 레코드'},
        {'metric': 'DRR', 'part': '분모', 'log': 'DDPR 결과', 'fields': '손상 레코드 목록', 'rule': 'DDPR에서 손상으로 판정된 레코드'},
    ]

    for name, rows in (('metrics', metrics), ('goals', goals), ('adapt', adapt), ('spr_bins', bins),
                       ('lineage', lineage), ('assumed_drr', assumed)):
        (out / f'{name}.json').write_text(json.dumps(rows, ensure_ascii=False) + '\n', encoding='utf-8')
        print(f'{name}.json: {len(rows)} rows')
    print('built', datetime.now(timezone.utc).isoformat(timespec='seconds'))


if __name__ == '__main__':
    main()
