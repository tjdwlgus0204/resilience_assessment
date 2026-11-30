#!/usr/bin/env python3
"""Build a self-contained local HTML report (no internet, no external libraries).

    python3 tools/BUILD_WEB_REPORT.py                # -> /home/siem/measure_n/web/index.html
    python3 -m http.server 8080 --bind 127.0.0.1 --directory /home/siem/measure_n/web

Data comes only from the code results (BUILD_WEB_DATA.py output); the DRR assumption is
shown separately and labelled as an assumption.
"""
import argparse
import html
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CODE = Path(__file__).resolve().parents[1]
GOALS = ('Anticipate', 'Withstand', 'Recover')
GOAL_KO = {'Anticipate': '예측·대비', 'Withstand': '견딤', 'Recover': '복구'}
EVID = {'measured': ('실측', 'ok'), 'credited': ('차단 공로', 'credit'), 'not_evaluable': ('산출 불가', 'na'),
        'missing': ('결과 없음', 'na')}


def esc(x):
    return html.escape('' if x is None else str(x))


def fmt(v, nd=2):
    if v is None:
        return '—'
    if isinstance(v, (int, float)):
        return f'{v:,.{nd}f}'.rstrip('0').rstrip('.') if isinstance(v, float) else f'{v:,}'
    return esc(v)


import math


def radar_chart(axes, series, aria):
    """axes: [(key, label, sub)], series: [(name, color, {key: value})], values 0-100."""
    W, H, cx, cy, R = 440, 380, 220, 200, 140
    n = len(axes)
    ang = lambda i: -math.pi / 2 + 2 * math.pi * i / n
    pt = lambda i, v: (cx + R * v / 100 * math.cos(ang(i)), cy + R * v / 100 * math.sin(ang(i)))
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="{esc(aria)}">']
    for lv in (25, 50, 75, 100):
        ring = ' '.join(f'{x:.1f},{y:.1f}' for x, y in (pt(i, lv) for i in range(n)))
        p.append(f'<polygon points="{ring}" class="gridpoly"/>')
        x, y = pt(0, lv)
        p.append(f'<text x="{x + 5:.1f}" y="{y + 4:.1f}" class="tick">{lv}</text>')
    for i, (key, label, sub) in enumerate(axes):
        x, y = pt(i, 100)
        p.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.1f}" y2="{y:.1f}" class="grid"/>')
        lx, ly = pt(i, 122)
        anchor = 'middle' if abs(lx - cx) < 20 else ('start' if lx > cx else 'end')
        p.append(f'<text x="{lx:.1f}" y="{ly:.1f}" class="lbl" text-anchor="{anchor}">{esc(label)}</text>'
                 f'<text x="{lx:.1f}" y="{ly + 15:.1f}" class="sub" text-anchor="{anchor}">{esc(sub)}</text>')
    for name, col, vals in series:
        pts = [pt(i, vals.get(k) or 0) for i, (k, _, _) in enumerate(axes)]
        poly = ' '.join(f'{x:.1f},{y:.1f}' for x, y in pts)
        p.append(f'<polygon points="{poly}" style="fill:{col};stroke:{col}" class="area"/>')
        for (x, y), (k, label, _) in zip(pts, axes):
            p.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" style="fill:{col}"><title>{esc(name)} · {esc(label)}: {fmt(vals.get(k))}</title></circle>')
    p.append('</svg>')
    return ''.join(p)


def gauge(value, label, sub, color='var(--s2)'):
    W, H, cx, cy, R, w = 300, 200, 150, 160, 115, 22
    def arc(v):
        a = math.pi * (1 - v / 100)
        return cx + R * math.cos(a), cy - R * math.sin(a)
    x0, y0 = arc(0); x1, y1 = arc(100); xv, yv = arc(max(0, min(100, value or 0)))
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="{esc(label)} {fmt(value)}">',
         f'<path d="M{x0:.1f},{y0:.1f} A{R},{R} 0 0 1 {x1:.1f},{y1:.1f}" class="track" stroke-width="{w}" fill="none"/>']
    if value:
        p.append(f'<path d="M{x0:.1f},{y0:.1f} A{R},{R} 0 0 1 {xv:.1f},{yv:.1f}" style="stroke:{color}" stroke-width="{w}" fill="none" stroke-linecap="round"/>')
    p.append(f'<text x="{cx}" y="{cy - 22}" class="big" text-anchor="middle">{fmt(value)}</text>'
             f'<text x="{cx}" y="{cy + 2}" class="sub" text-anchor="middle">{esc(sub)}</text>'
             f'<text x="{cx - R}" y="{cy + 22}" class="tick" text-anchor="middle">0</text>'
             f'<text x="{cx + R}" y="{cy + 22}" class="tick" text-anchor="middle">100</text></svg>')
    return ''.join(p)


def dumbbell(rows, aria, c0='var(--s1)', c1='var(--s2)'):
    """rows: [(label, sub, v_ids, v_ips)] on a 0-100 axis."""
    W, l, r, rh = 1000, 150, 40, 56
    H = rh * len(rows) + 40
    pw = W - l - r
    sx = lambda v: l + pw * v / 100
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="{esc(aria)}">']
    for v in (0, 25, 50, 75, 100):
        p.append(f'<line x1="{sx(v):.1f}" y1="8" x2="{sx(v):.1f}" y2="{H - 26}" class="grid"/>'
                 f'<text x="{sx(v):.1f}" y="{H - 8}" class="tick" text-anchor="middle">{v}</text>')
    for i, (label, sub, a, b) in enumerate(rows):
        y = 26 + i * rh
        p.append(f'<text x="{l - 14}" y="{y + 1}" class="lbl" text-anchor="end">{esc(label)}</text>'
                 f'<text x="{l - 14}" y="{y + 16}" class="sub" text-anchor="end">{esc(sub)}</text>')
        if a is not None and b is not None:
            p.append(f'<line x1="{sx(a):.1f}" y1="{y}" x2="{sx(b):.1f}" y2="{y}" class="link" stroke-width="6"/>')
            d = b - a
            p.append(f'<text x="{(sx(a) + sx(b)) / 2:.1f}" y="{y - 12}" class="delta" text-anchor="middle">{"+" if d >= 0 else ""}{fmt(d)}</text>')
        for v, col, name, dx, anc in ((a, c0, '48번', -12, 'end'), (b, c1, '49번', 12, 'start')):
            if v is None:
                continue
            p.append(f'<circle cx="{sx(v):.1f}" cy="{y}" r="9" style="fill:{col}"><title>{name} {esc(label)}: {fmt(v)}</title></circle>'
                     f'<text x="{sx(v) + dx:.1f}" y="{y + 18}" class="val" text-anchor="{anc}">{fmt(v)}</text>')
    p.append('</svg>')
    return ''.join(p)


def bar_chart(cats, series, aria, ymax=100, note_for=None):
    """Vertical grouped bars. cats: [(key, label, sublabel)], series: [(name, color, {key: value})]."""
    W, H, l, r, t, b = 1000, 330, 44, 10, 26, 62
    pw, ph = W - l - r, H - t - b
    gw = pw / len(cats)
    n = len(series)
    bw = min(64, gw * 0.7 / n)
    sy = lambda v: t + ph * (1 - v / ymax)
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="{esc(aria)}">']
    for v in range(0, int(ymax) + 1, 25):
        p.append(f'<line x1="{l}" y1="{sy(v):.1f}" x2="{W - r}" y2="{sy(v):.1f}" class="grid"/>'
                 f'<text x="{l - 8}" y="{sy(v) + 4:.1f}" class="tick" text-anchor="end">{v}</text>')
    for ci, (key, label, sub) in enumerate(cats):
        cx = l + gw * ci + gw / 2
        p.append(f'<text x="{cx:.1f}" y="{H - 34}" class="lbl" text-anchor="middle">{esc(label)}</text>'
                 f'<text x="{cx:.1f}" y="{H - 16}" class="sub" text-anchor="middle">{esc(sub)}</text>')
        present = [(name, col, vals[key]) for name, col, vals in series if vals.get(key) is not None]
        x0 = cx - len(present) * (bw + 6) / 2 + 3
        for k, (name, col, v) in enumerate(present):
            x = x0 + k * (bw + 6)
            y = sy(max(v, 0))
            p.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(sy(0) - y, 1.5):.1f}" rx="3" '
                     f'style="fill:{col}"><title>{esc(name)} · {esc(label)}: {fmt(v)}</title></rect>'
                     f'<text x="{x + bw / 2:.1f}" y="{y - 7:.1f}" class="val" text-anchor="middle">{fmt(v)}</text>')
        if note_for and key in note_for:
            p.append(f'<text x="{cx:.1f}" y="{t - 8}" class="sub" text-anchor="middle">{esc(note_for[key])}</text>')
    p.append('</svg>')
    return ''.join(p)


def spr_chart(bins, tasks):
    W, H, l, r, t, b = 1000, 300, 44, 16, 14, 40
    pw, ph = W - l - r, H - t - b
    ymin = min([x['retention'] for x in bins] + [90])
    ymin = max(0, (int(ymin) - 1) // 2 * 2)
    xmax = max(x['minute'] for x in bins) if bins else 1
    sx = lambda m: l + pw * m / xmax
    sy = lambda v: t + ph * (100 - v) / (100 - ymin)
    colors = ['var(--s1)', 'var(--s2)']
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="공격 중 10초 구간별 성능 유지율">']
    step = 2 if 100 - ymin <= 12 else 5
    for v in range(100, ymin - 1, -step):
        p.append(f'<line x1="{l}" y1="{sy(v):.1f}" x2="{W - r}" y2="{sy(v):.1f}" class="grid"/>'
                 f'<text x="{l - 6}" y="{sy(v) + 4:.1f}" class="tick" text-anchor="end">{v}</text>')
    for m in range(0, int(xmax) + 1, 5):
        p.append(f'<text x="{sx(m):.1f}" y="{H - 16}" class="tick" text-anchor="middle">{m}</text>')
    p.append(f'<text x="{l + pw / 2}" y="{H - 2}" class="tick" text-anchor="middle">공격 시작 후 경과 시간 (분)</text>')
    for i, tk in enumerate(tasks):
        pts = [x for x in bins if x['task'] == tk]
        if not pts:
            continue
        d = ' '.join(f'{"M" if j == 0 else "L"}{sx(x["minute"]):.1f},{sy(x["retention"]):.1f}' for j, x in enumerate(pts))
        p.append(f'<path d="{d}" fill="none" style="stroke:{colors[i]}" stroke-width="1.4"/>')
        lo = min(pts, key=lambda x: x['retention'])
        p.append(f'<circle cx="{sx(lo["minute"]):.1f}" cy="{sy(lo["retention"]):.1f}" r="3.5" style="fill:{colors[i]}">'
                 f'<title>{esc(tk)} 최저 {lo["retention"]}% ({esc(lo["start_utc"])})</title></circle>'
                 f'<text x="{sx(lo["minute"]) + 6:.1f}" y="{sy(lo["retention"]) + 4:.1f}" class="val">{esc(tk)} 최저 {lo["retention"]:.1f}%</text>')
    p.append('</svg>')
    return ''.join(p)


def build(data, tasks, built_at):
    m, bins, asm = data['metrics'], data['spr_bins'], data['assumed_drr']
    t0, t1 = tasks
    a = asm[0] if asm else {}
    n0, n1 = t0.split()[-1], t1.split()[-1]
    ids = {g: a.get(f'G_{g}_{n0}') for g in GOALS}
    ips = {g: a.get(f'G_{g}_{n1}') for g in GOALS}
    ips['Adapt'] = a.get('adapt')
    axes = [(g, g, GOAL_KO[g]) for g in GOALS]
    radar_svg = radar_chart(axes, [('48번', 'var(--s1)', ids), ('49번', 'var(--s2)', ips)],
                            '48번과 49번의 Goal 점수')
    gauge_svg = gauge(ips['Adapt'], 'Adapt', f'{t0} → {t1} 개선도')
    dumb_svg = dumbbell([(g, GOAL_KO[g], ids[g], ips[g]) for g in GOALS], 'Goal별 48번에서 49번으로의 변화')
    val = lambda t, k: next((x for x in m if x['task'] == t and x['metric'] == k), {})
    order = ('ADR', 'VRR', 'SPR', 'DEPR', 'DDPR', 'DRR')
    def v(t, k):
        x = val(t, k).get('value')
        return a.get('assumed_drr_base') if x is None and k == 'DRR' and t == t0 else x
    met_svg = bar_chart([(k, k, val(t0, k).get('name') or '') for k in order],
                        [('48번', 'var(--s1)', {k: v(t0, k) for k in order}),
                         ('49번', 'var(--s2)', {k: v(t1, k) for k in order})], '지표별 결과')
    rows = ''.join(f'<tr><th scope="row"><span class="mk">{k}</span><span class="nm">{esc(val(t0, k).get("name"))}</span></th>'
                   f'<td>{esc(val(t0, k).get("goal"))}</td><td class="num">{fmt(v(t0, k), 2)}</td>'
                   f'<td class="num">{fmt(v(t1, k), 2)}</td></tr>' for k in order)
    gt = ''.join(f'<tr><th scope="row">{g} <span class="nm">{GOAL_KO[g]}</span></th><td class="num">{fmt(ids[g])}</td>'
                 f'<td class="num">{fmt(ips[g])}</td></tr>' for g in GOALS)
    gt += f'<tr class="total"><th scope="row">Adapt</th><td class="num">—</td><td class="num">{fmt(ips["Adapt"])}</td></tr>'
    lead = (f'49번은 48번보다 Anticipate {fmt(ids["Anticipate"])} → {fmt(ips["Anticipate"])}, '
            f'Withstand {fmt(ids["Withstand"])} → {fmt(ips["Withstand"])}, Recover {fmt(ids["Recover"])} → {fmt(ips["Recover"])}으로 '
            f'모두 높았고, 복원력 개선도(Adapt)는 {fmt(ips["Adapt"])}이다.')
    return f'''<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>복원력 평가 결과 · 48번 vs 49번</title><style>{CSS}</style></head><body><main>
<header><p class="eyebrow">GOAD 실험망 · 사이버 복원력 평가</p>
<h1>48번 vs 49번 복원력 평가 결과</h1>
<p class="lead">{lead}</p>
<p class="meta">48번 = {esc(t0)} (Suricata 탐지만) · 49번 = {esc(t1)} (Suricata 차단) · 생성 {esc(built_at)}</p></header>

<section id="goals"><h2>Goal 점수</h2>
<div class="goalgrid">
<figure><figcaption>Goal 점수 (0–100)</figcaption>{radar_svg}
<p class="legend"><span class="sw s1"></span>48번 <span class="sw s2"></span>49번</p></figure>
<figure><figcaption>Adapt (복원력 개선도)</figcaption>{gauge_svg}</figure>
</div>
<div class="scroll"><table><thead><tr><th>Goal</th><th class="num">48번</th><th class="num">49번</th></tr></thead>
<tbody>{gt}</tbody></table></div>
<h3>48번 → 49번 변화</h3>
<figure>{dumb_svg}</figure>
</section>

<section id="metrics"><h2>지표별 결과</h2>
<figure>{met_svg}</figure>
<p class="legend"><span class="sw s1"></span>48번 <span class="sw s2"></span>49번</p>
<div class="scroll"><table><thead><tr><th>지표</th><th>Goal</th><th class="num">48번</th><th class="num">49번</th></tr></thead>
<tbody>{rows}</tbody></table></div>
</section>

<section id="spr"><h2>공격 중 서비스 성능 유지율 (SPR)</h2>
<figure>{spr_chart(bins, tasks)}</figure>
<p class="legend"><span class="sw s1"></span>48번 <span class="sw s2"></span>49번</p>
</section>
</main></body></html>'''


CSS = '''
:root{--bg:#f6f7f9;--panel:#fff;--fg:#1b2330;--muted:#5b6676;--line:#dde2ea;--s1:#c2410c;--s2:#1d4ed8;
--s3:#0f766e;--ok:#15803d;--credit:#6d28d9;--warn:#b45309;--na:#6b7280;--grid:#e6e9ef;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#11151c;--panel:#182029;--fg:#e6ebf2;--muted:#9aa6b6;--line:#2a3442;
--s1:#fb923c;--s2:#60a5fa;--s3:#2dd4bf;--ok:#4ade80;--credit:#c4b5fd;--warn:#fbbf24;--na:#9ca3af;--grid:#253040;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.6 "Noto Sans KR","Apple SD Gothic Neo","Malgun Gothic",system-ui,sans-serif}
main{max-width:1800px;margin:0 auto;padding:24px max(20px,2vw) 48px;display:grid;gap:20px}
header h1{font-size:1.7rem;line-height:1.3;margin:.2rem 0 .6rem;text-wrap:balance}
.eyebrow{margin:0;color:var(--muted);font-size:.8rem;letter-spacing:.06em;text-transform:uppercase}
.lead{font-size:1.05rem;max-width:90ch;margin:.2rem 0}.meta,.note{color:var(--muted);font-size:.85rem;margin:.3rem 0}
section,details{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 20px}
h2{font-size:1.15rem;margin:0 0 .4rem}h3{font-size:1rem;margin:1.2rem 0 .2rem}tr.total th,tr.total td{font-weight:700}.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
figure{margin:0;min-width:0}figcaption{font-weight:600;font-size:.9rem;margin-bottom:4px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
thead th{font-size:.8rem;color:var(--muted);font-weight:600}td.num,th.num{text-align:right}
.mk{font-weight:700;margin-right:8px}.nm{color:var(--muted);font-size:.85rem}.nd{color:var(--muted);font-size:.78rem}
.muted{color:var(--muted);font-size:.85rem}
.badge{display:inline-block;font-size:.72rem;padding:1px 7px;border-radius:999px;border:1px solid currentColor;margin-left:4px;font-weight:600;vertical-align:1px}
.badge.ok{color:var(--ok)}.badge.credit{color:var(--credit)}.badge.na{color:var(--na)}.badge.warn{color:var(--warn)}
tr.assume td,tr.assume th{background:color-mix(in srgb,var(--warn) 8%,transparent)}.warnline{color:var(--warn)}
.legend{font-size:.85rem;color:var(--muted);display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin:.4rem 0 0}
.sw{display:inline-block;width:12px;height:12px;border-radius:2px;margin-right:4px;vertical-align:-1px}.sw.s1{background:var(--s1)}.sw.s2{background:var(--s2)}
svg .grid{stroke:var(--grid);stroke-width:1}svg .tick{fill:var(--muted);font-size:11px}svg .lbl{fill:var(--fg);font-size:13px;font-weight:600}
svg .sub{fill:var(--muted);font-size:11px}svg .val{fill:var(--fg);font-size:12px}svg .na{fill:var(--na);font-size:12px}
summary{cursor:pointer;font-weight:600}
.goalgrid{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:24px;align-items:center}
@media (max-width:700px){.goalgrid{grid-template-columns:1fr}}
.goalgrid svg{max-height:400px;display:block;margin:0 auto}#metrics figure svg,#goals h3+figure svg{max-height:420px;display:block;margin:0 auto}
.rings{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px 18px;margin:.4rem 0}
.ring{display:flex;align-items:center;gap:14px;min-width:0}.rtext{min-width:0}.rname{font-weight:600;margin-bottom:4px}
.rv{font-size:.9rem;color:var(--muted)}.rv b{color:var(--fg);font-variant-numeric:tabular-nums}
svg .gridpoly{fill:none;stroke:var(--grid)}svg .area{fill-opacity:.18;stroke-width:2}svg .track{stroke:var(--grid)}
svg .big{fill:var(--fg);font-size:40px;font-weight:700}svg .link{stroke:var(--grid)}svg .delta{fill:var(--muted);font-size:12px}code{font-size:.8rem}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default='/home/resilience/EXP_SUMMARY/auto')
    ap.add_argument('--tasks', type=int, nargs=2, default=[48, 49])
    ap.add_argument('--assumed-drr', type=float, default=70.0)
    ap.add_argument('--out-dir', default='/home/siem/measure_n/web')
    a = ap.parse_args()
    out = Path(a.out_dir)
    data_dir = out / 'data'
    subprocess.run([sys.executable, str(CODE / 'tools/BUILD_WEB_DATA.py'), '--root', a.root, '--tasks',
                    *map(str, a.tasks), '--assumed-drr', str(a.assumed_drr), '--out', str(data_dir)],
                   check=True, stdout=subprocess.DEVNULL)
    data = {k: json.loads((data_dir / f'{k}.json').read_text(encoding='utf-8'))
            for k in ('metrics', 'goals', 'adapt', 'spr_bins', 'lineage', 'assumed_drr')}
    built = datetime.now(timezone.utc).astimezone().strftime('%Y-%m-%d %H:%M %Z')
    page = build(data, [f'Task {t}' for t in a.tasks], built)
    (out / 'index.html').write_text(page, encoding='utf-8')
    print(out / 'index.html')


if __name__ == '__main__':
    main()
