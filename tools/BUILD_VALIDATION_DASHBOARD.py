#!/usr/bin/env python3
"""Build a self-contained local HTML dashboard for the operational-validation runs.

    python3 tools/BUILD_VALIDATION_DASHBOARD.py                       # tasks 54 56 5759 60
    python3 tools/BUILD_VALIDATION_DASHBOARD.py --tasks 54 56 5759 60
    python3 -m http.server 8090 --bind 127.0.0.1 --directory /home/siem/measure_n/web_validation

Reads only <root>/exp<N>/goals_result.json (produced by tools/RUN_TASK.py -> GOALS).
Every number on the page comes from that code result; nothing is typed by a person.
Latest-only: each build overwrites the page with the current result files.

These are OPERATIONAL-VALIDATION experiments, kept separate from the thesis report
(Task 48 IDS / 49 IPS), which has its own page via tools/BUILD_WEB_REPORT.py.

Design: validated data-viz palette (blue/orange/aqua = Anticipate/Withstand/Recover),
meter marks, selected light+dark modes with a theme toggle. No external libraries.
"""
import argparse
import html
import json
from datetime import datetime, timezone
from pathlib import Path

METRICS = ['ADR', 'VRR', 'SPR', 'DEPR', 'DDPR', 'DRR']
GOALS = ['Anticipate', 'Withstand', 'Recover']
METRIC_KO = {'ADR': '공격 탐지율', 'VRR': '취약점 대응률', 'SPR': '서비스 성능 유지율',
             'DEPR': '데이터 유출 방지율', 'DDPR': '데이터 손상 방지율', 'DRR': '데이터 복구율'}
GOAL_KO = {'Anticipate': '예측·대비', 'Withstand': '견딤', 'Recover': '복구'}
GOAL_OF = {'ADR': 'Anticipate', 'VRR': 'Anticipate', 'SPR': 'Withstand',
           'DEPR': 'Withstand', 'DDPR': 'Withstand', 'DRR': 'Recover'}
GOAL_VAR = {'Anticipate': 'g1', 'Withstand': 'g2', 'Recover': 'g3'}
# status -> (korean label, css class)
STATUS_KO = {
    'complete': ('측정', 'ok'),
    'code_result_sensor_health_not_verified': ('측정', 'ok'),
    'incomplete': ('미완', 'warn'),
    'not_evaluable': ('산출 불가', 'na'),
    'not_applicable': ('해당 없음', 'na'),
    'no_exfiltration_observed': ('측정', 'ok'),
}
TASK_LABEL = {48: 'Task 48', 49: 'Task 49', 5759: '통합 시나리오'}
TASK_SUB = {48: 'exp48 · Apache IDS', 49: 'exp49 · Apache IPS',
            78: 'exp78 · GitLab IDS', 79: 'exp79 · GitLab IPS',
            91: 'exp91 · Airflow IDS', 94: 'exp94 · Airflow IDS',
            96: 'exp96 · Airflow IPS',
            5759: 'ARTEX 57 + 58 + 59'}


def esc(x):
    return html.escape('' if x is None else str(x))


def task_name(t):
    return TASK_LABEL.get(t, f'Task {t}')


def task_sub(t):
    return TASK_SUB.get(t, f'exp{t}')


def fmt(v, nd=1):
    return 'N/A' if v is None else f'{v:.{nd}f}'


def status_tuple(status):
    return STATUS_KO.get(status, (status or '—', 'na'))


def meter(v, var='seq', title=''):
    """A meter mark: tinted track + hue fill. N/A -> hatched empty track."""
    ti = f' title="{esc(title)}"' if title else ''
    if v is None:
        return f'<span class="meter na"{ti}></span>'
    w = max(0.0, min(100.0, v))
    return (f'<span class="meter"{ti}>'
            f'<i style="width:{w:.2f}%;background:var(--{var})"></i></span>')


def load_task(root, t):
    p = Path(root) / f'exp{t}' / 'goals_result.json'
    if not p.is_file():
        return None
    try:
        g = json.loads(p.read_text(encoding='utf-8'))
    except json.JSONDecodeError:
        return None
    ap = Path(root) / f'exp{t}' / 'attack_path.json'
    if ap.is_file():
        try:
            g['_attack_path'] = json.loads(ap.read_text(encoding='utf-8'))
        except json.JSONDecodeError:
            pass
    st = Path(root) / f'exp{t}' / 'attack_steps.json'
    if st.is_file():
        try:
            g['_attack_steps'] = json.loads(st.read_text(encoding='utf-8'))
        except json.JSONDecodeError:
            pass
    return g


def m_cell(g, m):
    md = (g.get('metrics') or {}).get(m) or {}
    return md.get('value_percent'), md.get('status')


def goal_cell(g, goal):
    sc = ((g.get('scenarios') or {}).get('measured_only') or {}).get(goal) or {}
    return (sc.get('score_percent'), sc.get('coverage'), sc.get('formula'),
            sc.get('components_missing') or [])


# ---------------------------------------------------------------- overview
def overview(data):
    cols = ''.join(
        f'<th class="num" title="{esc(METRIC_KO[m])}"><span class="dot {GOAL_VAR[GOAL_OF[m]]}"></span>{m}</th>'
        for m in METRICS)
    gcols = ''.join(
        f'<th class="num goalhd {GOAL_VAR[goal]}">{goal}</th>' for goal in GOALS)
    rows = []
    for t, g in data:
        tds = []
        for m in METRICS:
            v, st = m_cell(g, m)
            lab, cls = status_tuple(st)
            tds.append(
                f'<td class="num"><span class="cv {"off" if v is None else ""}">{fmt(v)}'
                f'<span class="u">{"" if v is None else "%"}</span></span>'
                f'{meter(v, var=GOAL_VAR[GOAL_OF[m]], title=f"{m} {METRIC_KO[m]}: {fmt(v)}% · {lab}")}</td>')
        for goal in GOALS:
            sp, cov, _, _ = goal_cell(g, goal)
            tds.append(
                f'<td class="num goalcol {GOAL_VAR[goal]}"><span class="cv {"off" if sp is None else ""}">{fmt(sp)}'
                f'<span class="u">{"" if sp is None else "%"}</span></span>'
                f'<span class="cov">{esc(cov or "0/0")}</span></td>')
        rows.append(
            f'<tr class="orow" data-go="exp{t}" tabindex="0" role="link">'
            f'<th scope="row"><span class="tn">{esc(task_name(t))} <span class="goarrow">→</span></span>'
            f'<span class="ts">{esc(task_sub(t))}</span></th>{"".join(tds)}</tr>')
    return (f'<div class="scroll"><table class="matrix"><thead><tr>'
            f'<th scope="col">실험</th>{cols}<th class="gap"></th>{gcols}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


# ---------------------------------------------------- attack path (ARTEX intents)
OUTCOME_KO = {'success': ('성공', 'succ'), 'blocked': ('차단', 'blk'),
              'mixed': ('혼재', 'mix'), 'unknown': ('불명', 'unk')}
# tools worth emphasising as the step's distinctive action (foothold tools are common)
KEY_TOOLS = {'SQL UPDATE', 'SQL read', 'linked-server SQL', 'mstds (TDS)',
             'impacket/Kerberos', 'AS-REP hash', 'Kerberoast hash', 'port probe',
             'ssh', 'smbclient', 'secretsdump', 'evil-winrm'}


def attack_path_section(ap):
    """Render the ARTEX intent sequence. Every field is extracted by the collector's
    fixed rules (no model judgement); this only lays them out."""
    if not ap or not ap.get('intents'):
        return ''
    all_intents = ap['intents']
    shown = [it for it in all_intents if it.get('substantive')]
    hidden = len(all_intents) - len(shown)
    if not shown:                      # nothing substantive -> fall back to all
        shown, hidden = all_intents, 0
    nodes = []
    for disp, it in enumerate(shown, 1):
        lab, ocls = OUTCOME_KO.get(it.get('outcome', 'unknown'), ('불명', 'unk'))
        mitre = ''.join(
            f'<span class="apchip mi" title="{esc(nm)}">{esc(code)}</span>'
            for code, nm in zip(it.get('mitre', []), it.get('mitre_names', [])))
        tools = ''.join(
            f'<span class="apchip tl{" key" if tl in KEY_TOOLS else ""}">{esc(tl)}</span>'
            for tl in it.get('tools', []))
        hosts = ''.join(
            f'<span class="apchip ho">{esc(h)}</span>' for h in it.get('hosts', []))
        rows = ''
        if mitre:
            rows += f'<div class="aprow"><span class="aplbl">MITRE</span><span class="apset">{mitre}</span></div>'
        if tools:
            rows += f'<div class="aprow"><span class="aplbl">도구/행위</span><span class="apset">{tools}</span></div>'
        if hosts:
            rows += f'<div class="aprow"><span class="aplbl">대상</span><span class="apset">{hosts}</span></div>'
        body = rows or '<div class="aprow dim">추출된 행위·대상 없음(계획 단계)</div>'
        nodes.append(
            f'<li class="apnode ap-{ocls}">'
            f'<div class="aphd"><span class="apseq">{disp}</span>'
            f'<span class="apint">intent {esc(it.get("intent_id"))}</span>'
            f'<span class="apout {ocls}">{esc(lab)}</span>'
            f'<span class="apcnt">활동 {esc(it.get("activity_count"))}</span></div>'
            f'{body}'
            f'</li>')
    expl = ', '.join(str(x) for x in ap.get('exploration_ids', []))
    hid = f' · 계획 단계 {hidden}개 숨김' if hidden else ''
    return (
        f'<section class="apwrap"><h3 class="mh">공격 경로 <span class="aphint">· ARTEX intent 순서 '
        f'(exploration {esc(expl)}, 실질 단계 {len(shown)}개{esc(hid)})</span></h3>'
        f'<p class="apnote">ARTEX <code>activity.detail</code>에서 고정 규칙으로만 추출: '
        f'MITRE = <code>T####[.###]</code> 정규식 · 대상 = 실행 명령·출력의 IPv4 · '
        f'도구 = 명령 토큰 매칭 · 결과 = 결과행 키워드. Claude 해석 없음.</p>'
        f'<ol class="appath">{"".join(nodes)}</ol>'
        f'<div class="aplegend">'
        f'<span class="apchip tl key">굵게</span> = 그 단계의 구별되는 행위 · '
        f'<span class="apout succ">성공</span> <span class="apout blk">차단</span> '
        f'<span class="apout mix">혼재</span> <span class="apout unk">불명</span> '
        f'(결과행 키워드 규칙)</div></section>')


# ------------------------------------------- attack steps (근거/명령어/결과)
def attack_steps_section(st):
    """Render per-intent 근거(basis)/명령어(command)/결과(result), each selected by the
    collector's fixed priority rules from artex.activity. Secrets are masked there."""
    if not st or not st.get('steps'):
        return ''
    shown = [s for s in st['steps'] if s.get('substantive')]
    if not shown:
        return ''
    FIELDS = [('basis', '공격 가능 근거', 'bbasis'),
              ('command', '공격 명령어', 'bcmd'),
              ('result', '공격 결과', 'bres')]
    cards = []
    for disp, s in enumerate(shown, 1):
        rows = ''
        for key, label, cls in FIELDS:
            v = s.get(key)
            if v and v.get('text'):
                mono = ' mono' if key == 'command' else ''
                rows += (f'<div class="asrow {cls}"><span class="aslbl">{label}</span>'
                         f'<div class="asval{mono}">{esc(v["text"])}'
                         f'<span class="asid">id{esc(v.get("id"))}</span></div></div>')
            else:
                rows += (f'<div class="asrow {cls} dim"><span class="aslbl">{label}</span>'
                         f'<div class="asval">—</div></div>')
        phase = s.get('phase') or f'단계 {disp}'
        cards.append(
            f'<li class="ascard">'
            f'<div class="ashd"><span class="asseq">{disp}</span>'
            f'<span class="asphase">{esc(phase)}</span>'
            f'<span class="asint">intent {esc(s.get("intent_id"))}</span></div>'
            f'{rows}</li>')
    return (
        f'<section class="aswrap"><h3 class="mh">공격 단계 상세 '
        f'<span class="aphint">· 근거 / 명령어 / 결과</span></h3>'
        f'<p class="apnote">ARTEX <code>activity</code>에서 intent별로 고정 우선순위 규칙으로 추출: '
        f'근거=전제 기록행 · 명령어=실행 <code>tool_use</code> 명령 · 결과=<code>tool_result</code> 출력. '
        f'자격증명은 <code>[MASK]</code> 처리, Claude 해석 없음.</p>'
        f'<ol class="assteps">{"".join(cards)}</ol></section>')


# ---------------------------------------------------------------- task page
def page_task(t, g, prev_id, next_id):
    gen = (g.get('generated_at_utc') or '')[:19].replace('T', ' ')
    tiles = []
    for goal in GOALS:
        sp, cov, formula, missing = goal_cell(g, goal)
        miss = f' · 누락 {", ".join(missing)}' if missing else ''
        tiles.append(
            f'<div class="tile {GOAL_VAR[goal]}">'
            f'<div class="tl"><span class="dot {GOAL_VAR[goal]}"></span>{goal}'
            f'<span class="tko">{esc(GOAL_KO[goal])}</span></div>'
            f'<div class="tv">{fmt(sp)}<span class="u">{"" if sp is None else "%"}</span></div>'
            f'{meter(sp, var=GOAL_VAR[goal])}'
            f'<div class="tc">{esc(cov or "0/0")} 지표 · {esc(formula or "—")}{esc(miss)}</div></div>')
    groups = []
    for goal in GOALS:
        sub = [m for m in METRICS if GOAL_OF[m] == goal]
        cells = []
        for m in sub:
            v, st = m_cell(g, m)
            lab, cls = status_tuple(st)
            badge = f'<span class="badge {cls}">{esc(lab)}</span>' if cls != 'ok' else ''
            cells.append(
                f'<div class="mrow">'
                f'<div class="ml"><span class="mk">{m}</span>'
                f'<span class="mko">{esc(METRIC_KO[m])}</span>{badge}</div>'
                f'{meter(v, var=GOAL_VAR[goal], title=f"{fmt(v)}% · {lab}")}'
                f'<div class="mv {"off" if v is None else ""}">{fmt(v)}'
                f'<span class="u">{"" if v is None else "%"}</span></div></div>')
        groups.append(
            f'<div class="mgroup"><div class="gh {GOAL_VAR[goal]}">'
            f'<span class="dot {GOAL_VAR[goal]}"></span>{goal}'
            f'<span class="gko">{esc(GOAL_KO[goal])}</span></div>{"".join(cells)}</div>')
    nav = (f'<div class="pagenav">'
           f'<button class="pn prev" data-go="{prev_id}" type="button">← 이전</button>'
           f'<button class="pn next" data-go="{next_id}" type="button">다음 →</button></div>')
    return (f'<section class="page exp" id="exp{t}" role="tabpanel" hidden>'
            f'<div class="exphd"><div><h2>{esc(task_name(t))}</h2>'
            f'<span class="expsub">{esc(task_sub(t))}</span></div>'
            f'<span class="gentime">생성 {esc(gen)}Z</span></div>'
            f'<div class="tiles big">{"".join(tiles)}</div>'
            f'<h3 class="mh">지표 상세</h3>'
            f'<div class="mgroups cols">{"".join(groups)}</div>'
            f'{attack_path_section(g.get("_attack_path"))}'
            f'{attack_steps_section(g.get("_attack_steps"))}'
            f'{nav}</section>')


def build(data, generated):
    legend = ''.join(
        f'<span class="lk"><span class="dot {GOAL_VAR[goal]}"></span>{goal} '
        f'<span class="lko">{esc(GOAL_KO[goal])}</span></span>' for goal in GOALS)
    tasks_arg = ' '.join(str(t) for t, _ in data)

    # page ids in order: overview first, then one per task
    ids = ['overview'] + [f'exp{t}' for t, _ in data]
    # tab buttons
    tabs = ['<button class="tab" data-go="overview" role="tab">개요</button>']
    for t, _ in data:
        tabs.append(f'<button class="tab" data-go="exp{t}" role="tab">'
                    f'{esc(task_name(t))}<span class="tabsub">{esc(task_sub(t))}</span></button>')
    nav = f'<nav class="tabs" role="tablist">{"".join(tabs)}</nav>'

    # overview page
    overview_page = (
        f'<section class="page panel" id="overview" role="tabpanel" hidden>'
        f'<div class="panelhd"><h2>개요 · 전체 비교</h2>'
        f'<p class="sub">실험 × 6지표 | 3 Goal. 각 칸은 값과 미터 바(Goal 열 작은 글씨는 측정 지표 커버리지).</p></div>'
        f'{overview(data)}'
        f'<p class="nd ovhint">상단 탭이나 카드 숫자를 눌러 각 실험의 상세 페이지로 이동하세요.</p></section>')

    # task pages (prev/next wrap around the whole id list)
    pages = [overview_page]
    for i, (t, g) in enumerate(data):
        pos = i + 1  # index in `ids`
        prev_id = ids[pos - 1]
        next_id = ids[(pos + 1) % len(ids)]
        pages.append(page_task(t, g, prev_id, next_id))

    return f'''<!DOCTYPE html>
<html lang="ko" data-theme=""><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>운영 검증 대시보드 · 사이버 복원력</title><style>{CSS}</style></head>
<body><main class="viz-root">
<header class="hero">
  <div class="htop">
    <p class="eyebrow">GOAD 실험망 · Operational Validation</p>
    <button id="themebtn" class="themebtn" type="button" aria-label="테마 전환">◐ 테마</button>
  </div>
  <h1>사이버 복원력 지표 대시보드</h1>
  <p class="lead">검증 실험별 6개 지표와 3개 NIST Goal 점수. 모든 값은 수집기·계산기 코드의
  결과(<code>goals_result.json</code>)에서만 나옵니다.</p>
  <div class="herometa">
    <span>표시 실험 <b>{len(data)}</b>개</span>
    <span>생성 {esc(generated)}</span>
    <span class="scopetag">Task 48(IDS)·49(IPS) 논문 핵심 + 운영 검증 실험</span>
  </div>
  <div class="legend">{legend}
    <span class="lk sep">상태</span>
    <span class="lk"><span class="badge warn">미완</span> 입력 결손</span>
    <span class="lk"><span class="badge na">N/A</span> 산출 불가·해당 없음</span>
  </div>
</header>

{nav}

{"".join(pages)}

<footer class="foot">
  <p class="sub">외부 라이브러리·인터넷 없이 코드 결과만으로 생성됩니다. 각 실험의 입력 sha256은
  <code>exp&lt;N&gt;/goals_result.json</code>의 <code>inputs</code>와 <code>run_manifest.json</code>에 기록됩니다.
  다시 만들기: <code>python3 tools/BUILD_VALIDATION_DASHBOARD.py --tasks {tasks_arg}</code></p>
</footer>
</main>
<script>
(function(){{
  var r=document.documentElement;
  /* theme toggle */
  var TKEY='valdash-theme', b=document.getElementById('themebtn');
  var saved=localStorage.getItem(TKEY); if(saved) r.setAttribute('data-theme',saved);
  function cur(){{var t=r.getAttribute('data-theme');
    return t||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');}}
  function paint(){{b.textContent=(cur()==='dark'?'☾ 다크':'☀ 라이트');}}
  paint();
  b.addEventListener('click',function(){{var n=cur()==='dark'?'light':'dark';
    r.setAttribute('data-theme',n); localStorage.setItem(TKEY,n); paint();}});

  /* paging: one page per task, driven by URL hash */
  var ids={json.dumps(ids)};
  var pages=ids.map(function(id){{return document.getElementById(id);}});
  var tabs=Array.prototype.slice.call(document.querySelectorAll('.tab'));
  function show(id){{
    if(ids.indexOf(id)<0) id=ids[0];
    pages.forEach(function(p){{p.hidden=(p.id!==id);}});
    tabs.forEach(function(t){{var on=(t.getAttribute('data-go')===id);
      t.classList.toggle('on',on); t.setAttribute('aria-selected',on?'true':'false');}});
    window.scrollTo({{top:0,behavior:'instant'}});
  }}
  function nav(id){{ if(('#'+id)===location.hash) show(id); else location.hash=id; }}
  document.addEventListener('click',function(e){{
    var el=e.target.closest('[data-go]'); if(!el) return;
    e.preventDefault(); nav(el.getAttribute('data-go'));
  }});
  window.addEventListener('hashchange',function(){{show(location.hash.slice(1));}});
  document.addEventListener('keydown',function(e){{
    if(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA') return;
    var i=ids.indexOf(location.hash.slice(1)); if(i<0) i=0;
    if(e.key==='ArrowRight'){{e.preventDefault(); nav(ids[(i+1)%ids.length]);}}
    if(e.key==='ArrowLeft'){{e.preventDefault(); nav(ids[(i-1+ids.length)%ids.length]);}}
  }});
  show(location.hash ? location.hash.slice(1) : ids[0]);
}})();
</script>
</body></html>
'''


CSS = '''
:root{
  --page:#f4f6f9; --surface-1:#ffffff; --surface-2:#f7f9fc;
  --text-primary:#13161b; --text-secondary:#5a646f;
  --grid:#e9ecf1; --baseline:#c6ccd4; --border:rgba(18,24,38,.09);
  --track:#eceff4;
  --g1:#257de0; --g2:#f47230; --g3:#00b894;
  --seq:#257de0;
  --ok:#0aac23; --okink:#006c10; --warn:#b4700a; --na:#8a93a0;
  --shadow-sm:0 1px 2px rgba(18,24,38,.05);
  --shadow-md:0 1px 2px rgba(18,24,38,.04), 0 10px 26px -12px rgba(18,24,38,.18);
  --shadow-lg:0 18px 48px -18px rgba(18,24,38,.28);
  --ring:rgba(37,125,224,.40); --glow:rgba(37,125,224,.10);
  --radius:18px;
  color-scheme:light;
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --page:#0a0b0e; --surface-1:#15171d; --surface-2:#1a1d24;
  --text-primary:#eef0f3; --text-secondary:#98a1ac;
  --grid:#2a2e37; --baseline:#444b56; --border:rgba(255,255,255,.10);
  --track:#23262d;
  --g1:#338ced; --g2:#e76624; --g3:#00a888;
  --seq:#338ced;
  --ok:#0aac23; --okink:#53c556; --warn:#fbb315; --na:#7e8794;
  --shadow-sm:0 1px 2px rgba(0,0,0,.5);
  --shadow-md:0 2px 6px rgba(0,0,0,.4), 0 14px 32px -16px rgba(0,0,0,.7);
  --shadow-lg:0 24px 60px -20px rgba(0,0,0,.75);
  --ring:rgba(51,140,237,.55); --glow:rgba(51,140,237,.18);
  --radius:18px;
  color-scheme:dark;
}}
:root[data-theme="dark"]{
  --page:#0a0b0e; --surface-1:#15171d; --surface-2:#1a1d24;
  --text-primary:#eef0f3; --text-secondary:#98a1ac;
  --grid:#2a2e37; --baseline:#444b56; --border:rgba(255,255,255,.10);
  --track:#23262d;
  --g1:#338ced; --g2:#e76624; --g3:#00a888;
  --seq:#338ced;
  --ok:#0aac23; --okink:#53c556; --warn:#fbb315; --na:#7e8794;
  --shadow-sm:0 1px 2px rgba(0,0,0,.5);
  --shadow-md:0 2px 6px rgba(0,0,0,.4), 0 14px 32px -16px rgba(0,0,0,.7);
  --shadow-lg:0 24px 60px -20px rgba(0,0,0,.75);
  --ring:rgba(51,140,237,.55); --glow:rgba(51,140,237,.18);
  --radius:18px;
  color-scheme:dark;
}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--page); color:var(--text-primary);
  font:15px/1.6 system-ui,-apple-system,"Segoe UI","Noto Sans KR","Apple SD Gothic Neo",sans-serif;
  -webkit-font-smoothing:antialiased; text-rendering:optimizeLegibility;}
body::before{content:""; position:fixed; inset:0; z-index:-1; pointer-events:none;
  background:
    radial-gradient(1100px 500px at 12% -8%, var(--glow), transparent 68%),
    radial-gradient(820px 420px at 102% -4%, color-mix(in srgb,var(--g3) 8%,transparent), transparent 66%);}
main{max-width:1480px; margin:0 auto; padding:34px max(18px,3.5vw) 72px; display:grid; gap:20px}
.dot{display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:7px; vertical-align:1px}
.dot.g1{background:var(--g1)} .dot.g2{background:var(--g2)} .dot.g3{background:var(--g3)}
code{font:.82em ui-monospace,SFMono-Regular,Menlo,monospace;
  background:color-mix(in srgb,var(--text-primary) 8%,transparent); padding:1px 6px; border-radius:5px}

/* hero */
.hero{padding:10px 4px 4px}
.htop{display:flex; align-items:center; justify-content:space-between; gap:12px}
.eyebrow{margin:0; display:inline-flex; align-items:center; gap:7px; color:var(--text-secondary);
  font-size:.7rem; letter-spacing:.12em; text-transform:uppercase; font-weight:700;
  background:var(--surface-1); border:1px solid var(--border); border-radius:999px;
  padding:5px 12px; box-shadow:var(--shadow-sm)}
.eyebrow::before{content:""; width:6px; height:6px; border-radius:50%; background:var(--g3);
  box-shadow:0 0 0 3px color-mix(in srgb,var(--g3) 22%,transparent)}
.hero h1{font-size:2.3rem; line-height:1.12; margin:.65rem 0 .45rem; letter-spacing:-.025em; font-weight:800; text-wrap:balance;
  background:linear-gradient(180deg,var(--text-primary),color-mix(in srgb,var(--text-primary) 72%,var(--text-secondary)));
  -webkit-background-clip:text; background-clip:text; color:transparent}
.lead{font-size:1.02rem; color:var(--text-secondary); max-width:82ch; margin:.1rem 0 1rem; line-height:1.55}
.lead code{color:var(--text-primary)}
.herometa{display:flex; flex-wrap:wrap; gap:8px 10px; color:var(--text-secondary); font-size:.82rem; align-items:center}
.herometa>span{display:inline-flex; align-items:center; gap:6px; background:var(--surface-1);
  border:1px solid var(--border); border-radius:999px; padding:4px 12px; box-shadow:var(--shadow-sm)}
.herometa b{color:var(--text-primary); font-variant-numeric:tabular-nums}
.scopetag{color:var(--text-primary)}
.themebtn{display:inline-flex; align-items:center; gap:6px; background:var(--surface-1); color:var(--text-secondary);
  border:1px solid var(--border); border-radius:999px; padding:7px 15px; font:inherit; font-size:.82rem;
  font-weight:600; cursor:pointer; white-space:nowrap; box-shadow:var(--shadow-sm); transition:.16s}
.themebtn:hover{color:var(--text-primary); border-color:var(--baseline); transform:translateY(-1px); box-shadow:var(--shadow-md)}
.legend{display:flex; flex-wrap:wrap; gap:8px 18px; align-items:center; margin-top:14px;
  color:var(--text-secondary); font-size:.84rem}
.legend .lk{display:inline-flex; align-items:center}
.legend .lko{color:var(--text-secondary); margin-left:5px; font-size:.92em}
.legend .sep{margin-left:6px; padding-left:18px; border-left:1px solid var(--border); font-weight:600}

/* meter mark */
.meter{display:block; height:7px; border-radius:999px; background:var(--track); overflow:hidden; margin-top:6px;
  box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--border) 60%,transparent)}
.meter i{display:block; height:100%; border-radius:999px; min-width:3px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.28); transition:width .5s cubic-bezier(.22,1,.36,1)}
.meter.na{background:repeating-linear-gradient(135deg,var(--track),var(--track) 3px,transparent 3px,transparent 7px);
  outline:1px solid var(--border); outline-offset:-1px}

/* badges */
.badge{display:inline-block; font-size:.66rem; font-weight:700; letter-spacing:.02em;
  padding:1px 7px; border-radius:999px; margin-left:7px; vertical-align:1px;
  border:1px solid currentColor}
.badge.ok{color:var(--okink)} .badge.warn{color:var(--warn)} .badge.na{color:var(--na)}

/* panels */
.panel{background:var(--surface-1); border:1px solid var(--border); border-radius:var(--radius);
  padding:22px 24px; box-shadow:var(--shadow-md)}
.panelhd{display:flex; align-items:baseline; gap:14px; flex-wrap:wrap; margin-bottom:10px}
.panel h2{font-size:1.15rem; margin:0; font-weight:700; letter-spacing:-.01em}
.sub{color:var(--text-secondary); font-size:.86rem; margin:0}

/* overview matrix */
.scroll{overflow-x:auto; margin:4px -6px -6px; padding:0 6px 6px}
table.matrix{border-collapse:separate; border-spacing:0; width:100%; min-width:900px}
.matrix th,.matrix td{padding:11px 12px; text-align:right; vertical-align:bottom;
  border-bottom:1px solid var(--border)}
.matrix thead th{font-size:.76rem; font-weight:600; color:var(--text-secondary);
  border-bottom:1px solid var(--baseline); white-space:nowrap}
.matrix thead th:first-child,.matrix tbody th{text-align:left}
.matrix .dot{margin-right:5px}
.matrix th.goalhd{font-weight:700}
.matrix th.goalhd.g1,.goalcol.g1 .cv{color:var(--g1)} .matrix th.goalhd.g2{color:var(--g2)} .matrix th.goalhd.g3{color:var(--g3)}
.matrix .gap,.matrix td.gap{border-bottom:none; width:10px; padding:0 5px}
.matrix tbody tr:last-child th,.matrix tbody tr:last-child td{border-bottom:none}
.matrix tbody tr:hover td,.matrix tbody tr:hover th{background:var(--surface-2)}
.matrix tbody th .tn{display:block; font-weight:700; font-size:.98rem}
.matrix tbody th .ts{display:block; color:var(--text-secondary); font-size:.76rem; font-weight:400}
.cv{font-variant-numeric:tabular-nums; font-weight:600; font-size:.98rem; display:block}
.cv.off{color:var(--na); font-weight:600}
.cv .u{font-size:.72em; font-weight:600; color:var(--text-secondary); margin-left:1px}
.goalcol .cv{font-size:1.1rem; font-weight:700}
.goalcol.g2 .cv{color:var(--g2)} .goalcol.g3 .cv{color:var(--g3)}
.cov{display:block; font-size:.72rem; color:var(--text-secondary); margin-top:3px}
.matrix td .meter{width:88px; margin-left:auto}

/* experiment cards */
.cards{display:grid; grid-template-columns:repeat(auto-fit,minmax(430px,1fr)); gap:18px}
section.exp{background:var(--surface-1); border:1px solid var(--border); border-radius:var(--radius);
  padding:22px 24px; box-shadow:var(--shadow-md)}
.exphd{display:flex; align-items:baseline; gap:10px; flex-wrap:wrap; margin-bottom:16px;
  padding-bottom:14px; border-bottom:1px solid var(--border)}
.exphd h2{font-size:1.3rem; margin:0; font-weight:700; letter-spacing:-.01em}
.expsub{color:var(--text-secondary); font-size:.85rem}
.gentime{margin-left:auto; color:var(--text-secondary); font-size:.76rem; font-variant-numeric:tabular-nums}
.tiles{display:grid; grid-template-columns:repeat(3,1fr); gap:12px; margin-bottom:18px}
@media (max-width:560px){.tiles{grid-template-columns:1fr}}
.tile{position:relative; overflow:hidden; border:1px solid var(--border); border-radius:14px;
  padding:14px 15px; background:var(--surface-2); box-shadow:var(--shadow-sm); transition:.18s}
.tile:hover{transform:translateY(-2px); box-shadow:var(--shadow-md); border-color:var(--baseline)}
.tile::before{content:""; position:absolute; inset:0 auto auto 0; width:100%; height:3px; opacity:.9}
.tile.g1::before{background:linear-gradient(90deg,var(--g1),transparent 85%)}
.tile.g2::before{background:linear-gradient(90deg,var(--g2),transparent 85%)}
.tile.g3::before{background:linear-gradient(90deg,var(--g3),transparent 85%)}
.tile .tl{font-size:.82rem; font-weight:700; color:var(--text-primary)}
.tile .tko{color:var(--text-secondary); font-weight:400; font-size:.86em; margin-left:6px}
.tile .tv{font-size:2.1rem; font-weight:700; letter-spacing:-.02em; margin:.1rem 0 .1rem; line-height:1.05}
.tile .tv .u{font-size:.9rem; font-weight:600; color:var(--text-secondary); margin-left:2px}
.tile.g1 .tv{color:var(--g1)} .tile.g2 .tv{color:var(--g2)} .tile.g3 .tv{color:var(--g3)}
.tile .tc{font-size:.74rem; color:var(--text-secondary); margin-top:7px; line-height:1.4}

.mgroups{display:grid; gap:14px}
.mgroup .gh{font-size:.8rem; font-weight:700; color:var(--text-secondary); margin-bottom:6px;
  display:flex; align-items:center; letter-spacing:.01em}
.mgroup .gh .gko{font-weight:400; margin-left:6px; font-size:.95em}
.mrow{display:grid; grid-template-columns:minmax(150px,1fr) minmax(90px,150px) 64px;
  align-items:center; gap:14px; padding:5px 0}
.mrow .ml{min-width:0}
.mrow .mk{font-weight:600; font-size:.92rem}
.mrow .mko{color:var(--text-secondary); font-size:.78rem; margin-left:7px}
.mrow .meter{margin-top:0}
.mrow .mv{text-align:right; font-variant-numeric:tabular-nums; font-weight:700; font-size:1rem}
.mrow .mv.off{color:var(--na); font-weight:600}
.mrow .mv .u{font-size:.72em; font-weight:600; color:var(--text-secondary); margin-left:1px}

/* tab nav */
.tabs{position:sticky; top:10px; z-index:5; display:flex; gap:4px; overflow-x:auto;
  padding:7px; margin:0; background:color-mix(in srgb,var(--surface-1) 72%,transparent);
  backdrop-filter:blur(14px) saturate(1.3); -webkit-backdrop-filter:blur(14px) saturate(1.3);
  border:1px solid var(--border); border-radius:999px; box-shadow:var(--shadow-md)}
.tab{flex:0 0 auto; display:flex; flex-direction:column; align-items:flex-start; gap:1px;
  background:transparent; border:1px solid transparent; border-radius:999px;
  padding:7px 16px; font:inherit; font-size:.9rem; font-weight:600; line-height:1.2;
  color:var(--text-secondary); cursor:pointer; white-space:nowrap; transition:.15s}
.tab:hover{color:var(--text-primary); background:var(--surface-2)}
.tab.on{color:var(--text-primary); background:var(--surface-1);
  border-color:var(--border); box-shadow:var(--shadow-sm)}
.tab .tabsub{font-size:.68rem; font-weight:400; color:var(--text-secondary)}
.tab.on .tabsub{color:var(--text-secondary)}

/* pages */
.page[hidden]{display:none}
.page{animation:fade .3s cubic-bezier(.22,1,.36,1)}
@keyframes fade{from{opacity:0; transform:translateY(8px)}to{opacity:1; transform:none}}
.ovhint{margin:14px 0 0}
.tab:focus-visible,.pn:focus-visible,.themebtn:focus-visible,.orow:focus-visible{
  outline:2px solid var(--ring); outline-offset:2px}
@media (prefers-reduced-motion:reduce){*{animation:none!important; transition:none!important}}

/* task page */
section.page.exp{padding:24px 26px}
.exphd{align-items:flex-end}
.exphd h2{font-size:1.55rem}
.tiles.big{grid-template-columns:repeat(3,1fr); gap:14px; margin-bottom:22px}
.tiles.big .tile{padding:16px 18px}
.tiles.big .tv{font-size:2.6rem}
.tiles.big .tv .u{font-size:1.05rem}
.mh{font-size:.82rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase;
  color:var(--text-secondary); margin:4px 0 12px}
.mgroups.cols{grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:18px 28px}
.mgroups.cols .mgroup{border:1px solid var(--border); border-radius:14px; padding:14px 16px;
  background:var(--surface-2); box-shadow:var(--shadow-sm)}
.mgroups.cols .mrow{grid-template-columns:minmax(120px,1fr) minmax(70px,1fr) 60px}

.pagenav{display:flex; justify-content:space-between; gap:10px; margin-top:22px;
  padding-top:16px; border-top:1px solid var(--border)}
.pn{background:var(--surface-1); color:var(--text-primary); border:1px solid var(--border);
  border-radius:999px; padding:9px 18px; font:inherit; font-size:.88rem; font-weight:600; cursor:pointer;
  box-shadow:var(--shadow-sm); transition:.16s}
.pn:hover{border-color:var(--baseline); background:var(--surface-2); transform:translateY(-1px); box-shadow:var(--shadow-md)}

/* clickable overview rows */
.orow{cursor:pointer} .orow:focus-visible{outline:2px solid var(--g1); outline-offset:-2px}
.goarrow{color:var(--text-secondary); opacity:0; transition:opacity .12s; font-weight:400}
.orow:hover .goarrow,.orow:focus .goarrow{opacity:1}

footer.foot{color:var(--text-secondary); padding:4px 2px 0}
footer.foot .sub code{color:var(--text-primary)}
@media (max-width:460px){.mrow{grid-template-columns:1fr auto; gap:6px}.mrow .meter{grid-column:1/-1;width:100%}}

/* attack steps (근거/명령어/결과) */
.aswrap{margin-top:26px}
.assteps{list-style:none; margin:0; padding:0; display:grid; gap:14px}
.ascard{background:var(--surface-1); border:1px solid var(--border); border-left:3px solid var(--baseline);
  border-radius:14px; padding:12px 15px 13px; box-shadow:var(--shadow-sm)}
.ashd{display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:9px}
.asseq{display:inline-flex; align-items:center; justify-content:center; width:24px; height:24px;
  border-radius:50%; background:var(--baseline); color:#fff; font-weight:700; font-size:.8rem}
.asphase{font-weight:650; font-size:.92rem}
.asint{color:var(--text-secondary); font-size:.76rem; font-family:ui-monospace,monospace}
.asrow{display:grid; grid-template-columns:116px 1fr; gap:10px; padding:6px 0; border-top:1px solid var(--border)}
.asrow:first-of-type{border-top:0}
.aslbl{font-size:.78rem; font-weight:600; color:var(--text-secondary); padding-top:2px}
.asrow.bbasis .aslbl{color:var(--baseline)}
.asrow.bcmd .aslbl{color:var(--warn)}
.asrow.bres .aslbl{color:var(--ok)}
.asval{font-size:.84rem; line-height:1.45; word-break:break-word}
.asval.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.8rem;
  background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:6px 9px; white-space:pre-wrap}
.asid{display:inline-block; margin-left:8px; font-size:.68rem; color:var(--text-secondary);
  font-family:ui-monospace,monospace; opacity:.7}
.asrow.dim .asval{color:var(--text-secondary)}
/* attack path (ARTEX intents) */
.apwrap{margin-top:26px}
.aphint{color:var(--text-secondary); font-weight:400; font-size:.8rem}
.apnote{color:var(--text-secondary); font-size:.82rem; margin:.1rem 0 1rem; max-width:90ch}
.appath{list-style:none; margin:0; padding:0; display:grid; gap:0}
.apnode{position:relative; background:var(--surface-1); border:1px solid var(--border);
  border-left:3px solid var(--na); border-radius:14px; padding:12px 15px 13px; margin:0 0 22px;
  box-shadow:var(--shadow-sm); transition:.16s}
.apnode:hover{box-shadow:var(--shadow-md); transform:translateX(2px); border-color:var(--baseline)}
.apnode:last-child{margin-bottom:0}
/* connector arrow between nodes */
.apnode:not(:last-child)::after{content:""; position:absolute; left:28px; bottom:-20px; width:2px; height:20px;
  background:var(--border)}
.apnode:not(:last-child)::before{content:"▾"; position:absolute; left:23px; bottom:-18px; color:var(--baseline);
  font-size:.8rem; z-index:1}
.ap-succ{border-left-color:var(--ok)} .ap-blk{border-left-color:#d64550}
.ap-mix{border-left-color:var(--warn)} .ap-unk{border-left-color:var(--na)}
.aphd{display:flex; align-items:center; gap:10px; flex-wrap:wrap}
.apseq{display:inline-flex; align-items:center; justify-content:center; width:24px; height:24px;
  border-radius:50%; background:var(--surface-2); border:1px solid var(--border);
  color:var(--text-primary); font-size:.74rem; font-weight:800; flex:none; font-variant-numeric:tabular-nums}
.apint{font-weight:600; font-size:.92rem}
.apcnt{color:var(--text-secondary); font-size:.74rem; margin-left:auto}
.apout{font-size:.66rem; font-weight:700; padding:1px 8px; border-radius:999px; border:1px solid currentColor}
.apout.succ{color:var(--okink)} .apout.blk{color:#d64550}
.apout.mix{color:var(--warn)} .apout.unk{color:var(--na)}
.aprow{display:flex; gap:8px; margin-top:8px; align-items:flex-start}
.aprow.dim{color:var(--text-secondary); font-size:.8rem; font-style:italic}
.aplbl{flex:none; width:68px; color:var(--text-secondary); font-size:.72rem; font-weight:600; padding-top:3px;
  text-transform:uppercase; letter-spacing:.03em}
.apset{display:flex; flex-wrap:wrap; gap:5px}
.apchip{font-size:.74rem; padding:2px 9px; border-radius:999px; border:1px solid var(--border);
  background:var(--surface-2); white-space:nowrap; line-height:1.5}
.apchip.mi{font-family:ui-monospace,Menlo,monospace; color:var(--g1); border-color:color-mix(in srgb,var(--g1) 35%,transparent); cursor:help}
.apchip.ho{font-family:ui-monospace,Menlo,monospace; color:var(--text-secondary)}
.apchip.tl{color:var(--text-primary)}
.apchip.tl.key{font-weight:700; color:var(--g2); border-color:color-mix(in srgb,var(--g2) 40%,transparent)}
.aplegend{margin-top:12px; color:var(--text-secondary); font-size:.78rem; display:flex; flex-wrap:wrap; gap:6px 12px; align-items:center}
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default='/home/resilience/EXP_SUMMARY/auto')
    ap.add_argument('--tasks', type=int, nargs='+', default=[48, 49, 78, 79, 91, 96])
    ap.add_argument('--out-dir', default='/home/siem/measure_n/web_validation')
    a = ap.parse_args()
    data = []
    for t in a.tasks:
        g = load_task(a.root, t)
        if g is None:
            print(f'  skip exp{t}: goals_result.json 없음')
            continue
        data.append((t, g))
    if not data:
        raise SystemExit('표시할 실험 결과가 없습니다.')
    generated = datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
    out_dir = Path(a.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / 'index.html'
    out.write_text(build(data, generated), encoding='utf-8')
    print(f'대시보드 생성: {out}  (실험 {len(data)}개: {", ".join(f"exp{t}" for t, _ in data)})')
    print(f'열기: python3 -m http.server 8090 --bind 127.0.0.1 --directory {out_dir}')
    print('      http://127.0.0.1:8090/')


if __name__ == '__main__':
    main()
