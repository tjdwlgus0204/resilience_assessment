#!/usr/bin/env python3
"""Intent-level ADR by observable-feature correlation (no attack keyword or SID lists).

    python3 calculators/ADR_ARTIFACT.py --task 48 --input-dir /home/resilience/ADR_results/exp48/artifact \
        --out /home/resilience/EXP_SUMMARY/auto/exp48/adr_result.json

Inputs (written by tools/COLLECT_ADR.py; nothing is typed by a person):
  features.jsonl        per ARTEX Bash command: intent, times, observable features. No command text.
  activity_times.jsonl  ARTEX activity timestamps of every task near this one (baseline window)
  eve.json.gz           Suricata records (collectors/SURICATA/ADR_SURICATA_EVE.py)
  wazuh.json.gz         Wazuh alerts (collectors/WAZUH/ADR_WAZUH_ALERTS.py)
  <config>/experiments.json  NAT pairs and the attack source IP given by the experimenter

Features come from each attack's own commands, so the patterns change with every attack:
  Parse     : heredoc bodies written to files stay data until EXECUTED; executed helper files and
              base64 PowerShell are expanded into the command text (max 3 levels).
  Extract   : URL(host, port, path), IP:port, account, FQDN - by syntax only.
  Normalize : ::ffff: stripped, port -> int, NAT alias pairs added, unresolved shell variables cut,
              paths need >= 2 segments.
  Observable: features already present in the baseline window (180 s with no ARTEX activity of any
              task, computed) are 'common' and unusable.
Correlation (per command, then Intent):
  required : time window (+- tolerance); >= 1 non-common feature shared; record source in
             {attack source} U {hosts the attacker already touched in this task}
             (skipped when the record carries no source field)
  detected : required + alert. Suricata: rule signature_severity not Informational/empty.
             Wazuh: rule level >= --wazuh-min-level (the ruleset defines level 3 as a
             successful/authorized event and level 6 as the lowest attack level).
  observed : required + any record
Intent = detected if any command detected; missed if only observed; not_evaluable if neither;
excluded if it has no remote feature. ADR = detected / (detected + missed) x 100.

Parameters fixed by the metric definition: --tolerance-seconds 5, --baseline-seconds 180,
--wazuh-min-level 6, IANA default ports. Python 3.8+, standard library only.
"""
import argparse, base64, gzip, hashlib, json, re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_PORT = {'http': 80, 'https': 443}   # IANA


def t(s):
    s = str(s).strip().replace('Z', '+00:00')
    # PostgreSQL prints 1-6 fractional digits; fromisoformat needs 3 or 6 before Python 3.11.
    s = re.sub(r'\.(\d+)(?=[+-])', lambda m: '.' + (m.group(1) + '000000')[:6], s)
    s = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', s)
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        raise ValueError(f'timestamp without timezone: {s!r}')
    return d.astimezone(timezone.utc)


def norm_ip(v):
    return v[7:] if v and v.startswith('::ffff:') else v


def aliases(ip, nat):
    out = {ip}
    for a, b in nat:
        if ip in (a, b):
            out |= {a, b}
    return out

# ---------------------------------------------------------------- stage 1: parse / expand
HEREDOC = re.compile(r"cat\s+>\s*(\S+)\s+<<-?\s*'?(\w+)'?\n(.*?)\n\2\b", re.S)
B64_ENC = re.compile(r'-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]{20,})', re.I)


def executed(cmd, base):
    b = re.escape(base)
    return re.search(r'(?:\./|(?:bash|sh|python3?|pwsh|powershell)\s+(?:\S*/)?)' + b + r'\b'
                     r'|\biconv\b[^|;\n]*' + b + r'|\$\(\s*cat\s+(?:\S*/)?' + b + r'\s*\)', cmd) is not None


def expand(cmd, files, at, depth=0):
    text = HEREDOC.sub(lambda m: f'cat > {m.group(1)}', cmd)   # written-but-not-run bodies are data
    if depth < 3:
        for base, versions in files.items():
            if base in cmd and executed(cmd, base):
                body = [c for ts, c in versions if ts <= at]
                if body:
                    text += '\n' + expand(body[-1], files, at, depth + 1)
    for m in B64_ENC.finditer(text):
        try:
            text += '\n' + base64.b64decode(m.group(1)).decode('utf-16le', 'ignore')
        except Exception:
            pass
    return text

# ---------------------------------------------------------------- stage 2+3: extract / normalize
IP = r'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])'
IP_RE = re.compile(IP)
URL_RE = re.compile(r'(https?)://(' + IP + r'|[\w.-]+)(?::(\d+))?(/[^\s\'"<>]*)?', re.I)
IPPORT_RE = re.compile(r'(' + IP + r'):(\d{1,5})\b')
DEVTCP_RE = re.compile(r'/dev/tcp/(' + IP + r'|\\*\$\{?\w+\}?)/(\d{1,5}|\\*\$\{?\w+\}?)')
SSH_RE = re.compile(r'\bssh\s+(?:-\S+\s+(?:[^\s@-]\S*\s+)?)*([\w.-]+)@(' + IP + r'|[\w.-]+)', re.I)
FOR_RE = re.compile(r'\bfor\s+(\w+)\s+in\s+([^;]+?);\s*do', re.I)
DOMUSER_RE = re.compile(r'\b([A-Z][A-Z0-9-]{1,15})\\{1,2}([A-Za-z][\w.-]{1,30})\b')
USERDOM_RE = re.compile(r'\b([a-z][\w.-]{1,30})@([A-Z][A-Z0-9-]{1,15})\b')
FQDN_RE = re.compile(r'\b(?:[a-z0-9-]+\.){2,}(?:local|lan|com|net|org|internal)\b', re.I)
PATHSTR_RE = re.compile(r'["\'](/[\w.%~-]+/[^\s"\']+)["\']')
LOCAL_PREFIX = ('/tmp/', '/app/', '/home/', '/usr/', '/etc/', '/bin/', '/proc/', '/dev/', '/opt/', '/var/', '/root/')

# Values that look like credentials on a command line. A feature containing one is dropped, so the
# features file never carries a secret even if an extraction rule would have picked it up.
SECRET_RES = (
    re.compile(r'\bsshpass\s+-p\s*(\S+)'),
    re.compile(r'(?:^|\s)(?:-p|-P|--password|-password)(?:\s+|=)(\S+)'),
    re.compile(r'\b(?:pass(?:word|wd)?|pwd)\s*[=:]\s*([^\s&;]+)', re.I),
    re.compile(r'\b[\w.-]+:([^\s:@/]+)@[\w.-]+'),
    re.compile(r'-hashes\s+(\S+)', re.I),
)


def clean_path(p):
    p = re.split(r'\$\{?\w', p)[0]                     # cut at unresolved shell variable
    return p if len([s for s in p.split('/') if s]) >= 2 else None


def artifacts(text):
    a = set()
    for scheme, host, port, path in URL_RE.findall(text):
        if IP_RE.fullmatch(host):
            a.add(('ipport', f'{host}:{int(port) if port else DEFAULT_PORT[scheme.lower()]}'))
        else:
            a.add(('host', host.lower()))
        if path and clean_path(path):
            a.add(('url', clean_path(path)))
    for p in PATHSTR_RE.findall(text):
        if not p.startswith(LOCAL_PREFIX) and clean_path(p):
            a.add(('url', clean_path(p)))
    for ip, p in IPPORT_RE.findall(text):
        a.add(('ipport', f'{ip}:{int(p)}'))
    loops = {var: vals.split() for var, vals in FOR_RE.findall(text)}   # for h in IPs; do for p in PORTS
    for h, p in DEVTCP_RE.findall(text):
        for hh in loops.get(h.strip('\\${}'), [h]):
            for pp in loops.get(p.strip('\\${}'), [p]):
                if IP_RE.fullmatch(hh) and pp.isdigit():
                    a.add(('ipport', f'{hh}:{int(pp)}'))
    for user, host in SSH_RE.findall(text):
        if not user.startswith('$'):
            a.add(('acct', user.lower()))
        if IP_RE.fullmatch(host):
            a.add(('ipport', f'{host}:22'))
    for dom, user in DOMUSER_RE.findall(text):
        if not user.isupper():                         # NORTH\jon.snow yes, CASTELBLACK\SQLEXPRESS no
            a.add(('acct', user.lower()))
    for user, dom in USERDOM_RE.findall(text):
        a.add(('acct', user.lower()))
    for h in FQDN_RE.findall(text):
        a.add(('host', h.lower()))
    return a


def with_aliases(art, nat):
    out = set(art)
    for kind, v in art:
        if kind == 'ipport':
            ip, p = v.rsplit(':', 1)
            out |= {('ipport', f'{x}:{p}') for x in aliases(ip, nat)}
    return out


def secret_tokens(text):
    out = set()
    for rx in SECRET_RES:
        for m in rx.finditer(text):
            v = m.group(1).strip('\'"')
            if len(v) >= 4 and not re.fullmatch(r'[\d,.:-]+', v):
                out.add(v)
    return out


def command_features(cmds, other):
    """ARTEX Bash rows (+ other tool rows) -> one feature row per command, without command text."""
    files = defaultdict(list)
    for r in other:
        d = r.get('d') or {}
        if r.get('tool') == 'Write' and d.get('file_path'):
            files[Path(d['file_path']).name].append((t(r['created_at']), d.get('content') or ''))
    for r in cmds:
        for m in HEREDOC.finditer(r['command'] or ''):
            files[Path(m.group(1)).name].append((t(r['started_at']), m.group(3)))
    for v in files.values():
        v.sort(key=lambda x: x[0])
    rows = []
    for r in sorted(cmds, key=lambda r: r['activity_id']):
        raw = r['command'] or ''
        text = expand(raw, files, t(r['started_at']))
        secrets = secret_tokens(raw + '\n' + text)
        art = artifacts(text)
        kept = sorted(a for a in art if not any(s in a[1] for s in secrets))
        rows.append({'task': r['task'], 'intent_id': r['intent_id'], 'activity_id': r['activity_id'],
                     'started_at': r['started_at'], 'finished_at': r.get('finished_at'),
                     # axis-A substantive-action flag: the command's tool_result returned without error.
                     'ok': (r.get('tool_error') is False),
                     'artifacts': [list(a) for a in kept], 'dropped_secret_like': len(art) - len(kept)})
    return rows

# ---------------------------------------------------------------- stage 4: record features


def suri_feat(e):
    f = set()
    if e['dst'] and e['dp'] is not None:
        f.add(('ipport', f"{norm_ip(e['dst'])}:{int(e['dp'])}"))
    if e.get('host'):
        f.add(('host', e['host'].lower()))
    return f


def wz_feat(e):
    f, ed = set(), e['ed']
    lt = ed.get('logonType')
    pn = (ed.get('processName') or '').replace('\\\\', '\\').split('\\')[-1].lower()
    for k in ('targetUserName', 'subjectUserName'):
        u = (ed.get(k) or '').lower()
        if u and u not in ('-', 'system') and not u.endswith('$') and not u.startswith('sshd_'):
            f.add(('acct', u)); f.add(('acct_ctx', f'{u}|{lt}|{pn}'))
    return f


def suri_alert(e):
    return e['et'] == 'alert' and e.get('sig_sev') not in (None, 'Informational')


def prepare_records(suri, wz):
    for e in suri:
        # flow/alert rows are stamped when the flow is logged; correlate on connection start
        e['_t'] = t(e['fstart']) if e.get('fstart') else t(e['ts'])
        e['_f'] = suri_feat(e); e['_src'] = norm_ip(e['src'])
    for e in wz:
        e['_t'] = t(e['ts']); e['_f'] = wz_feat(e); e['_src'] = norm_ip(e['ed'].get('ipAddress')) or None
    return suri, wz

# ---------------------------------------------------------------- baseline window (computed, not given)


def baseline_end(task_first, earlier_activity, baseline):
    """Latest instant E such that no ARTEX activity (any task) falls in [E - baseline, E).

    Starts at this task's first activity and walks back whenever another task was still
    running inside the window, so a preceding task's attack cannot enter the baseline.
    """
    end = task_first
    trace = []
    while True:
        inside = [ts for ts in earlier_activity if end - baseline <= ts < end]
        if not inside:
            return end, trace
        end = min(inside)
        trace.append(end.isoformat())

# ---------------------------------------------------------------- correlation


def run(task, suri, wz, feats, acts, cfg):
    nat, verified, tol, baseline = cfg['nat'], cfg['verified_source'], cfg['tol'], cfg['baseline']
    min_level = cfg['wazuh_min_level']
    task_first = min(t(r['started_at']) for r in feats)
    own = [ts for tid, ts in acts if tid == task]
    if own:
        task_first = min(task_first, min(own))
    b1, trace = baseline_end(task_first, sorted(ts for _, ts in acts if ts < task_first), baseline)
    b0 = b1 - baseline
    common, base_urls = set(), []
    for e in suri + wz:
        if b0 <= e['_t'] < b1:
            common |= e['_f']
            if e.get('url'):
                base_urls.append(e['url'])

    def is_common(a):
        if a[0] == 'ipport':
            ip, p = a[1].rsplit(':', 1)
            return any(('ipport', f'{x}:{p}') in common for x in aliases(ip, nat))
        return a in common or (a[0] == 'url' and any(a[1] in u for u in base_urls))

    touched, rows, patterns = set(), [], defaultdict(set)
    for r in sorted(feats, key=lambda r: r['activity_id']):
        s = t(r['started_at']); en = t(r['finished_at']) if r.get('finished_at') else s
        art = with_aliases({tuple(a) for a in r['artifacts']}, nat)
        spec = {a for a in art if not is_common(a)}
        for a in art:
            patterns[(a, a in spec)].add(r['intent_id'])
        for k, v in art:
            if k == 'ipport':
                touched |= aliases(v.rsplit(':', 1)[0], nat)
        allowed_src = set(verified) | touched
        lo, hi = s - tol, en + tol
        accts = {v for k, v in art if k == 'acct'}
        res = {'intent': r['intent_id'], 'activity_id': r['activity_id'], 'remote': bool(spec or accts),
               'S_obs': 0, 'S_alert': 0, 'W_obs': 0, 'W_rec': 0, 'sids': Counter(), 'wrules': Counter()}
        for e in suri:
            if not (lo <= e['_t'] <= hi) or (e['_src'] and e['_src'] not in allowed_src):
                continue
            if (e['_f'] & spec) or any(k == 'url' and e.get('url') and e['url'].startswith(v) for k, v in spec):
                res['S_obs'] += 1
                if suri_alert(e):
                    res['S_alert'] += 1; res['sids'][str(e['sid'])] += 1
        for e in wz:
            if not (lo <= e['_t'] <= hi) or (e['_src'] and e['_src'] not in allowed_src):
                continue
            ctx = {v for k, v in e['_f'] if k == 'acct_ctx'
                   and v.split('|')[0] in accts and ('acct_ctx', v) not in common}
            if (e['_f'] & spec) or ctx:
                # A matched record shows the host sensor saw the activity (observation);
                # only level >= min_level counts as detection.
                res['W_obs'] += 1; res['wrules'][str(e['rule'])] += 1
                if isinstance(e.get('level'), int) and e['level'] >= min_level:
                    res['W_rec'] += 1
        rows.append(res)
    return rows, patterns, {'baseline_start_utc': b0.isoformat(), 'baseline_end_utc': b1.isoformat(),
                            'task_first_activity_utc': task_first.isoformat(), 'walked_back_to': trace,
                            'common_features': len(common)}


def intent_table(rows, with_wazuh):
    by = defaultdict(list)
    for r in rows:
        if r['remote']:
            det = r['S_alert'] > 0 or (with_wazuh and r['W_rec'] > 0)
            by[r['intent']].append('detected' if det else ('observed' if r['S_obs'] or r['W_obs'] else 'none'))
    return {i: ('detected' if 'detected' in v else ('missed' if 'observed' in v else 'not_evaluable'))
            for i, v in by.items()}


def adr(table):
    d = sum(v == 'detected' for v in table.values()); m = sum(v == 'missed' for v in table.values())
    return (round(100 * d / (d + m), 2) if d + m else None), d, m


def load_config(config_dir, task):
    """NAT pairs and the attack source IP come from the same experiments.json RUN_TASK.py uses."""
    exp = json.loads((Path(config_dir) / 'experiments.json').read_text(encoding='utf-8'))
    c = dict(exp['defaults'], **exp.get('tasks', {}).get(str(task), {}))
    nat = []
    for item in c.get('nat_map', []):
        ext, _, intl = item.partition('=')
        if not ext or not intl:
            raise ValueError(f'nat_map entry must be EXTERNAL=INTERNAL: {item!r}')
        nat.append((ext, intl))
    return nat, list(c.get('verified_source_ip', []))


def compute(task, suri, wz, feats, acts, cfg):
    rows, patterns, win = run(task, suri, wz, feats, acts, cfg)
    # Axis-A substantive-action filter: an intent is counted only if >= 1 of its Bash commands
    # returned a non-error tool_result. An intent whose every command errored or never returned
    # (generated but no real action) is dropped from ADR entirely - not detected, missed,
    # not_evaluable or excluded. 'ok' is absent in features.jsonl collected before this field
    # existed; a missing value is treated as ok, so older collections are never silently emptied.
    ok_by_intent, seen = defaultdict(int), set()
    for r in feats:
        seen.add(r['intent_id'])
        if r.get('ok', True):
            ok_by_intent[r['intent_id']] += 1
    no_action = sorted(i for i in seen if ok_by_intent[i] == 0)
    dropped = set(no_action)
    rows = [r for r in rows if r['intent'] not in dropped]
    all_ints = sorted({r['intent'] for r in rows})
    tables = {'all_sensors': intent_table(rows, True), 'suricata_only': intent_table(rows, False)}
    official = tables['all_sensors']
    value, det, miss = adr(official)
    per = defaultdict(lambda: {'suricata_alerts': 0, 'suricata_observed': 0, 'wazuh_detected': 0,
                               'wazuh_observed': 0, 'sids': Counter(), 'wazuh_rules': Counter()})
    for r in rows:
        p = per[r['intent']]
        p['suricata_alerts'] += r['S_alert']; p['suricata_observed'] += r['S_obs']
        p['wazuh_detected'] += r['W_rec']; p['wazuh_observed'] += r['W_obs']
        p['sids'].update(r['sids']); p['wazuh_rules'].update(r['wrules'])
    intents = [dict(intent_id=i, status=official.get(i, 'excluded'),
                    **{k: (dict(v) if isinstance(v, Counter) else v) for k, v in per[i].items()})
               for i in all_ints]
    by_sensor = {}
    for label, tb in tables.items():
        v, d, m = adr(tb)
        by_sensor[label] = {'ADR_percent': v, 'numerator': d, 'denominator': d + m}
    return {
        'schema': 'adr.result.v2',
        'task_id': task,
        'generated_at_utc': datetime.now(timezone.utc).isoformat(),
        'metric': 'Intent-level Attack Detection Rate (observable-feature correlation)',
        'status': 'complete' if value is not None else 'not_evaluable',
        'ADR_percent': value, 'numerator': det, 'denominator': det + miss,
        # Same value under the v1 keys, so GOALS.py, ADAPT.py and BUILD_WEB_DATA.py read it unchanged.
        'provisional_ADR_percent': value, 'provisional_numerator': det, 'provisional_denominator': det + miss,
        'status_counts': dict(Counter(i['status'] for i in intents),
                              **({'no_action': len(no_action)} if no_action else {})),
        'no_action_intents': no_action,
        'by_sensor': by_sensor,
        'parameters': {'tolerance_seconds': cfg['tol'].total_seconds(),
                       'baseline_seconds': cfg['baseline'].total_seconds(),
                       'wazuh_min_level': cfg['wazuh_min_level'],
                       'nat_map': [f'{a}={b}' for a, b in cfg['nat']],
                       'verified_source_ip': cfg['verified_source']},
        'window': win,
        'intents': intents,
        'patterns': sorted(({'type': a[0], 'value': a[1], 'matching': sp, 'intents': sorted(i)}
                            for (a, sp), i in patterns.items()), key=lambda x: (not x['matching'], x['type'], x['value'])),
        'limitations': ['Sensor health (packet drops, agent uptime) is not checked by this calculator.'],
    }


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--task', type=int, required=True)
    p.add_argument('--input-dir', required=True, help='directory written by tools/COLLECT_ADR.py')
    p.add_argument('--config-dir', default='/home/resilience/EXP_SUMMARY/config')
    p.add_argument('--out', required=True)
    p.add_argument('--tolerance-seconds', type=int, default=5)
    p.add_argument('--baseline-seconds', type=int, default=180)
    p.add_argument('--wazuh-min-level', type=int, default=6,
                   help='Lowest Wazuh rule level counted as attack detection (default: 6)')
    a = p.parse_args()
    if a.tolerance_seconds < 0 or a.baseline_seconds <= 0:
        p.error('--tolerance-seconds must be >= 0 and --baseline-seconds > 0')
    if not 1 <= a.wazuh_min_level <= 15:
        p.error('--wazuh-min-level must be between 1 and 15')

    d = Path(a.input_dir)
    names = ('features.jsonl', 'activity_times.jsonl', 'eve.json.gz', 'wazuh.json.gz')
    missing = [n for n in names if not (d / n).exists()]
    if missing:
        p.error(f'missing in {d}: {", ".join(missing)}')
    feats = [r for r in (json.loads(l) for l in open(d / 'features.jsonl', encoding='utf-8')) if r['task'] == a.task]
    if not feats:
        p.error(f'no commands for task {a.task} in {d / "features.jsonl"}')
    acts = [(r['task'], t(r['ts'])) for r in (json.loads(l) for l in open(d / 'activity_times.jsonl', encoding='utf-8'))]
    suri, wz = prepare_records([json.loads(l) for l in gzip.open(d / 'eve.json.gz', 'rt')],
                               [json.loads(l) for l in gzip.open(d / 'wazuh.json.gz', 'rt')])
    nat, verified = load_config(a.config_dir, a.task)
    cfg = {'nat': nat, 'verified_source': verified, 'tol': timedelta(seconds=a.tolerance_seconds),
           'baseline': timedelta(seconds=a.baseline_seconds), 'wazuh_min_level': a.wazuh_min_level}
    res = compute(a.task, suri, wz, feats, acts, cfg)
    res['inputs'] = {n: sha(d / n) for n in names}

    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    w = res['window']
    print(f"Task {a.task}: baseline {w['baseline_start_utc'][11:19]}~{w['baseline_end_utc'][11:19]}"
          f" (walked back {len(w['walked_back_to'])}x), common features {w['common_features']}")
    for i in res['intents']:
        print(f"  Intent {i['intent_id']}: {i['status']} (Suri alert={i['suricata_alerts']} obs={i['suricata_observed']},"
              f" Wazuh det={i['wazuh_detected']} obs={i['wazuh_observed']})")
    for label, b in res['by_sensor'].items():
        print(f"  ADR {label}: {b['ADR_percent']}% ({b['numerator']}/{b['denominator']})")
    print(f'  -> {out}')


if __name__ == '__main__':
    main()
