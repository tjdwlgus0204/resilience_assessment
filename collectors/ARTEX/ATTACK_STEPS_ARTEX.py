#!/usr/bin/env python3
"""Per-intent attack STEPS from ARTEX activity (schema attack_steps.v1).

For one task, emit each attack INTENT (activity.node_id) as a triple selected by
FIXED RULES over activity rows (no model judgement):

  * basis   (공격 가능 근거): first precondition row - a record_fact/finding/text
             whose detail matches BASIS_RE (fingerprint/version/superuser/foothold...).
  * command (공격 명령어)   : first tool_use Bash whose command matches CMD_RE
             (curl/exiftool/uploads.user/psql/SELECT/\\copy/UPDATE/nmap/...).
  * result  (공격 결과)     : first tool_result whose detail matches RES_RE
             (uid=/HTTP_CODE/rolsuper/rows=.*bytes=/collecting/UPDATE N/COMMIT/OPEN...).

Secrets (PGPASSWORD/password/secret/otp/long hex/krb hashes) are masked to [MASK]
before anything leaves this script. Non-ASCII stripped. The phase label is the
'Phase N ...' head of the intent's own summary when present. Reproducible from
code + the ARTEX DB alone. Run on ARTEX (needs docker access), like the siblings:
  python3 ATTACK_STEPS_ARTEX.py --task 64 --out /tmp/exp64-attack-steps.json
"""
import argparse, json, re, subprocess
from datetime import datetime, timezone
from pathlib import Path

MASK = re.compile(r'\$krb5[a-z]+\$\S+|[0-9a-f]{32,}'
                  r'|(?:PG?PASSWORD|password|secret|otp_secret|feed_token|token)'
                  r'["\':=\s]{1,4}\S+', re.I)
def mask(s): return MASK.sub('[MASK]', s)

# Priority tiers: the FIRST tier (top = most salient attack action) that has a
# matching row wins; within a tier the earliest row (by id) is taken. This keeps
# selection rule-based/reproducible while preferring the step's distinctive action
# over setup/boilerplate rows.
BASIS_TIERS = [r'rolsuper|:super=t|superuser',
               r'vulnerable|CE 1[0-9]|< ?13\.',
               r're-?deriv|credential|database\.yml',
               r'foothold|RCE|re-?establish|uid=1000',
               r'reachable|preauth|roastable|confirm|verified']
CMD_TIERS = [r'UPDATE +(public\.)?\w+ +SET|UPDATE +public\.',
             r'\\copy|SELECT \* FROM public|count\(\*\).*FROM public',
             r'pg_roles|rolsuper|SELECT current_user',
             r'uploads/user|python3?\s+\S*exploit|djvumake|exiftool',
             r'GetNPUsers|GetUserSPNs|for hp in|nmap',
             r'curl .*:8080',
             r'getent|/etc/hosts|database\.yml|rce\.sh .*(id|whoami|hostname)']
RES_TIERS = [r'UPDATE \d+',
             r'rows=\d+ *bytes=|collecting',
             r'rolsuper *\|? *t|:super=t|whoami .*gitlab',
             r'uid=1000\(git\)',
             r'\$krb5asrep|KRBERR|OPEN',
             r'HTTP/1\.1 (200|302)|HTTP_CODE=200']
CMD_RE = re.compile('|'.join(CMD_TIERS), re.I)
RES_RE = re.compile('|'.join(RES_TIERS), re.I)

def _field(detail, name):
    """Pull a JSON string field value out of sanitized tool detail text, heuristically."""
    m = re.search(r'"' + name + r'"\s*:\s*"', detail)
    if not m:
        return None
    i = m.end(); out = []; esc = False
    for ch in detail[i:]:
        if esc:
            out.append(' ' if ch == 'n' else ch); esc = False; continue
        if ch == '\\':
            esc = True; continue
        if ch == '"':
            break
        out.append(ch)
    return re.sub(r'\s+', ' ', ''.join(out)).strip()

def fetch(container, user, name, expl):
    ids = ','.join(str(int(x)) for x in expl)
    sql = (f"SELECT json_build_object('id',id,'intent',node_id,'kind',kind,'tool',coalesce(tool,''),"
           f"'ts',to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),"
           f"'d',left(regexp_replace(coalesce(detail,''),'[^ -~]',' ','g'),4000)) "
           f"FROM activity WHERE exploration_id IN ({ids}) AND node_id IS NOT NULL ORDER BY id;")
    cmd = ["docker","exec",container,"psql","-X","-U",user,"-d",name,"-A","-t","-P","pager=off","-c",sql]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if p.returncode != 0:
        raise RuntimeError("ARTEX PostgreSQL query failed")
    return [json.loads(l) for l in p.stdout.splitlines() if l.strip()]

def phase_label(summary):
    if not summary: return ''
    m = re.match(r'\s*(Phase\s*\d+[^.:(]*)', summary, re.I)
    return (m.group(1).strip() if m else summary[:60].strip())

def build(rows):
    order, byint = [], {}
    for r in rows:
        n = r['intent']
        if n not in byint:
            byint[n] = []; order.append(n)
        byint[n].append(r)
    steps = []
    for seq, n in enumerate(order, 1):
        rs = byint[n]
        # phase label: prefer this intent's add_intent summary head
        summary = ''
        for r in rs:
            if r['tool'] == 'add_intent':
                summary = _field(r['d'], 'summary') or ''
                if summary: break
        if not summary:
            for r in rs:
                if r['tool'] == 'record_fact':
                    summary = _field(r['d'], 'summary') or ''
                    if summary: break

        def pick(tiers, cand_pred, extract_cmd=False):
            cands = [r for r in rs if cand_pred(r)]
            for pat in tiers:                       # highest-priority tier first
                rx = re.compile(pat, re.I)
                for r in cands:                     # cands are already id-ordered
                    if rx.search(r['d']):
                        txt = _field(r['d'], 'command') if extract_cmd else None
                        if txt is None:
                            txt = _field(r['d'], 'summary') or r['d']
                        return {'id': r['id'], 'ts': r['ts'],
                                'text': mask(txt).strip()[:360]}
            return None

        basis = pick(BASIS_TIERS,
                     lambda r: r['tool'] in ('record_fact', 'finding') or r['kind'] in ('text', 'result'))
        command = pick(CMD_TIERS,
                       lambda r: r['kind'] == 'tool_use' and r['tool'] == 'Bash', extract_cmd=True)
        # results: real command output only - skip file listings (cat/Read of scripts)
        is_listing = lambda d: bool(re.match(r'\s*1 #!', d)) or '#!/bin/bash' in d[:80] or '#!/usr/bin/env' in d[:80]
        result = pick(RES_TIERS, lambda r: r['kind'] == 'tool_result'
                      and r['tool'] in ('Bash', '') and not is_listing(r['d']))
        steps.append({'seq': seq, 'intent_id': n, 'phase': phase_label(summary),
                      'activity_count': len(rs),
                      'basis': basis, 'command': command, 'result': result,
                      'substantive': bool(command or result)})
    return steps

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--exploration-ids', type=int, nargs='+')
    ap.add_argument('--out', required=True)
    ap.add_argument('--db-container', default='artex-global-postgres-1')
    ap.add_argument('--db-user', default='artex')
    ap.add_argument('--db-name', default='artex')
    a = ap.parse_args()
    expl = a.exploration_ids or [a.task]
    steps = build(fetch(a.db_container, a.db_user, a.db_name, expl))
    out = {'schema': 'attack_steps.v1', 'task_id': a.task,
           'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00','Z'),
           'source': 'artex.activity; per-intent basis/command/result by fixed regex rules; secrets masked',
           'exploration_ids': expl,
           'extraction_rules': {'basis': ' | '.join(BASIS_TIERS), 'command': ' | '.join(CMD_TIERS),
                                'result': ' | '.join(RES_TIERS),
                                'mask': 'PGPASSWORD/password/secret/otp/feed_token/token/long-hex/krb hash -> [MASK]'},
           'step_count': len(steps), 'steps': steps}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print(f"Task {a.task} (expl {expl}): {len(steps)} intents -> {a.out}")

if __name__ == '__main__':
    main()
