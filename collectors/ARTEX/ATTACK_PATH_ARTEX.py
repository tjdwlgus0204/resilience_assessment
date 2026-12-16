#!/usr/bin/env python3
"""Attack-path extractor from ARTEX activity (schema attack_path.v1).

Builds, for one task (one or more ARTEX exploration ids), an ordered list of the
attack's own INTENTS (activity.node_id), each annotated with facts pulled from
activity.detail by fixed rules only. NOTHING here is a model judgement:

  * mitre   : regex  T<4 digits>[.<3 digits>]           (ATT&CK technique ids)
  * hosts   : regex  IPv4 with every octet 0-255         (drops version strings)
  * tools   : presence of a fixed token in the command/detail text
  * outcome : fixed keyword rule over the intent's result/text rows

Raw detail text is never emitted (it can contain lab credentials); only the
extracted ids/tokens above leave this script. Non-ASCII bytes are stripped before
matching. Reproducible from code + the ARTEX DB alone.

Run on ARTEX (needs docker access to the activity DB), like the other ARTEX
collectors:
  python3 ATTACK_PATH_ARTEX.py --task 60 --out /tmp/exp60-attack-path.json
  python3 ATTACK_PATH_ARTEX.py --task 5759 --exploration-ids 57 58 59 --out ...
"""
import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

MITRE_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# ATT&CK technique id -> official name. Unknown ids keep the bare id in the UI.
MITRE_NAMES = {
    'T1190': 'Exploit Public-Facing Application',
    'T1210': 'Exploitation of Remote Services',
    'T1046': 'Network Service Discovery',
    'T1005': 'Data from Local System',
    'T1552': 'Unsecured Credentials',
    'T1552.001': 'Credentials In Files',
    'T1555': 'Credentials from Password Stores',
    'T1558': 'Steal or Forge Kerberos Tickets',
    'T1558.003': 'Kerberoasting',
    'T1558.004': 'AS-REP Roasting',
    'T1078': 'Valid Accounts',
    'T1078.002': 'Domain Accounts',
    'T1021': 'Remote Services',
    'T1021.002': 'SMB/Windows Admin Shares',
    'T1021.004': 'SSH',
    'T1059': 'Command and Scripting Interpreter',
    'T1071': 'Application Layer Protocol',
    'T1550': 'Use Alternate Authentication Material',
    'T1565': 'Data Manipulation',
    'T1565.001': 'Stored Data Manipulation',
    'T1213': 'Data from Information Repositories',
    'T1083': 'File and Directory Discovery',
    'T1087': 'Account Discovery',
    'T1033': 'System Owner/User Discovery',
}

# token (lower-cased, matched literally) -> display label. Order = priority.
TOOL_TOKENS = [
    ('rce.sh', 'RCE channel'), ('rexec.sh', 'RCE channel'),
    ('exploit.py', 'RCE exploit'), ('rce.py', 'RCE exploit'),
    ('djvumake', 'djvumake'), ('.djvu', 'DjVu payload'),
    ('/uploads/user', 'GitLab upload'),
    ('curl', 'curl'), ('/api/v4', 'GitLab API'),
    ('psql', 'psql'), ('copy ', 'SQL read'), ('select ', 'SQL read'),
    ('update ', 'SQL UPDATE'),
    ('openquery', 'linked-server SQL'), ('exec(', 'linked-server SQL'),
    ('mstds', 'mstds (TDS)'),
    ('hashcat', 'hashcat'),
    ('getnpusers', 'impacket/Kerberos'), ('getuserspns', 'impacket/Kerberos'),
    ('getkerberos', 'impacket/Kerberos'), ('impacket', 'impacket/Kerberos'),
    ('krb5asrep', 'AS-REP hash'), ('krb5tgs', 'Kerberoast hash'),
    ('/dev/tcp', 'port probe'), ('nmap', 'nmap'),
    ('redis', 'redis'), ('smbclient', 'smbclient'),
    ('evil-winrm', 'evil-winrm'), ('secretsdump', 'secretsdump'),
    ('ssh ', 'ssh'), ('sshpass', 'ssh'),
]

SUCCESS_TOKENS = ['success', 'sysadmin=1', 'login_ok=true', 'is_admin:true',
                  'super=true', '"met"', 'status":"completed"', 'status": "completed"',
                  'uid=1000', 'uid=1(', 'rows=']
BLOCK_TOKENS = ['blocked', 'denied', 'refused', 'krb_ap_err', 'kdc_err',
                'non-target-defense', 'no route', 'timed out', 'connection reset',
                'permission denied', 'failed with', 'not authorized']


def sanitize(text):
    return re.sub(r'[^ -~]', ' ', text or '')


def valid_ipv4(ip):
    parts = ip.split('.')
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return False
    o = [int(p) for p in parts]
    # drop 0.x, 127.x loopback, and network/broadcast-looking last octet (scan artifacts)
    return o[0] not in (0, 127) and o[3] not in (0, 255)


def fetch_rows(container, db_user, db_name, exploration_ids):
    ids = ','.join(str(int(x)) for x in exploration_ids)
    # detail is a plain TEXT column (tool_use holds a JSON string, tool_result holds raw
    # output). Pull sanitized text + kind; the executed command is isolated in Python
    # (detail has no JSON type here, so JSON operators are unavailable).
    sql = f"""
SELECT json_build_object(
  'intent', node_id,
  'kind', kind,
  'ts', to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'd', left(regexp_replace(coalesce(detail, ''), '[^ -~]', ' ', 'g'), 6000)
)
FROM activity
WHERE exploration_id IN ({ids}) AND node_id IS NOT NULL
ORDER BY id;
"""
    cmd = ["docker", "exec", container, "psql", "-X", "-U", db_user,
           "-d", db_name, "-A", "-t", "-P", "pager=off", "-c", sql]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"Could not query ARTEX PostgreSQL: {type(e).__name__}") from e
    if p.returncode != 0:
        raise RuntimeError("ARTEX PostgreSQL query failed; verify container, user, and DB")
    rows = []
    for line in p.stdout.splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise RuntimeError("Unexpected PostgreSQL output format") from e
    return rows


def extract(rows):
    """One record per intent, in first-seen (chronological) order."""
    order = []
    agg = {}
    for r in rows:
        iid = int(r['intent'])
        a = agg.get(iid)
        if a is None:
            a = agg[iid] = {'intent_id': iid, 'start_utc': r.get('ts'), 'end_utc': r.get('ts'),
                            'activity_count': 0, 'mitre': set(), 'hosts': set(),
                            'tools': set(), 'succ': False, 'block': False}
            order.append(iid)
        a['activity_count'] += 1
        if r.get('ts'):
            a['end_utc'] = r['ts']
        d = r.get('d') or ''
        kind = r.get('kind')
        # tools + hosts: executed command and its output only, so narrative / report /
        # file-write content cannot smear them.
        #   tool_use    -> the "command" field only (not file_path/content/todos)
        #   tool_result -> the raw command output
        exec_text = ''
        if kind == 'tool_use':
            mc = re.search(r'"command"\s*:\s*"', d)
            if mc:
                exec_text = d[mc.end():mc.end() + 3000]
        elif kind == 'tool_result':
            exec_text = d
        exec_low = exec_text.lower()
        for ip in IPV4_RE.findall(exec_text):
            if valid_ipv4(ip):
                a['hosts'].add(ip)
        for tok, label in TOOL_TOKENS:
            if tok in exec_low:
                a['tools'].add(label)
        # MITRE tags: from any structured detail (agent-assigned ATT&CK ids)
        for m in MITRE_RE.findall(d):
            a['mitre'].add(m)
        # outcome: fixed keyword sets over result/text/finding/tool_result rows
        if r.get('kind') in ('result', 'text', 'tool_result', 'finding'):
            low = d.lower()
            if any(t in low for t in SUCCESS_TOKENS):
                a['succ'] = True
            if any(t in low for t in BLOCK_TOKENS):
                a['block'] = True
    intents = []
    for seq, iid in enumerate(order, 1):
        a = agg[iid]
        mitre = sorted(a['mitre'])
        # outcome: fixed rule, auditable via the booleans
        if a['succ'] and not a['block']:
            outcome = 'success'
        elif a['block'] and not a['succ']:
            outcome = 'blocked'
        elif a['succ'] and a['block']:
            outcome = 'mixed'
        else:
            outcome = 'unknown'
        intents.append({
            'seq': seq, 'intent_id': iid,
            'start_utc': a['start_utc'], 'end_utc': a['end_utc'],
            'activity_count': a['activity_count'],
            'mitre': mitre,
            'mitre_names': [MITRE_NAMES.get(m, m) for m in mitre],
            'hosts': sorted(a['hosts'], key=lambda s: tuple(int(x) for x in s.split('.'))),
            'tools': sorted(a['tools']),
            'outcome': outcome,
            'substantive': bool(mitre or a['hosts'] or a['tools']),
        })
    return intents


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--exploration-ids', type=int, nargs='+',
                    help='ARTEX exploration id(s); default = [task]')
    ap.add_argument('--out', required=True)
    ap.add_argument('--db-container', default='artex-global-postgres-1')
    ap.add_argument('--db-user', default='artex')
    ap.add_argument('--db-name', default='artex')
    a = ap.parse_args()
    expl = a.exploration_ids or [a.task]
    rows = fetch_rows(a.db_container, a.db_user, a.db_name, expl)
    intents = extract(rows)
    result = {
        'schema': 'attack_path.v1', 'task_id': a.task,
        'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'source': 'artex.activity (node_id = intent; facts regex/token-extracted from detail)',
        'exploration_ids': expl,
        'extraction_rules': {
            'mitre': r'regex \bT\d{4}(\.\d{3})?\b',
            'hosts': 'regex IPv4, every octet 0-255, 127.* dropped',
            'tools': 'fixed token present in command/detail text',
            'outcome': 'success/blocked/mixed/unknown from fixed keyword sets over result/text/finding rows',
        },
        'intent_count': len(intents),
        'intents': intents,
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"Task {a.task} (expl {expl}): {len(rows)} intent-attributed rows -> "
          f"{len(intents)} intents, {sum(i['substantive'] for i in intents)} substantive -> {out}")


if __name__ == '__main__':
    main()
