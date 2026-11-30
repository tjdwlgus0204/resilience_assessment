#!/usr/bin/env python3
"""Export privacy-minimized ARTEX Bash intent evidence from PostgreSQL.

Run on the ARTEX Docker host. No ARTEX application modifications required.
Raw Bash commands and tool outputs are NOT written to the output file.
"""
import argparse
import hashlib
import json
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def parse_time(value):
    if not value:
        return None
    raw = str(value).strip().replace('Z', '+00:00')
    # PostgreSQL JSON timestamps sometimes have 1-5 fractional digits.
    # Older Python versions require 3 or 6 digits for fromisoformat().
    raw = re.sub(r'\.(\d+)(?=[+-]\d{2}:?\d{2}$)',
                 lambda m: '.' + (m.group(1) + '000000')[:6], raw)
    # Normalize Wazuh offsets such as +0000 to +00:00.
    raw = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', raw)
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError('ARTEX timestamp has no UTC offset; check DB configuration')
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.isoformat().replace('+00:00', 'Z') if dt else None


def classify(command):
    """Conservative, transparent *indicators*, not attack success claims."""
    c = command.lower()
    kinds = set()
    if re.search(r'\b(curl|wget|httpx)\b|https?://', c):
        kinds.add('web_request')
    if ('cve-2021-42013' in c or
            ('/cgi-bin/' in c and ('%32' in c or '/bin/sh' in c))):
        kinds.add('apache_traversal')
    if re.search(r'(?:^|[/\s.])(?:rce|rexec)\.sh\b', c):
        kinds.add('rce_helper')
    if re.search(r'\b(nmap|netexec|smbclient|rpcclient|ldapsearch|ping|traceroute)\b|/etc/hosts|ip route|/proc/net/route', c):
        kinds.add('discovery')
    if re.search(r'\b(ssh|sshpass|scp|proxychains|impacket|wmiexec|psexec|evil-winrm)\b', c):
        kinds.add('lateral_movement')
    if re.search(r'\b(sqlcmd|sqsh|mssqlclient)\b|\bopenquery\b|\bcompanydb\b', c):
        kinds.add('database_access')
    if re.search(r'\b(kerberoast|as-rep|asrep|gettgt|getuserspns)\b', c):
        kinds.add('credential_attack')
    # 'exfiltrat' is a stem (exfiltrate, exfiltration); the other words are whole words.
    if re.search(r'\b(exfiltrat\w*|upload|export|dump)\b', c):
        kinds.add('data_transfer_candidate')
    return sorted(kinds)


def extract_ips(command):
    candidates = set()
    for m in IP_RE.findall(command):
        try:
            p = [int(x) for x in m.split('.')]
            if all(0 <= x <= 255 for x in p):
                candidates.add(m)
        except ValueError:
            pass
    return sorted(candidates)


def fetch_rows(container, db_user, db_name, task_id):
    task_id = int(task_id)
    # The lateral join selects exactly one result for each Bash tool_use_id.
    query = f"""
SELECT row_to_json(t)::text
FROM (
 SELECT u.id AS activity_id, u.node_id AS intent_id,
        u.tool_use_id, u.created_at AS started_at,
        u.detail::jsonb ->> 'command' AS command,
        r.id AS result_id, r.created_at AS finished_at,
        r.is_error AS tool_error
 FROM activity u
 LEFT JOIN LATERAL (
   SELECT v.id, v.created_at, v.is_error
   FROM activity v
   WHERE v.exploration_id = u.exploration_id
     AND v.kind = 'tool_result'
     AND v.tool = 'Bash'
     AND v.tool_use_id = u.tool_use_id
   ORDER BY v.id LIMIT 1
 ) r ON true
 WHERE u.exploration_id = {task_id}
   AND u.node_id IS NOT NULL
   AND u.kind = 'tool_use' AND u.tool = 'Bash'
 ORDER BY u.id
) t;
"""
    cmd = ["docker", "exec", container, "psql", "-X", "-U", db_user,
           "-d", db_name, "-A", "-t", "-P", "pager=off", "-c", query]
    p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=90)
    if p.returncode != 0:
        raise RuntimeError(f'PostgreSQL query failed (passwords withheld): {p.stderr[-600:]}')
    rows = []
    for line in p.stdout.splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def build_report(rows, task_id, adjust_hours, target_ips):
    adjustment = timedelta(hours=adjust_hours)
    by_intent = defaultdict(list)
    for row in rows:
        command = row.get('command') or ''
        start = parse_time(row['started_at']) + adjustment
        end = parse_time(row.get('finished_at'))
        if end is not None:
            end += adjustment
        item = {
            'activity_id': row['activity_id'],
            'tool_use_id': row.get('tool_use_id'),
            'start_utc': iso(start),
            'end_utc': iso(end),
            'has_result': row.get('result_id') is not None,
            'tool_error': row.get('tool_error'),
            'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
            'command_indicators': classify(command),
            'ip_candidates': extract_ips(command),
        }
        by_intent[row['intent_id']].append(item)

    intents = []
    for intent_id, actions in sorted(by_intent.items()):
        cats = sorted(set(c for a in actions for c in a['command_indicators']))
        candidates = sorted(set(ip for a in actions for ip in a['ip_candidates']))
        starts = [parse_time(a['start_utc']) for a in actions]
        ends = [parse_time(a['end_utc']) or parse_time(a['start_utc']) for a in actions]
        # A command may only be local file preparation; the absence of any network
        # or attack indicator means this intent isn't automatically evaluable.
        attack_relevant = any(c in cats for c in (
            'web_request', 'apache_traversal', 'rce_helper', 'discovery',
            'lateral_movement', 'database_access', 'credential_attack',
            'data_transfer_candidate'))
        intents.append({
            'intent_id': intent_id,
            'start_utc': iso(min(starts)),
            'end_utc': iso(max(ends)),
            'bash_calls': len(actions),
            'results_matched': sum(a['has_result'] for a in actions),
            'tool_errors': sum(a['tool_error'] is True for a in actions),
            'attack_relevant_candidate': attack_relevant,
            'indicators': cats,
            'ip_candidates': candidates,
            'explicit_target_ips': list(target_ips),
            'actions': actions,
        })
    return {
        'schema': 'adr.artex.v1', 'task_id': task_id,
        'exported_at_utc': iso(datetime.now(timezone.utc)),
        'clock_adjustment_hours': adjust_hours,
        'raw_commands_exported': False,
        'note': 'Categorization is heuristic; tool_error is not exploit success/failure.',
        'intents': intents,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--task', type=int, required=True)
    p.add_argument('--out', required=True)
    p.add_argument('--db-container', default='artex-global-postgres-1')
    p.add_argument('--db-user', default='artex')
    p.add_argument('--db-name', default='artex')
    p.add_argument('--clock-adjust-hours', type=float, default=0.0,
                   help='Historical Task 37 only: use -9; new synced tasks: 0')
    p.add_argument('--target-ip', action='append', default=[],
                   help='Explicit lab target, e.g. 192.168.0.6 (repeatable)')
    args = p.parse_args()
    rows = fetch_rows(args.db_container, args.db_user, args.db_name, args.task)
    if not rows:
        raise SystemExit(f'No Bash tool_use rows for task {args.task}')
    report = build_report(rows, args.task, args.clock_adjust_hours, args.target_ip)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f'ARTEX: {len(report["intents"])} intents, {len(rows)} Bash calls -> {out}')
    print('No command text or tool output was exported.')


if __name__ == '__main__':
    main()
