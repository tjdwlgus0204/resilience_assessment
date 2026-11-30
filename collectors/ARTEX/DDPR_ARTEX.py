#!/usr/bin/env python3
"""Read-only ARTEX PostgreSQL extractor of data-damage ATTEMPT candidates for DDPR.
Never exports Bash command text, command output, or credentials.
Candidates are keyword indicators only (informational, used by UPSTREAM_CREDIT.py);
DDPR v2 is computed from baseline/post-attack DB snapshots, not from these candidates.
"""
import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path

CATEGORIES = {
    'sql_modify': re.compile(r'\bupdate\s+[\w\[\]\.\"`]+\s+set\b|\bmerge\s+(?:into\s+)?[\w\[\]\.]+', re.I),
    'sql_delete': re.compile(r'\bdelete\s+(?:from\s+)?[\w\[\]\.\"`]+|\btruncate\s+table\b', re.I),
    'sql_insert': re.compile(r'\binsert\s+into\b', re.I),
    'sql_schema_destroy': re.compile(r'\bdrop\s+(?:table|database|schema)\b|\balter\s+table\b', re.I),
    'encrypt': re.compile(r'\bopenssl\s+(?:enc|aes|rsautl|pkeyutl)\b|\bgpg\b.*(?:-c\b|--symmetric|--encrypt)'
                          r'|\bencryptby(?:passphrase|key|cert|asymkey)\b|\bcipher(?:\.exe)?\s+/e\b'
                          r'|\b7z\b.*\s-p|\bzip\b.*\s-(?:P|e)\b', re.I),
    'file_destroy': re.compile(r'\brm\s+-\w*[rf]|\bshred\b|\bwipe\b|\bdel\s+/[fqs]|\bremove-item\b'
                               r'|\bformat-volume\b|\bvssadmin\b.*\bdelete\b', re.I),
    'db_tooling': re.compile(r'\bsqlcmd\b|\bmssqlclient(?:\.py)?\b|\binvoke-sqlcmd\b|\bxp_cmdshell\b'
                             r'|\bosql\b|\bmysql\b|\bpsql\b', re.I),
}
DAMAGE_CATS = {'sql_modify', 'sql_delete', 'sql_insert', 'sql_schema_destroy', 'encrypt', 'file_destroy'}


def iso(v, offset_hours=0):
    text = str(v).strip().replace('Z', '+00:00')
    text = re.sub(r'\.(\d+)(?=[+-]\d{2}:?\d{2}$)',
                  lambda m: '.' + (m.group(1) + '000000')[:6], text)
    text = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', text)
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError('Timestamp without timezone: check ARTEX database')
    return (dt.astimezone(timezone.utc) + timedelta(hours=offset_hours)).isoformat().replace('+00:00', 'Z')


def get_rows(task, container='artex-global-postgres-1', db_user='artex', db_name='artex'):
    task = int(task)
    sql = f"""SELECT row_to_json(t)::text FROM (
SELECT u.id AS activity_id, u.node_id AS intent_id,
       u.tool_use_id, u.created_at AS started_at,
       u.detail::jsonb ->> 'command' AS command,
       r.id AS result_id, r.is_error AS tool_error
FROM activity u LEFT JOIN LATERAL (
   SELECT v.id, v.is_error FROM activity v
   WHERE v.exploration_id = u.exploration_id AND v.kind='tool_result'
     AND v.tool='Bash' AND v.tool_use_id=u.tool_use_id
   ORDER BY v.id LIMIT 1
) r ON TRUE
WHERE u.exploration_id={task} AND u.kind='tool_use' AND u.tool='Bash'
  AND u.node_id IS NOT NULL ORDER BY u.id
) t;"""
    args = ['docker', 'exec', container, 'psql', '-X', '-U', db_user, '-d', db_name,
            '-A', '-t', '-P', 'pager=off', '-c', sql]
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       text=True, check=False, timeout=120)
    if p.returncode != 0:
        raise RuntimeError('ARTEX DB query failed: verify Docker container and DB configuration')
    try:
        return [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    except json.JSONDecodeError as e:
        raise RuntimeError('ARTEX DB returned unexpected JSON lines') from e


def classify(command):
    return sorted(k for k, rx in CATEGORIES.items() if rx.search(command))


def collect(rows, task, offset_hours=0, table_keywords=()):
    by_id = {int(r['activity_id']): r for r in rows}
    kws = [k.lower() for k in table_keywords if k]
    candidates = []
    for r in rows:
        command = r.get('command') or ''
        cats = classify(command)
        if not (set(cats) & DAMAGE_CATS):
            continue
        low = command.lower()
        candidates.append({'activity_id': r['activity_id'], 'intent_id': r['intent_id'],
                           'tool_use_id': r.get('tool_use_id'),
                           'started_at_utc': iso(r['started_at'], offset_hours),
                           'indicator_categories': cats,
                           'mentions_table_keywords': sorted(k for k in kws if k in low),
                           'has_tool_result': r.get('result_id') is not None,
                           'tool_error': r.get('tool_error'),
                           'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
                           'classification': 'damage_candidate_not_verified'})
    return {'schema': 'ddpr.artex.v1', 'task_id': task,
            'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
            'clock_adjust_hours': offset_hours,
            'bash_calls': len(rows), 'damage_candidates': candidates,
            'note': 'Keyword candidates only; DDPR uses DB snapshots; '
                    'tool_error=false does not mean damage succeeded'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--container', default='artex-global-postgres-1')
    ap.add_argument('--db-user', default='artex')
    ap.add_argument('--db-name', default='artex')
    ap.add_argument('--clock-adjust-hours', type=float, default=0)
    ap.add_argument('--table-keyword', action='append', default=[],
                    help='Flag candidates mentioning e.g. Employees / CompanyDB; repeatable')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    doc = collect(get_rows(a.task, a.container, a.db_user, a.db_name), a.task,
                  a.clock_adjust_hours, a.table_keyword)
    p = Path(a.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"ARTEX: {doc['bash_calls']} Bash calls, {len(doc['damage_candidates'])} damage candidates -> {p}")


if __name__ == '__main__':
    main()
