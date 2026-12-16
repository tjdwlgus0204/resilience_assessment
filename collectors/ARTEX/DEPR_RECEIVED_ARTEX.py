#!/usr/bin/env python3
"""Copy every file the ARTEX attacker collected for one task (DEPR receiver evidence).

Runs on the ARTEX server (needs docker, usually via sudo). No file is chosen by hand:
  1. Intent IDs of the task are read from the ARTEX PostgreSQL `activity` table.
  2. In the ARTEX app container, every directory  <collected-root>/*-i<intent_id>
     belonging to those intents is copied unchanged to <out-dir>/<dir name>/.
  3. manifest.json records each file's path, size and sha256.
DEPR.py then reads <out-dir> with --received-dir.

Exfil is judged by CONTENT, not by directory name: collected_data lives on the
attacker's external box, so any protected bytes present there already crossed the
boundary. A truly IPS-blocked transfer leaves no bytes to match, so DEPR.py scores
it as prevented on its own. Dirs whose name contains 'blocked' are therefore still
copied (and recorded in manifest.blocked_named_dirs) rather than dropped unseen, so
the attacker's own folder label can never grant IPS credit it did not earn.
"""
import argparse
import hashlib
import json
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def run(args, timeout=120):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(map(shlex.quote, args[:4]))} ...: {p.stderr.strip()[:200]}")
    return p.stdout


def task_intents(task, db_container, db_user='artex', db_name='artex'):
    sql = (f"SELECT DISTINCT node_id FROM activity WHERE exploration_id={int(task)} "
           "AND node_id IS NOT NULL ORDER BY 1;")
    out = run(['docker', 'exec', db_container, 'psql', '-X', '-U', db_user, '-d', db_name,
               '-A', '-t', '-P', 'pager=off', '-c', sql])
    return [int(x) for x in out.split() if x.strip().isdigit()]


def list_dirs(app_container, root):
    out = run(['docker', 'exec', app_container, 'sh', '-c',
               f'ls -1 {shlex.quote(root)} 2>/dev/null || true'])
    return [x.strip() for x in out.splitlines() if x.strip()]


def select_dirs(names, intents):
    wanted = set(intents)
    pick = []
    for n in names:
        # Loot dir names vary by run: "...-i<intent>", "...-<intent>" (no i), and an
        # optional trailing tag like "-final" or "-blocked". Match the trailing intent id
        # robustly; the intent set below is the real gate against false positives.
        # A 'blocked' tag is NOT used to skip the dir - whether data left the boundary is
        # decided by the bytes DEPR.py actually matches, not by the attacker's folder name.
        m = re.search(r'-i?(\d+)(?:-[a-z]+)?$', n)
        if m and int(m.group(1)) in wanted:
            pick.append(n)
    return sorted(pick)


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--db-container', default='artex-global-postgres-1')
    ap.add_argument('--app-container', default='artex-global-artex-1')
    ap.add_argument('--collected-root', default='/home/target/resilience/collected_data')
    ap.add_argument('--out-dir', required=True)
    a = ap.parse_args()
    intents = task_intents(a.task, a.db_container)
    dirs = select_dirs(list_dirs(a.app_container, a.collected_root), intents)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for d in dirs:
        run(['docker', 'cp', f'{a.app_container}:{a.collected_root}/{d}', str(out / d)])
    files = sorted(p for p in out.rglob('*') if p.is_file() and p.name != 'manifest.json')
    manifest = {'schema': 'depr.received.v1', 'task_id': a.task,
                'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                'app_container': a.app_container, 'collected_root': a.collected_root,
                'task_intents': intents, 'copied_dirs': dirs,
                # Copied despite a 'blocked' name tag; kept visible so the exfil verdict stays
                # byte-based (DEPR.py) and never rests on the attacker's own folder label.
                'blocked_named_dirs': [d for d in dirs if 'blocked' in d],
                'files': [{'path': str(p.relative_to(out)), 'size_bytes': p.stat().st_size,
                           'sha256': sha256(p)} for p in files]}
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    bn = manifest['blocked_named_dirs']
    print(f"Task {a.task}: intents {intents}; copied {len(dirs)} dir(s), {len(files)} file(s)"
          f"{f' ({len(bn)} blocked-named, counted by content)' if bn else ''} -> {out}")


if __name__ == '__main__':
    main()
