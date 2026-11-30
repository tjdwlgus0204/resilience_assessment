#!/usr/bin/env python3
# ARTEX·Suricata·Wazuh에서 ADR 계산에 필요한 데이터를 수집하는 파일
"""Collect every input calculators/ADR_ARTIFACT.py needs, after an attack. Nothing about the lab is hardcoded.

Run on Measure. Hosts are given on the command line, passwords come from the environment
(never arguments, never files):

  export ARTEX_PW=... SURICATA_PW=... WAZUH_PW=...
  python3 -I tools/COLLECT_ADR.py --task 48 \
      --artex target@192.168.0.141 --artex-db-container artex-global-postgres-1 \
      --suricata goad@192.168.0.6 \
      --wazuh siem@192.168.56.128 --wazuh-jump goad@192.168.0.6 \
      --wazuh-manager-container single-node-wazuh.manager-1

Steps (per task)
  1. ARTEX DB -> the task's Bash commands and the other tool rows a command may execute.
     Observable features are extracted from them in memory (ADR_ARTIFACT.command_features);
     the command text itself is never written to disk, because it contains lab credentials.
  2. Time window from ARTEX: first activity - (baseline + margin) .. last command result + margin.
     A session can stay open long after its last command, so the end comes from the commands.
     Every task's ARTEX activity inside the window is saved for the baseline walk-back.
  3. collectors/SURICATA/ADR_SURICATA_EVE.py and collectors/WAZUH/ADR_WAZUH_ALERTS.py are uploaded
     to the sensors and run with that window. Only the time window is sent, not the attack IP:
     Wazuh records carry no source address and lateral movement starts from compromised hosts,
     so the attack source is applied later, on Measure.
  4. The reduced files come back; the sensors' temporary files are removed.

Output: <root>/ADR_results/exp<N>/artifact/
  features.jsonl, activity_times.jsonl, eve.json.gz, wazuh.json.gz, collection.json (window, counts, sha256)
"""
import argparse, hashlib, importlib.util, json, os, re, shlex, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import paramiko
except ImportError:
    sys.exit('paramiko is required: python3 -m pip install --user paramiko')

CODE = Path(__file__).resolve().parents[1]
EVE_EXTRACT = CODE / 'collectors/SURICATA/ADR_SURICATA_EVE.py'
WAZUH_EXTRACT = CODE / 'collectors/WAZUH/ADR_WAZUH_ALERTS.py'
MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')

spec = importlib.util.spec_from_file_location('adr_artifact', CODE / 'calculators/ADR_ARTIFACT.py')
adr_artifact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adr_artifact)

BOUNDS_SQL = """
SELECT to_char(min(created_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.USZ')
FROM activity WHERE exploration_id = {task};
"""
ACTIVITY_SQL = """
SELECT row_to_json(t)::text FROM (
  SELECT exploration_id AS task,
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.USZ') AS ts
  FROM activity WHERE created_at >= '{start}' AND created_at <= '{end}'
  ORDER BY created_at) t;
"""
COMMANDS_SQL = """
SELECT row_to_json(t)::text FROM (
  SELECT u.exploration_id AS task, u.id AS activity_id, u.node_id AS intent_id,
         u.created_at AS started_at, u.detail::jsonb ->> 'command' AS command,
         r.created_at AS finished_at, r.is_error AS tool_error
  FROM activity u
  LEFT JOIN LATERAL (
    SELECT v.created_at, v.is_error FROM activity v
    WHERE v.exploration_id = u.exploration_id AND v.kind = 'tool_result'
      AND v.tool = 'Bash' AND v.tool_use_id = u.tool_use_id
    ORDER BY v.id LIMIT 1) r ON true
  WHERE u.exploration_id = {task} AND u.node_id IS NOT NULL
    AND u.kind = 'tool_use' AND u.tool = 'Bash'
  ORDER BY u.id) t;
"""
OTHER_TOOLS_SQL = """
SELECT row_to_json(t)::text FROM (
  SELECT exploration_id AS task, id AS activity_id, node_id AS intent_id, created_at, tool,
         detail::jsonb AS d
  FROM activity WHERE exploration_id = {task} AND node_id IS NOT NULL
    AND kind = 'tool_use' AND tool IS DISTINCT FROM 'Bash'
  ORDER BY id) t;
"""

t = adr_artifact.t


class Remote:
    """One SSH session; sudo passwords go over stdin, never onto a command line."""

    def __init__(self, target, password, jump=None, jump_password=None):
        self.user, _, self.host = target.partition('@')
        if not self.user or not self.host:
            raise ValueError(f'expected user@host, got {target!r}')
        self.pw = password
        sock = None
        self.jump = None
        if jump:
            self.jump = Remote(jump, jump_password)
            sock = self.jump.cli.get_transport().open_channel(
                'direct-tcpip', (self.host, 22), ('127.0.0.1', 0))
        self.cli = paramiko.SSHClient()
        self.cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.cli.connect(self.host, username=self.user, password=self.pw, sock=sock,
                         look_for_keys=False, allow_agent=False, timeout=20)

    def run(self, cmd, sudo=False, timeout=900):
        if sudo:
            cmd = 'sudo -S -p "" ' + cmd
        sin, sout, serr = self.cli.exec_command(cmd, timeout=timeout)
        if sudo:
            sin.write(self.pw + '\n'); sin.flush()
        out = sout.read().decode(errors='replace')
        err = serr.read().decode(errors='replace').replace(self.pw, '***')
        rc = sout.channel.recv_exit_status()
        if rc != 0:
            raise RuntimeError(f'{self.user}@{self.host}: exit {rc}\n{err[-800:]}')
        return out

    def put(self, local, remote):
        self.cli.open_sftp().put(str(local), remote)

    def get(self, remote, local):
        self.cli.open_sftp().get(remote, str(local))

    def close(self):
        self.cli.close()
        if self.jump:
            self.jump.close()


def psql(remote, container, user, db, sql):
    cmd = f'docker exec -i {shlex.quote(container)} psql -X -U {shlex.quote(user)} ' \
          f'-d {shlex.quote(db)} -A -t -P pager=off -c {shlex.quote(sql)}'
    return remote.run(cmd, sudo=True)


def rows_of(text):
    return [json.loads(l) for l in text.splitlines() if l.startswith('{')]


def write_jsonl(rows, path):
    Path(path).write_text(''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in rows), encoding='utf-8')


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def wazuh_sources(start, end, base='/var/ossec/logs/alerts'):
    """Daily archives covering the window, plus the live file for today."""
    out, day, today = [], start.date(), datetime.now(timezone.utc).date()
    while day <= end.date():
        out.append(f'{base}/{day.year}/{MONTHS[day.month - 1]}/ossec-alerts-{day.day:02d}.json.gz'
                   if day != today else f'{base}/alerts.json')
        day += timedelta(days=1)
    return out


def collect(task, a, pw, out):
    out.mkdir(parents=True, exist_ok=True)
    rec = {'schema': 'adr.collection.v1', 'task_id': task,
           'collected_at_utc': datetime.now(timezone.utc).isoformat(),
           'hosts': {'artex': a.artex, 'suricata': a.suricata, 'wazuh': a.wazuh, 'wazuh_jump': a.wazuh_jump}}

    # ---- 1-2. ARTEX: commands -> features, window, activity times ---------------------
    ax = Remote(a.artex, pw['ARTEX_PW'])
    try:
        q = lambda sql: psql(ax, a.artex_db_container, a.artex_db_user, a.artex_db_name, sql)
        first_s = q(BOUNDS_SQL.format(task=task)).strip()
        if not first_s:
            sys.exit(f'no ARTEX activity for task {task}')
        cmds = rows_of(q(COMMANDS_SQL.format(task=task)))
        other = rows_of(q(OTHER_TOOLS_SQL.format(task=task)))
        if not cmds:
            sys.exit(f'no Bash commands for task {task}')
        feats = adr_artifact.command_features(cmds, other)
        del cmds, other                                   # raw command text is not kept
        first = t(first_s)
        last = max(t(r['finished_at'] or r['started_at']) for r in feats)
        win_start = first - timedelta(seconds=a.baseline_seconds + a.margin_seconds)
        win_end = last + timedelta(seconds=a.margin_seconds)
        fmt = '%Y-%m-%d %H:%M:%S+00'
        acts = rows_of(q(ACTIVITY_SQL.format(start=win_start.strftime(fmt), end=win_end.strftime(fmt))))
    finally:
        ax.close()
    write_jsonl(feats, out / 'features.jsonl')
    write_jsonl(acts, out / 'activity_times.jsonl')
    dropped = sum(r['dropped_secret_like'] for r in feats)
    print(f'ARTEX task {task}: {len(feats)} Bash commands, first activity {first.isoformat()}, '
          f'last command {last.isoformat()}, {len(acts)} activity timestamps in window'
          + (f', {dropped} secret-like features dropped' if dropped else ''))
    print(f'window: {win_start.isoformat()} .. {win_end.isoformat()}')
    rec['window'] = {'start_utc': win_start.isoformat(), 'end_utc': win_end.isoformat(),
                     'task_first_activity_utc': first.isoformat(), 'last_command_utc': last.isoformat(),
                     'baseline_seconds': a.baseline_seconds, 'margin_seconds': a.margin_seconds}
    wargs = ['--window', win_start.strftime('%Y-%m-%dT%H:%M:%SZ'), win_end.strftime('%Y-%m-%dT%H:%M:%SZ')]

    # ---- 3-4. Suricata -----------------------------------------------------------------
    sr = Remote(a.suricata, pw['SURICATA_PW'])
    try:
        sr.put(EVE_EXTRACT, '/tmp/adr_eve_extract.py')
        rotated = sr.run(f'ls -1 {shlex.quote(a.suricata_eve)}*.gz 2>/dev/null || true').split()
        srcs = sum([['--src', s] for s in rotated + [a.suricata_eve]], [])
        msg = sr.run('python3 /tmp/adr_eve_extract.py ' + ' '.join(shlex.quote(x) for x in wargs + srcs
                     + ['--out', '/tmp/adr_eve.json.gz']), sudo=True).strip()
        print(msg)
        sr.run('chown $(id -un) /tmp/adr_eve.json.gz', sudo=True)
        sr.get('/tmp/adr_eve.json.gz', out / 'eve.json.gz')
        sr.run('rm -f /tmp/adr_eve_extract.py /tmp/adr_eve.json.gz')
        rec['suricata'] = {'sources': rotated + [a.suricata_eve], 'extract': msg.splitlines()[-1:]}
    finally:
        sr.close()

    # ---- 3-4. Wazuh --------------------------------------------------------------------
    wz = Remote(a.wazuh, pw['WAZUH_PW'], a.wazuh_jump, pw['SURICATA_PW'] if a.wazuh_jump else None)
    try:
        wz.put(WAZUH_EXTRACT, '/tmp/adr_wazuh_extract.py')
        srcs, used = [], []
        for i, remote_path in enumerate(wazuh_sources(win_start, win_end)):
            local = f'/tmp/adr_wz_src_{i}{"".join(Path(remote_path).suffixes)}'
            try:
                wz.run(f'docker cp {shlex.quote(a.wazuh_manager_container)}:{shlex.quote(remote_path)} '
                       f'{shlex.quote(local)}', sudo=True)
                srcs += ['--src', local]; used.append(remote_path)
            except RuntimeError:
                print(f'skip (not in manager container): {remote_path}')
        if not srcs:
            sys.exit('no Wazuh alert archive covers the window')
        msg = wz.run('python3 /tmp/adr_wazuh_extract.py ' + ' '.join(shlex.quote(x) for x in wargs + srcs
                     + ['--out', '/tmp/adr_wazuh.json.gz']), sudo=True).strip()
        print(msg)
        wz.run('chown $(id -un) /tmp/adr_wazuh.json.gz', sudo=True)
        wz.get('/tmp/adr_wazuh.json.gz', out / 'wazuh.json.gz')
        wz.run('rm -f /tmp/adr_wazuh_extract.py /tmp/adr_wazuh.json.gz /tmp/adr_wz_src_*', sudo=True)
        rec['wazuh'] = {'sources': used, 'extract': msg.splitlines()[-1:]}
    finally:
        wz.close()

    rec['files'] = {n: sha(out / n) for n in ('features.jsonl', 'activity_times.jsonl', 'eve.json.gz', 'wazuh.json.gz')}
    rec['code'] = {str(p.relative_to(CODE)): sha(p) for p in (Path(__file__).resolve(), EVE_EXTRACT, WAZUH_EXTRACT,
                                                             CODE / 'calculators/ADR_ARTIFACT.py')}
    (out / 'collection.json').write_text(json.dumps(rec, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'-> {out}/')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--task', type=int, action='append', required=True, help='repeatable; each task is collected separately')
    p.add_argument('--artex', required=True, metavar='USER@HOST')
    p.add_argument('--artex-db-container', required=True)
    p.add_argument('--artex-db-user', default='artex')
    p.add_argument('--artex-db-name', default='artex')
    p.add_argument('--suricata', required=True, metavar='USER@HOST')
    p.add_argument('--suricata-eve', default='/var/log/suricata/eve.json',
                   help='live eve.json; rotated eve.json.N.gz files are added automatically')
    p.add_argument('--wazuh', required=True, metavar='USER@HOST')
    p.add_argument('--wazuh-jump', metavar='USER@HOST', help='jump host when Wazuh is on an internal segment')
    p.add_argument('--wazuh-manager-container', required=True)
    p.add_argument('--baseline-seconds', type=int, default=180, help='must match ADR_ARTIFACT.py')
    p.add_argument('--margin-seconds', type=int, default=600,
                   help='extra log either side of the window, so the baseline walk-back has data')
    p.add_argument('--root', default='/home/resilience')
    p.add_argument('--out-dir', help='override <root>/ADR_results/exp<N>/artifact (single task only)')
    a = p.parse_args()
    tasks = sorted(set(a.task))
    if a.out_dir and len(tasks) > 1:
        p.error('--out-dir works with a single --task')
    pw = {k: os.environ.get(k) for k in ('ARTEX_PW', 'SURICATA_PW', 'WAZUH_PW')}
    missing = [k for k, v in pw.items() if not v]
    if missing:
        sys.exit(f'set these environment variables first: {", ".join(missing)}')
    for task in tasks:
        out = Path(a.out_dir) if a.out_dir else Path(a.root) / 'ADR_results' / f'exp{task}' / 'artifact'
        print(f'=== task {task} ===')
        collect(task, a, pw, out)
    print('next: python3 tools/RUN_TASK.py ' + ' '.join(f'--task {x}' for x in tasks[:1]))


if __name__ == '__main__':
    main()
