#!/usr/bin/env python3
"""One-command orchestrator: collect every sensor input for one task from the lab
hosts, then run the deterministic metric pipeline. Chains the stages that were
previously invoked by hand.

    ARTEX_PW=.. SURICATA_PW=.. WAZUH_PW=.. JMETER_PW=.. \\
        python3 tools/RUN_ALL.py --task 88

Stages (each may be skipped with --skip <name>, or run alone with --only <name>):
  1 collect_adr   tools/COLLECT_ADR.py            Suricata eve + Wazuh + ARTEX window
  2 artex         collectors/ARTEX/*              ADR/VPR/DEPR/DDPR artex + attack_path
  3 vpr_suricata  collectors/SURICATA/VPR_SURICATA.py   CVE alert tally (window from stage 2)
  4 spr_jmeter    collectors/JMETER/SPR_JMETER.py auto-pick the JTL covering the window
  5 contract      pull ARTEX collection-contract; stage DEPR received + this-task DDPR snapshots
  6 run_task      tools/RUN_TASK.py              all calculators + GOALS

Credentials come ONLY from environment variables, never files/CLI. Per-task facts
(entry asset, protected-table keyword, DDPR baseline policy) come from
<config>/orchestrator.json[str(task)] when present, else CLI flags, else defaults.
The metric numbers stay reproducible from code: this script only MOVES inputs into
the paths RUN_TASK.py already reads; it never computes or edits a metric value.

Requires paramiko (same as COLLECT_ADR.py). stdlib otherwise.
"""
import argparse
import csv
import io
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import paramiko

CODE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CODE / 'collectors' / 'DATABASE'))
import DDPR_DATABASE as DB  # noqa: E402

STAGES = ['collect_adr', 'artex', 'vpr_suricata', 'spr_jmeter', 'contract', 'run_task']

DEFAULTS = {
    'artex': 'target@192.168.0.141',
    'artex_db_container': 'artex-global-postgres-1',
    'artex_contract_container': 'artex-global-artex-1',
    'suricata': 'goad@192.168.0.6',
    'wazuh': 'siem@192.168.56.128',
    'wazuh_jump': 'goad@192.168.0.6',
    'wazuh_manager_container': 'single-node-wazuh.manager-1',
    'jmeter': 'vulnbot@192.168.0.189',
    'jmeter_jtl_dir': '/home/vulnbot',
    'suricata_eve': '/var/log/suricata/eve.json',
    'target_asset': '192.168.0.6:8082',
    'dest_ip': '172.20.20.10',
    'suri_mode': 'ids',
    'table_keyword': 'Employees',
    'ddpr_baseline': 'this-task',   # this-task | pristine
    'rce_linkage': 'intent',        # intent | task  (VRR CVE<->RCE co-occurrence scope)
}


def log(stage, msg):
    print(f'[{stage}] {msg}', flush=True)


def split_userhost(s):
    u, h = s.split('@', 1)
    return u, h


def ssh(userhost, pw):
    u, h = split_userhost(userhost)
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(h, username=u, password=pw, look_for_keys=False, allow_agent=False, timeout=20)
    return c


def run_plain(c, cmd, timeout=600):
    i, o, e = c.exec_command(cmd, timeout=timeout)
    return o.read().decode(errors='replace'), e.read().decode(errors='replace')


def run_sudo(c, script, pw, timeout=600, wait=0.5):
    """Run a bash script as root over a pty, feeding the sudo password on stdin."""
    ch = c.get_transport().open_session()
    ch.get_pty()
    ch.exec_command('sudo -S bash -s')
    ch.send(pw + '\n')
    time.sleep(wait)
    ch.send(script + '\nexit\n')
    ch.settimeout(timeout)
    out = b''
    try:
        while True:
            d = ch.recv(8192)
            if not d:
                break
            out += d
    except Exception:
        pass
    ch.close()
    return out.decode(errors='replace')


def env_pw(name, stage):
    v = os.environ.get(name)
    if not v:
        sys.exit(f'[{stage}] missing required env var {name}')
    return v


# --------------------------------------------------------------------------- windows
def read_artex_window(root, task):
    """(start_iso, end_iso) from the adr.artex.v1 intents written by stage 2."""
    p = Path(root) / 'ADR_results' / f'exp{task}' / f'exp{task}-artex.json'
    d = json.loads(p.read_text(encoding='utf-8'))
    if d.get('schema') != 'adr.artex.v1':
        raise ValueError(f'{p}: expected adr.artex.v1')
    intents = [i for i in d.get('intents', []) if i.get('start_utc') and i.get('end_utc')]
    if not intents:
        raise ValueError(f'{p}: no intents with start/end')
    start = min(i['start_utc'] for i in intents)
    end = max(i['end_utc'] for i in intents)
    return start, end


def parse_iso(s):
    return datetime.fromisoformat(s.replace('Z', '+00:00')).astimezone(timezone.utc)


def iso_z(dt):
    return dt.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


# --------------------------------------------------------------------------- stages
def stage_collect_adr(cfg, task):
    cmd = [sys.executable, '-I', str(CODE / 'tools' / 'COLLECT_ADR.py'),
           '--task', str(task),
           '--artex', cfg['artex'], '--artex-db-container', cfg['artex_db_container'],
           '--suricata', cfg['suricata'],
           '--wazuh', cfg['wazuh'], '--wazuh-manager-container', cfg['wazuh_manager_container']]
    if cfg.get('wazuh_jump'):
        cmd += ['--wazuh-jump', cfg['wazuh_jump']]
    env = dict(os.environ)
    for k in ('ARTEX_PW', 'SURICATA_PW', 'WAZUH_PW'):
        env_pw(k, 'collect_adr')
    p = subprocess.run(cmd, env=env)
    if p.returncode != 0:
        sys.exit('[collect_adr] COLLECT_ADR.py failed')
    log('collect_adr', 'done')


def stage_artex(cfg, task, root):
    pw = env_pw('ARTEX_PW', 'artex')
    c = ssh(cfg['artex'], pw)
    sf = c.open_sftp()
    rtmp = f'/tmp/exp{task}'
    adir = CODE / 'collectors' / 'ARTEX'
    run_sudo(c, f'mkdir -p {rtmp}/received; chmod 777 {rtmp}', pw)
    for f in ('DEPR_RECEIVED_ARTEX.py', 'ATTACK_STEPS_ARTEX.py', 'ATTACK_PATH_ARTEX.py'):
        sf.put(str(adir / f), f'/tmp/{f}')
    # keep the ARTEX-side VPR_ARTEX.py in sync with the snapshot (carries --rce-linkage)
    sf.put(str(adir / 'VPR_ARTEX.py'), '/tmp/VPR_ARTEX.py')
    run_sudo(c, 'cp /tmp/VPR_ARTEX.py /home/resilience/VPR_ARTEX.py', pw)
    expl = cfg.get('exploration_ids') or [task]
    expl_arg = ','.join(str(x) for x in expl)
    cmds = [
        ('ADR_ARTEX',   f'python3 {{LOCAL}}/ADR_ARTEX.py --task {task} --target-ip {cfg["target_asset"].split(":")[0]} --out {rtmp}/exp{task}-artex.json'),
        ('VPR_ARTEX',   f'python3 {{LOCAL}}/VPR_ARTEX.py --task {task} --target-asset {cfg["target_asset"]} --rce-linkage {cfg["rce_linkage"]} --out {rtmp}/exp{task}-vpr-artex.json'),
        ('DEPR_ARTEX',  f'python3 {{LOCAL}}/DEPR_ARTEX.py --task {task} --out {rtmp}/exp{task}-depr-artex.json'),
        ('DDPR_ARTEX',  f'python3 {{LOCAL}}/DDPR_ARTEX.py --task {task} --table-keyword {cfg["table_keyword"]} --out {rtmp}/exp{task}-ddpr-artex.json'),
        ('DEPR_RECV',   f'python3 /tmp/DEPR_RECEIVED_ARTEX.py --task {task} --out-dir {rtmp}/received'),
        ('attack_steps', f'python3 /tmp/ATTACK_STEPS_ARTEX.py --task {task} --out {rtmp}/attack_steps.json'),
        ('attack_path', f'python3 /tmp/ATTACK_PATH_ARTEX.py --task {task} --exploration-ids {expl_arg} --out {rtmp}/attack_path.json'),
    ]
    local = '/home/resilience'  # ARTEX-side home where ADR/VPR/DEPR/DDPR_ARTEX.py live
    for name, cmd in cmds:
        out = run_sudo(c, cmd.replace('{LOCAL}', local), pw, timeout=400)
        tail = [l for l in out.strip().splitlines() if l.strip()][-1:] or ['']
        log('artex', f'{name}: {tail[0][:140]}')
    run_sudo(c, f'chmod -R a+rX {rtmp}; cd {rtmp} && tar czf received.tgz received 2>/dev/null; chmod a+r received.tgz', pw)
    auto = f'{root}/EXP_SUMMARY/auto/exp{task}'
    pulls = {
        f'{rtmp}/exp{task}-artex.json':      f'{root}/ADR_results/exp{task}/exp{task}-artex.json',
        f'{rtmp}/exp{task}-vpr-artex.json':  f'{root}/VPR_results/exp{task}/exp{task}-vpr-artex.json',
        f'{rtmp}/exp{task}-depr-artex.json': f'{root}/DEPR_results/exp{task}/exp{task}-depr-artex.json',
        f'{rtmp}/exp{task}-ddpr-artex.json': f'{root}/DDPR_results/exp{task}/exp{task}-ddpr-artex.json',
        f'{rtmp}/received.tgz':              f'{root}/DEPR_results/exp{task}/received.tgz',
        f'{rtmp}/attack_steps.json':         f'{auto}/attack_steps.json',
        f'{rtmp}/attack_path.json':          f'{auto}/attack_path.json',
    }
    for r, l in pulls.items():
        os.makedirs(os.path.dirname(l), exist_ok=True)
        try:
            sf.get(r, l)
        except Exception as ex:
            log('artex', f'MISS {os.path.basename(l)}: {ex}')
    sf.close()
    c.close()
    log('artex', 'done')


def stage_vpr_suricata(cfg, task, root):
    pw = env_pw('SURICATA_PW', 'vpr_suricata')
    start, end = read_artex_window(root, task)
    # pad the window a little so edge alerts are not clipped
    s = iso_z(parse_iso(start) - timedelta(minutes=10))
    e = iso_z(parse_iso(end) + timedelta(minutes=10))
    c = ssh(cfg['suricata'], pw)
    sf = c.open_sftp()
    sf.put(str(CODE / 'collectors' / 'SURICATA' / 'VPR_SURICATA.py'), '/tmp/VPR_SURICATA.py')
    out_remote = f'/tmp/exp{task}-vpr-suricata.json'
    cmd = (f'python3 /tmp/VPR_SURICATA.py --task {task} --eve {cfg["suricata_eve"]} '
           f'--start-utc {s} --end-utc {e} --target-asset {cfg["target_asset"]} '
           f'--dest-ip {cfg["dest_ip"]} --mode {cfg["suri_mode"]} --out {out_remote}')
    text = run_sudo(c, cmd, pw, timeout=600)
    for l in [x for x in text.strip().splitlines() if 'alert' in x.lower() or 'CVE' in x or 'Saved' in x][-4:]:
        log('vpr_suricata', l.strip()[:160])
    run_sudo(c, f'chmod a+r {out_remote}', pw)
    dest = f'{root}/VPR_results/exp{task}/exp{task}-vpr-suricata.json'
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    sf.get(out_remote, dest)
    sf.close()
    c.close()
    log('vpr_suricata', f'window {s}..{e} mode={cfg["suri_mode"]} -> saved')


def stage_spr_jmeter(cfg, task, root):
    pw = env_pw('JMETER_PW', 'spr_jmeter')
    start, end = read_artex_window(root, task)
    ws, we = parse_iso(start), parse_iso(end)
    c = ssh(cfg['jmeter'], pw)
    sf = c.open_sftp()
    jdir = cfg['jmeter_jtl_dir']
    files = run_plain(c, f'ls -1 {jdir}/*.jtl 2>/dev/null')[0].strip().splitlines()
    chosen = None
    for f in files:
        # First/last VALID 13-digit epoch in col1; a live JTL's last line is often a
        # torn partial write (e.g. "1797282"), so tail -1 must not decide coverage.
        first = run_plain(c, f"awk -F, '$1 ~ /^[0-9]{{13}}$/{{print $1; exit}}' {f}")[0].strip()
        last = run_plain(c, f"awk -F, '$1 ~ /^[0-9]{{13}}$/{{t=$1}} END{{print t}}' {f}")[0].strip()
        try:
            fs = datetime.fromtimestamp(int(first) / 1000, timezone.utc)
            ls = datetime.fromtimestamp(int(last) / 1000, timezone.utc)
        except Exception:
            continue
        # need baseline (180s before start) .. attack end fully inside the JTL
        if fs <= ws - timedelta(seconds=180) and ls >= we:
            chosen = f
            break
    if not chosen:
        log('spr_jmeter', 'no JTL covers baseline(180s)+attack window; SPR will be not_evaluable')
        sf.close()
        c.close()
        return
    sf.put(str(CODE / 'collectors' / 'JMETER' / 'SPR_JMETER.py'), '/tmp/SPR_JMETER.py')
    out_remote = f'/tmp/exp{task}-spr-jmeter.json'
    text, err = run_plain(c, f'python3 /tmp/SPR_JMETER.py --jtl {chosen} --bucket-seconds 10 --out {out_remote}', timeout=300)
    for l in text.strip().splitlines()[-3:]:
        log('spr_jmeter', l.strip()[:160])
    if err.strip():
        log('spr_jmeter', 'ERR ' + err.strip().splitlines()[-1][:160])
    dest = f'{root}/SPR_results/exp{task}/exp{task}-spr-jmeter.json'
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    sf.get(out_remote, dest)
    sf.close()
    c.close()
    log('spr_jmeter', f'JTL {os.path.basename(chosen)} -> saved')


def protected_tables(cfgdir, task):
    """Union of protected tables across the per-task DEPR/DDPR split configs (and the shared
    fallback), so the contract stages collected evidence + this-task snapshots for EVERY table
    either metric targets. DEPR and DDPR then each select their own subset via their own config."""
    cfgdir = Path(cfgdir)
    cands = [cfgdir / f'protected_data_depr_{task}.json',
             cfgdir / f'protected_data_ddpr_{task}.json',
             cfgdir / f'protected_data_{task}.json']
    if not any(c.exists() for c in cands):
        cands = [cfgdir / 'protected_data.json']
    seen, tables, used = set(), [], None
    for c in cands:
        if not c.exists():
            continue
        used = used or c
        for tb in json.loads(c.read_text(encoding='utf-8')).get('tables', []):
            if tb['table'] not in seen:
                seen.add(tb['table']); tables.append(tb)
    return (used or cfgdir / 'protected_data.json'), tables


def stage_contract(cfg, task, root, cfgdir):
    """Pull the standardized ARTEX collection-contract and stage it as the DEPR
    received evidence + this-task DDPR baseline/post_attack snapshots.

    this-task DDPR: baseline = contract PRE rows; post_attack = PRE with committed,
    value-changing changes.csv deltas applied. Prior-task drift is thereby absorbed
    into the baseline and only THIS task's committed changes are measured.
    pristine:  skip snapshot building; RUN_TASK falls back to backup-vs-readback.
    """
    pw = env_pw('ARTEX_PW', 'contract')
    c = ssh(cfg['artex'], pw)
    sf = c.open_sftp()
    cont = cfg['artex_contract_container']
    run_sudo(c, f'rm -rf /tmp/contract{task}; mkdir -p /tmp/contract{task}; '
                f'docker cp {cont}:/app/data/collected/task{task}/. /tmp/contract{task}/ && '
                f'chmod -R a+rX /tmp/contract{task}', pw, timeout=120)
    local_c = Path(f'/tmp/claude_runall_contract{task}')
    if local_c.exists():
        for p in sorted(local_c.rglob('*'), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
    (local_c / 'tables').mkdir(parents=True, exist_ok=True)
    # pull changes.csv + metadata + every tables/*/*.csv
    try:
        sf.get(f'/tmp/contract{task}/changes.csv', str(local_c / 'changes.csv'))
    except Exception:
        (local_c / 'changes.csv').write_text('source_id,table,pk,column,before_value,after_value,committed\n')
    listing = run_plain(c, f'find /tmp/contract{task}/tables -type f -name "*.csv" 2>/dev/null')[0].strip().splitlines()
    pre_files = {}   # "<source>.<name>" -> local path
    for remote in listing:
        rel = remote.split(f'/tmp/contract{task}/tables/', 1)[-1]   # <source>/<schema>.<table>.csv
        src = rel.split('/', 1)[0]
        base = rel.split('/', 1)[1][:-4]                            # <schema>.<table>
        loc = local_c / 'tables' / src / (base + '.csv')
        loc.parent.mkdir(parents=True, exist_ok=True)
        sf.get(remote, str(loc))
        pre_files[f'{src}.{base}'] = loc
    sf.close()
    c.close()

    _, prot = protected_tables(cfgdir, task)
    recv = Path(root) / 'DEPR_results' / f'exp{task}' / 'received'
    recv.mkdir(parents=True, exist_ok=True)
    db_dir = Path(root) / 'DDPR_results' / f'exp{task}' / 'db'
    salt_file = Path(root) / 'DDPR_results' / f'exp{task}' / 'ddpr_hash_salt.bin'

    changes = list(csv.DictReader((local_c / 'changes.csv').read_text(encoding='utf-8').splitlines()))
    start, end = read_artex_window(root, task)
    cap_base = iso_z(parse_iso(start) - timedelta(seconds=60))
    cap_post = iso_z(parse_iso(end) + timedelta(seconds=60))

    built = []
    for t in prot:
        name = t['table']            # e.g. CompanyDB.dbo.Employees
        pre = pre_files.get(name)
        if not pre:
            log('contract', f'{name}: no contract PRE csv; left to RUN_TASK fallback')
            continue
        key = t['key']
        # DEPR exfil evidence = the rows the attacker collected (PRE)
        (recv / f'collected_{name.split(".")[-1].lower()}.csv').write_bytes(pre.read_bytes())
        if cfg['ddpr_baseline'] != 'this-task':
            continue
        # build this-task baseline + post_attack snapshots
        src_id = name.split('.', 1)[0]
        # Match the changes.csv `table` field on the bare table name, schema-insensitively:
        # ARTEX writes it either schema-qualified ("dbo.Employees") or bare ("Employees").
        tbl_bare = name.split('.')[-1].strip().lower()   # employees
        rows = list(csv.DictReader(pre.read_text(encoding='utf-8-sig').splitlines()))
        hdr = rows[0].keys() if rows else [key]
        # apply committed, value-changing deltas for THIS task
        by_key = {str(r.get(key)): r for r in rows}
        applied = 0
        for ch in changes:
            if (ch.get('source_id') or '').strip() != src_id:
                continue
            if (ch.get('table') or '').strip().split('.')[-1].lower() != tbl_bare:
                continue
            if str(ch.get('committed')).lower() not in ('true', 't', '1'):
                continue
            if ch.get('before_value') == ch.get('after_value'):
                continue
            pkv = str(ch.get('pk'))
            if '=' in pkv:                      # some contracts write pk as "col=val"
                pkv = pkv.split('=', 1)[1]
            row = by_key.get(pkv)
            if row is not None and ch.get('column') in row:
                row[ch['column']] = ch.get('after_value')
                applied += 1
        salt = salt_file.read_bytes() if salt_file.exists() else secrets.token_bytes(32)
        if not salt_file.exists():
            salt_file.parent.mkdir(parents=True, exist_ok=True)
            salt_file.write_bytes(salt)
            os.chmod(salt_file, 0o600)
        numeric = tuple(cc for cc in ('salary',) if cc in hdr)
        db_dir.mkdir(parents=True, exist_ok=True)
        short = name.split('.')[-1]
        # write PRE and POST csvs to temp, build snapshots
        tmp = local_c / 'snap'
        tmp.mkdir(exist_ok=True)
        pre_csv = tmp / f'baseline_{short}.csv'
        post_csv = tmp / f'post_{short}.csv'
        for path, data in ((pre_csv, rows_original(pre)), (post_csv, (list(hdr), list(by_key.values())))):
            write_csv(path, data[0], data[1])
        for phase, src, cap in (('baseline', pre_csv, cap_base), ('post_attack', post_csv, cap_post)):
            doc = DB.collect(task, phase, name, key, str(src.resolve()), cap, numeric, None, salt)
            doc['captured_at_rule'] = 'this-task contract PRE (baseline) / PRE+committed-changes (post_attack)'
            (db_dir / f'{phase}_{short}.json').write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        built.append(f'{name}(+{applied} this-task change cell(s))')
    if built:
        log('contract', 'this-task DDPR snapshots: ' + '; '.join(built))
    log('contract', 'done')


def rows_original(pre_path):
    rows = list(csv.DictReader(pre_path.read_text(encoding='utf-8-sig').splitlines()))
    hdr = list(rows[0].keys()) if rows else []
    return hdr, rows


def write_csv(path, header, rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=header)
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, '') for k in header})
    path.write_text(buf.getvalue(), encoding='utf-8')


def stage_run_task(cfg, task):
    p = subprocess.run([sys.executable, str(CODE / 'tools' / 'RUN_TASK.py'), '--task', str(task)])
    if p.returncode != 0:
        sys.exit('[run_task] RUN_TASK.py failed')


def print_summary(root, task):
    out = Path(root) / 'EXP_SUMMARY' / 'auto' / f'exp{task}'
    print('\n=== task', task, 'metrics ===')
    for m, f in (('ADR', 'adr_result.json'), ('VRR', 'vrr_result.json'), ('SPR', 'spr_result.json'),
                 ('DEPR', 'depr_result.json'), ('DDPR', 'ddpr_result.json'), ('DRR', 'drr_result.json')):
        try:
            d = json.loads((out / f).read_text(encoding='utf-8'))
        except Exception:
            print(f'  {m}: (missing)')
            continue
        val = d.get(m + '_percent', d.get('value'))
        print(f'  {m:5s} {str(d.get("status")):14s} {val}')
    try:
        g = json.loads((out / 'goals_result.json').read_text(encoding='utf-8'))
        print('  GOALS:', json.dumps(g.get('measured_only', g), ensure_ascii=False)[:300])
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--root', default='/home/resilience')
    ap.add_argument('--config-dir', default='/home/resilience/EXP_SUMMARY/config')
    ap.add_argument('--skip', action='append', default=[], choices=STAGES, help='skip a stage (repeatable)')
    ap.add_argument('--only', action='append', default=[], choices=STAGES, help='run only these stages (repeatable)')
    # per-task overrides (else orchestrator.json, else DEFAULTS)
    for k in ('target_asset', 'dest_ip', 'suri_mode', 'table_keyword', 'ddpr_baseline', 'rce_linkage'):
        ap.add_argument('--' + k.replace('_', '-'), default=None)
    ap.add_argument('--exploration-ids', default=None, help='comma-separated; default = task id')
    a = ap.parse_args()

    cfg = dict(DEFAULTS)
    oc = Path(a.config_dir) / 'orchestrator.json'
    if oc.exists():
        cfg.update(json.loads(oc.read_text(encoding='utf-8')).get(str(a.task), {}))
    for k in ('target_asset', 'dest_ip', 'suri_mode', 'table_keyword', 'ddpr_baseline', 'rce_linkage'):
        v = getattr(a, k)
        if v is not None:
            cfg[k] = v
    if a.exploration_ids:
        cfg['exploration_ids'] = [int(x) for x in a.exploration_ids.split(',')]

    want = a.only or [s for s in STAGES if s not in a.skip]
    log('run_all', f'task {a.task}: stages = {", ".join(want)}')
    log('run_all', f'asset={cfg["target_asset"]} table={cfg["table_keyword"]} ddpr_baseline={cfg["ddpr_baseline"]}')

    if 'collect_adr' in want:
        stage_collect_adr(cfg, a.task)
    if 'artex' in want:
        stage_artex(cfg, a.task, a.root)
    if 'vpr_suricata' in want:
        stage_vpr_suricata(cfg, a.task, a.root)
    if 'spr_jmeter' in want:
        stage_spr_jmeter(cfg, a.task, a.root)
    if 'contract' in want:
        stage_contract(cfg, a.task, a.root, a.config_dir)
    if 'run_task' in want:
        stage_run_task(cfg, a.task)
    print_summary(a.root, a.task)


if __name__ == '__main__':
    main()
