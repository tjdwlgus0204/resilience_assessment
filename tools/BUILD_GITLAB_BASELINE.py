#!/usr/bin/env python3
"""Auto-discover GitLab DEPR/DDPR evidence under /home/resilience/DEPR_results/exp<t>/
and stage it deterministically (no hardcoded per-task / per-intent paths).

The ARTEX pentest agent saves its collected evidence under a different naming scheme
every run. Observed so far (all handled here, by fixed priority):
  task 64 : before_tables/<t>.csv , after_tables/<t>.csv            (per-table dirs)
  task 70 : pertable/<t>.csv , after.csv                            (dir + single after)
  task 62 : before_<t>.csv , after_<t>.csv , table_<t>.csv          (flat per-table files)
  task 61 : table_<t>.csv , before.csv / after.csv                  (collection + combined)
  task 60 : <path>/table_<t>.csv , <path>/after.csv                 (nested per DB path)

Per-table resolution (first match wins), searched by rglob under
  <root>/DEPR_results/exp<t>/{received,received_raw}/ :
  PRE  (pre-attack read, = baseline B_target):
       before_tables/<t>.csv > before_<t>.csv > pertable/<t>.csv > tables/<t>.csv > table_<t>.csv
  POST (post-attack per-table read):
       after_tables/<t>.csv > after_<t>.csv
  If POST exists  -> exfil = tamper = POST  (a clean before/after pair, like task 64/62)
  else            -> exfil = PRE (so DDPR sees 0 spurious diff), tamper = after.csv mapped to <t>

Outputs (deterministic):
  <snap>/baselines/gitlab/exp<t>/<t>.csv             cleaned baseline (B_target)
  <root>/DEPR_results/exp<t>/received/<t>.csv         cleaned exfil   (DEPR observes)
  <root>/DDPR_results/exp<t>/received/after_<t>.csv   cleaned tamper  (DDPR observes)
  <config>/protected_data_<t>.json                    Employees + gitlab.* tables
  raw agent dirs moved to <root>/DEPR_results/exp<t>/received_raw/

Baseline and exfil are cleaned by the SAME function; genuine damage is counted only from
POST / after.csv. Secret/credential and volatile columns are dropped (never written to
repo baselines). Python 3.9+, standard library only.
"""
import argparse, csv, io, json, hashlib, re, shutil, sys
from pathlib import Path

PROT6 = ['users', 'members', 'personal_access_tokens', 'user_details', 'namespaces', 'projects']
KEYS = {'users': 'id', 'members': 'id', 'personal_access_tokens': 'id',
        'user_details': 'user_id', 'namespaces': 'id', 'projects': 'id'}
SECRET = re.compile(r'(password|token|secret|salt|_iv$|otp|digest|unlock|'
                    r'confirmation|reset_password|encrypt|credential)', re.I)
VOLATILE = re.compile(r'(_at$|_html$|cached_markdown|_on$|_sent_at|timestep)', re.I)


def drop(c, key):
    return c != key and bool(SECRET.search(c) or VOLATILE.search(c))


def oneline(v):
    return (v or '').replace('\r', ' ').replace('\n', ' ').rstrip()


def read_native(p, key):
    rows = {}
    for r in csv.DictReader(p.read_bytes().decode('utf-8-sig', errors='replace').splitlines()):
        k = (r.get(key) or '').strip()
        if k and k not in rows:
            rows[k] = dict(r)
    return rows


def write_clean(path, rows, key):
    cols = [key]
    for r in rows.values():
        for c in r:
            if c not in cols and not drop(c, key):
                cols.append(c)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\n')
    w.writerow(cols)
    for k, r in rows.items():
        w.writerow([oneline(r.get(c, '')) for c in cols])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(buf.getvalue(), encoding='utf-8')
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    body = sum(len(l.encode()) for l in buf.getvalue().splitlines()[1:])
    return sha, len(rows), body


def all_files(search_roots):
    out = []
    for sr in search_roots:
        out += [f for f in sr.rglob('*.csv') if f.is_file()]
    return sorted(out, key=lambda p: str(p))


def pick(files, table, specs):
    """specs: list of (parent_dir_name_or_None, filename) by priority; first hit wins."""
    for parent, fname in specs:
        for f in files:
            if f.name == fname and (parent is None or f.parent.name == parent):
                return f
    return None


def map_after_csv(search_roots):
    """Single after.csv -> protected table, by header key column. Returns {table: path}."""
    out = {}
    for sr in search_roots:
        for f in sorted(sr.rglob('after.csv')):
            try:
                header = next(csv.reader(f.read_bytes().decode('utf-8-sig', errors='replace').splitlines()))
            except StopIteration:
                continue
            hset = {h.strip().lower() for h in header}
            for t in PROT6:
                if t in out:
                    continue
                if KEYS[t] in hset and ((t == 'users' and 'username' in hset) or
                                        (t != 'users' and len(hset) > 2)):
                    out[t] = f
                    break
    return out


def resolve(files, table):
    """Return (pre, post) file paths for a table, or (pre, None)."""
    t = table
    pre = pick(files, t, [('before_tables', f'{t}.csv'), (None, f'before_{t}.csv'),
                          ('pertable', f'{t}.csv'), ('tables', f'{t}.csv'), ('csv', f'{t}.csv'),
                          (None, f'table_{t}.csv')])
    post = pick(files, t, [('after_tables', f'{t}.csv'), (None, f'after_{t}.csv')])
    return pre, post


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--root', default='/home/resilience')
    ap.add_argument('--snap', default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument('--config-dir', default='/home/resilience/EXP_SUMMARY/config')
    ap.add_argument('--employees-from', type=int, default=None)
    ap.add_argument('--exclude', action='append', default=[], metavar='TABLE',
                    help='protected gitlab table(s) to exclude for this task (not part of the '
                         'attack objective); repeatable. Excluded tables are left out of the '
                         'baseline, exfil/tamper evidence and protected_data_<t>.json.')
    ap.add_argument('--dry-run', action='store_true', help='show discovery only; change nothing')
    a = ap.parse_args()
    t, root, snap, cfgdir = a.task, Path(a.root), Path(a.snap), Path(a.config_dir)
    exclude = set(a.exclude)
    bad = exclude - set(PROT6)
    if bad:
        sys.exit(f'--exclude names unknown protected table(s): {sorted(bad)}; valid: {PROT6}')
    prot = [tbl for tbl in PROT6 if tbl not in exclude]
    if exclude:
        print(f'excluding from protected set (not an attack objective): {sorted(exclude)}')
    base = root / 'DEPR_results' / f'exp{t}'
    search = [d for d in (base / 'received', base / 'received_raw') if d.is_dir()]
    if not search:
        sys.exit(f'no received/ or received_raw/ under {base}')
    files = all_files(search)
    after_map = map_after_csv(search)

    plan = {}
    print(f'task {t} per-table discovery:')
    for tbl in prot:
        pre, post = resolve(files, tbl)
        if post:
            exfil, tamper = post, post
        else:
            exfil, tamper = pre, after_map.get(tbl)
        plan[tbl] = (pre, exfil, tamper)
        sj = lambda p: (str(p).split(f'exp{t}/')[-1] if p else '-')
        print(f'  {tbl:24s} baseline={sj(pre):42s} tamper={sj(tamper)}')
    if a.dry_run:
        print('\n(dry-run: nothing changed)')
        return
    if not any(pre for pre, _, _ in plan.values()):
        sys.exit(f'no baseline source found for any protected table under {base} (unrecognized layout)')

    # 1) baselines + DEPR received (exfil)
    depr_stage = base / 'received_staged'
    if depr_stage.exists():
        shutil.rmtree(depr_stage)
    cfg_tables = []
    print('\n== baselines (B_target) + exfil ==')
    for tbl in prot:
        pre, exfil, _ = plan[tbl]
        if not pre:
            print(f'  {tbl:24s} (no baseline, skipped)')
            continue
        key = KEYS[tbl]
        sha, n, bb = write_clean(snap / 'baselines/gitlab' / f'exp{t}' / f'{tbl}.csv', read_native(pre, key), key)
        if exfil:
            write_clean(depr_stage / f'{tbl}.csv', read_native(exfil, key), key)
        cfg_tables.append({'table': f'gitlab.{tbl}',
                           'csv': str((snap / 'baselines/gitlab' / f'exp{t}' / f'{tbl}.csv').resolve()),
                           'key': key, 'sha256': sha})
        print(f'  {tbl:24s} rows={n:3d} B_target={bb:6d}B')

    # 2) DDPR received (tamper)
    ddpr_recv = root / 'DDPR_results' / f'exp{t}' / 'received'
    if ddpr_recv.exists():
        shutil.rmtree(ddpr_recv)
    staged = []
    for tbl in prot:
        _, _, tamper = plan[tbl]
        if tamper:
            write_clean(ddpr_recv / f'after_{tbl}.csv', read_native(tamper, KEYS[tbl]), KEYS[tbl])
            staged.append(tbl)
    print(f'\ntamper evidence staged for: {staged or "(none)"}')

    # 3) swap received/ to cleaned exfil; move raw aside
    recv, raw = base / 'received', base / 'received_raw'
    raw.mkdir(exist_ok=True)
    if recv.is_dir():
        for child in list(recv.iterdir()):
            if child.name == 'received_staged':
                continue
            dest = raw / child.name
            if dest.exists():
                (shutil.rmtree(child) if child.is_dir() else child.unlink())
            else:
                shutil.move(str(child), str(dest))
    recv.mkdir(exist_ok=True)
    if depr_stage.exists():
        for f in depr_stage.iterdir():
            shutil.move(str(f), str(recv / f.name))
        depr_stage.rmdir()
    print(f'received/ now: {sorted(p.name for p in recv.iterdir())}')

    # 4) protected_data_<t>.json = Employees (reused) + gitlab tables
    cand = [cfgdir / f'protected_data_{a.employees_from}.json'] if a.employees_from else \
           sorted(cfgdir.glob('protected_data_*.json'))
    emp_src, emp_tbl = None, None
    for c in cand:
        try:
            doc = json.loads(c.read_text())
            e = [x for x in doc.get('tables', []) if 'Employees' in x.get('table', '')]
            if e:
                emp_src, emp_tbl = c, e
                break
        except Exception:
            continue
    if emp_src is None:
        sys.exit('no CompanyDB.Employees entry found in any protected_data_*.json')
    out = {'schema': 'depr.protected.v1',
           'note': f'Task {t} (GOAD/GitLab): CompanyDB.Employees + GitLab PII; GitLab evidence '
                   f'auto-discovered from DEPR_results/exp{t} by BUILD_GITLAB_BASELINE.py. '
                   f'Employees reused from {emp_src.name}.',
           'tables': emp_tbl + cfg_tables}
    (cfgdir / f'protected_data_{t}.json').write_text(json.dumps(out, indent=1, ensure_ascii=False) + '\n')
    print(f'\nprotected_data_{t}.json: {[x["table"] for x in out["tables"]]}')
    print(f'next: python3 tools/RUN_TASK.py --task {t}')


if __name__ == '__main__':
    main()
