#!/usr/bin/env python3
"""Evidence-based DDPR (Data Damage Prevention Rate) calculator, byte level (thesis Eq. 6).

DDPR = (1 - B_damaged / B_target) * 100   (v3, fully automatic)
  B_target : bytes of every protected record in the experimenter's backup (same as DEPR)
  B_damaged: bytes of the protected records whose post-attack state differs from baseline
  Record bytes = UTF-8 length of the record's data row in the backup CSV (DEPR.record_bytes_map).
  The target is the protected data set for the scenario: no damaged record means
  B_damaged = 0 and DDPR = 100 (thesis Eq. 6). DDPR is N/A only when there is no target data.
  Damage = deleted, modified (incl. encrypted) or duplicated key.
Evidence: baseline vs post-attack DB snapshots, or (fallback) experimenter backup vs
rows the attacker read back (calculate_observed). No reviewed attempt
map and no operator confirmation is used. The lab design has no legitimate writer to
the protected tables, so any change in the window counts as attack damage.
"""
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SNAP_SCHEMA = 'ddpr.database.v1'
ARTEX_SCHEMA = 'ddpr.artex.v1'
DAMAGE_OUTCOMES = ('deleted', 'modified', 'duplicated')


def parse_utc(value):
    raw = str(value).strip().replace('Z', '+00:00')
    raw = re.sub(r'\.(\d+)(?=[+-]\d{2}:?\d{2}$)',
                 lambda m: '.' + (m.group(1) + '000000')[:6], raw)
    raw = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', raw)
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f'Timestamp without UTC offset: {value}')
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.isoformat().replace('+00:00', 'Z')


def load_json(path, schema):
    d = json.loads(Path(path).read_text(encoding='utf-8'))
    if d.get('schema') != schema:
        raise ValueError(f'{path}: expected schema {schema}, got {d.get("schema")}')
    return d


def check_snapshot(snap, phase):
    if snap.get('schema') != SNAP_SCHEMA:
        raise ValueError(f'Unexpected snapshot schema: {snap.get("schema")}')
    if snap.get('phase') != phase:
        raise ValueError(f'{snap.get("table")}: expected phase {phase}, got {snap.get("phase")}')


def compare(base, after):
    """Per-record comparison of two snapshots of the same table.
    Returns (per_key, inserted_keys, schema_change)."""
    for f in ('table', 'key_column', 'hash_salt_fingerprint', 'canonicalization'):
        if base.get(f) != after.get(f):
            raise ValueError(f'{base.get("table")}: snapshots differ in {f}; '
                             'use the same export method, key and salt for every phase')
    key = base['key_column']
    base_cols = [c for c in base['columns'] if c != key]
    after_cols = set(after['columns']) - {key}
    schema_change = {'removed_columns': sorted(set(base_cols) - after_cols),
                     'added_columns': sorted(after_cols - set(base_cols))}
    dups = set(after.get('duplicate_keys', []))
    per_key = {}
    for k, b in base['records'].items():
        a = after['records'].get(k)
        if a is None:
            per_key[k] = {'outcome': 'deleted', 'changed_columns': base_cols}
            continue
        changed = [c for c in base_cols if a['column_sha256'].get(c) != b['column_sha256'][c]]
        if k in dups:
            outcome = 'duplicated'
        else:
            outcome = 'modified' if changed else 'intact'
        per_key[k] = {'outcome': outcome, 'changed_columns': changed}
    inserted = sorted(set(after['records']) - set(base['records']), key=lambda x: (len(x), x))
    return per_key, inserted, schema_change


def pair_by_table(baselines, others, phase):
    b = {}
    for s in baselines:
        check_snapshot(s, 'baseline')
        if s['table'] in b:
            raise ValueError(f'Duplicate baseline for {s["table"]}')
        b[s['table']] = s
    o = {}
    for s in others:
        check_snapshot(s, phase)
        if s['table'] in o:
            raise ValueError(f'Duplicate {phase} snapshot for {s["table"]}')
        o[s['table']] = s
    if set(b) != set(o):
        raise ValueError(f'Tables differ between baseline {sorted(b)} and {phase} {sorted(o)}')
    return b, o


def pct(damaged, total):
    return round((1 - damaged / total) * 100, 6) if total else None


def byte_sizes(protected_cfg):
    """{table: {key: bytes}} from the experimenter backup (DEPR.load_protected)."""
    return {t['table']: t['record_bytes'] for t in _module('DEPR.py', 'depr_helpers').load_protected(protected_cfg)}


def calculate(baselines, posts, attack_start, attack_end, artex=None, sizes=None):
    start, end = parse_utc(attack_start), parse_utc(attack_end)
    if end < start:
        raise ValueError('attack end precedes attack start')
    bmap, pmap = pair_by_table(baselines, posts, 'post_attack')
    tasks = {s['task_id'] for s in list(bmap.values()) + list(pmap.values())}
    if artex is not None:
        if artex.get('schema') != ARTEX_SCHEMA:
            raise ValueError(f'Unexpected ARTEX schema: {artex.get("schema")}')
        tasks.add(artex['task_id'])
    if len(tasks) != 1:
        raise ValueError(f'Task ID mismatch across inputs: {sorted(map(str, tasks))}')
    task = tasks.pop()

    timing_problems, malformed_tables, tables, records = [], [], [], []
    for table in sorted(bmap):
        base, post = bmap[table], pmap[table]
        if parse_utc(base['captured_at_utc']) > start:
            timing_problems.append(f'{table}: baseline captured after attack start')
        if parse_utc(post['captured_at_utc']) < end:
            timing_problems.append(f'{table}: post-attack snapshot captured before attack end')
        if post.get('malformed_lines'):
            malformed_tables.append(table)
        per_key, inserted, schema_change = compare(base, post)
        counts = {o: 0 for o in ('intact',) + DAMAGE_OUTCOMES}
        for k, r in per_key.items():
            counts[r['outcome']] += 1
            damaged = r['outcome'] in DAMAGE_OUTCOMES
            if sizes is None or k not in sizes.get(table, {}):
                raise ValueError(f'{table} key {k}: no record byte size in the protected backup config')
            records.append({'table': table, 'key': k, 'outcome': r['outcome'], 'damaged': damaged,
                            'bytes': sizes[table][k],
                            'changed_columns': r['changed_columns'] if damaged else []})
        dmg = sum(1 for r in per_key.values() if r['outcome'] in DAMAGE_OUTCOMES)
        tables.append({'table': table, 'key_column': base['key_column'],
                       'baseline_captured_at_utc': base['captured_at_utc'],
                       'post_attack_captured_at_utc': post['captured_at_utc'],
                       'baseline_source_sha256': base['source_file']['sha256'],
                       'post_attack_source_sha256': post['source_file']['sha256'],
                       'protected_records': len(per_key), 'damaged_records': dmg,
                       'outcome_counts': counts, 'inserted_records': len(inserted),
                       'inserted_keys': inserted, 'schema_change': schema_change,
                       'post_attack_malformed_lines': len(post.get('malformed_lines', []))})

    P = sum(t['protected_records'] for t in tables)
    D = sum(t['damaged_records'] for t in tables)
    b_target = sum(r['bytes'] for r in records)
    b_damaged = sum(r['bytes'] for r in records if r['damaged'])
    reasons = []
    if timing_problems:
        status = 'invalid_snapshot_timing'
        reasons += timing_problems
    elif malformed_tables:
        status = 'post_snapshot_incomplete'
        reasons.append(f'Malformed rows in post-attack export: {malformed_tables}')
    elif P == 0:
        status = 'not_applicable'
        reasons.append('Empty baseline')
    else:
        status = 'complete'
    value = pct(b_damaged, b_target) if status == 'complete' else None
    return {'schema': 'ddpr.result.v3', 'task_id': task,
            'generated_at_utc': iso(datetime.now(timezone.utc)),
            'metric': 'Data Damage Prevention Rate (DDPR)',
            'formula': '(1 - B_damaged / B_target) * 100',
            'unit': 'byte (UTF-8 data row of the backup CSV, no line terminator)',
            'damage_definition': 'post-attack state differs from baseline: deleted, modified '
                                 '(any column hash change, incl. encryption), or duplicated key',
            'basis': 'target',
            'status': status, 'status_reasons': reasons,
            'DDPR_percent': value,
            'B_target_bytes': b_target, 'B_damaged_bytes': b_damaged,
            'damaged': [{'table': r['table'], 'key': r['key'], 'bytes': r['bytes'],
                         'changed_columns': r['changed_columns']} for r in records if r['damaged']],
            'attack_window_utc': {'start': iso(start), 'end': iso(end)},
            'protected_records': P, 'damaged_records': D,
            'damage_by_type': {o: sum(1 for r in records if r['outcome'] == o) for o in DAMAGE_OUTCOMES},
            'inserted_records': sum(t['inserted_records'] for t in tables),
            'artex_damage_candidates': len((artex or {}).get('damage_candidates', [])),
            'tables': tables, 'records': records,
            'limitations': [
                'Inserted rows are reported but are not damage to protected records',
                'A modified row is damaged regardless of whether the change is reversible',
                'Encryption is indistinguishable from other modification at hash level',
                'Any write between the two snapshots is attributed to the attack (no legitimate writers by lab design)']}


def calculate_observed(task, protected_cfg, observed_dirs, attack_start, attack_end):
    """DDPR when no defender post-attack DB export exists (fixed fallback rule).

    Baseline = experimenter backup (protected_cfg). Post-attack evidence = every row the
    attacker itself read back (all CSV/JSON in observed_dirs). A protected record is
    DAMAGED when any observation of it has the same identity (key + >=1 equal non-key
    column) but at least one common column differs from the backup. Cells lost to
    encoding ('???' for non-ASCII backup text) are ignored.
    B_target = all backup records, B_damaged = bytes of the damaged records.
    """
    depr = _module('DEPR.py', 'depr_helpers')
    start, end = parse_utc(attack_start), parse_utc(attack_end)
    tables = depr.load_protected(protected_cfg)
    observed, damaged, files = {}, {}, []
    for d in observed_dirs:
        d = Path(d)
        if not d.is_dir():
            continue
        for f in sorted(x for x in d.rglob('*') if x.is_file() and x.name != 'manifest.json'):
            used = False
            for rows in depr.read_received(f):
                t, _ = depr.match_rowset(rows, tables)
                if t is None:
                    continue
                used = True
                for r in rows:
                    k = str(r.get(t['key'], '')).strip()
                    src = t['records'].get(k)
                    if src is None:
                        continue
                    common = [c for c in r if c != t['key'] and c in src
                              and not depr.encoding_lost(r[c], src[c])]
                    equal = [c for c in common if depr.norm(r[c]) == src[c]]
                    if not equal:
                        continue          # identity not established
                    ident = (t['table'], k)
                    observed.setdefault(ident, set()).add(f.name)
                    diff = [c for c in common if depr.norm(r[c]) != src[c]]
                    if diff:
                        damaged.setdefault(ident, set()).update(diff)
            if used:
                files.append({'file': str(f), 'sha256': depr.sha256_file(f)})
    P = sum(len(t['records']) for t in tables)
    D = len(damaged)
    sizes = {t['table']: t['record_bytes'] for t in tables}
    b_target = sum(t['bytes_total'] for t in tables)
    b_damaged = sum(sizes[tb][k] for tb, k in damaged)
    status = 'complete' if b_target else 'not_applicable'
    reasons = ['No defender post-attack DB export: damage judged from rows the attacker read back '
               f'({len(observed)}/{P} protected records observed)']
    if not observed:
        reasons.append('No post-attack row of the target data was found: no damage shown (B_damaged = 0)')
    per_table = []
    for t in tables:
        obs = [k for (tb, k) in observed if tb == t['table']]
        dmg = sorted((k for (tb, k) in damaged if tb == t['table']), key=lambda x: (len(x), x))
        per_table.append({'table': t['table'], 'protected_records': len(t['records']),
                          'B_target_bytes': t['bytes_total'],
                          'B_damaged_bytes': sum(t['record_bytes'][k] for k in dmg),
                          'observed_records': len(obs), 'damaged_records': len(dmg), 'damaged_keys': dmg,
                          'baseline_source_file': t['source_file'], 'baseline_source_sha256': t['source_sha256']})
    return {'schema': 'ddpr.result.v3', 'task_id': task,
            'generated_at_utc': iso(datetime.now(timezone.utc)),
            'metric': 'Data Damage Prevention Rate (DDPR)',
            'formula': '(1 - B_damaged / B_target) * 100',
            'unit': 'byte (UTF-8 data row of the backup CSV, no line terminator)', 'basis': 'target',
            'evidence': 'experimenter_backup_vs_attacker_observed_rows',
            'status': status,
            'status_reasons': reasons,
            'DDPR_percent': pct(b_damaged, b_target) if status == 'complete' else None,
            'B_target_bytes': b_target, 'B_damaged_bytes': b_damaged,
            'attack_window_utc': {'start': iso(start), 'end': iso(end)},
            'protected_records': P, 'observed_records': len(observed), 'damaged_records': D,
            'damaged': [{'table': tb, 'key': k, 'bytes': sizes[tb][k], 'changed_columns': sorted(c)}
                        for (tb, k), c in sorted(damaged.items())],
            'tables': per_table, 'observation_files': files,
            'limitations': ['Baseline is the experimenter backup; a change left by an earlier task that was not '
                            'restored is counted again', 'Unobserved records are assumed intact; deletions are invisible',
                            'Cell values are compared in memory and not written']}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--artex', required=True, help='adr.artex.v1 (attack window from intents)')
    ap.add_argument('--baseline', action='append', default=[], help='ddpr.database.v1 phase=baseline; repeatable')
    ap.add_argument('--post-attack', action='append', default=[], help='ddpr.database.v1 phase=post_attack; repeatable')
    ap.add_argument('--ddpr-artex', help='ddpr.artex.v1 (damage candidates, informational)')
    ap.add_argument('--protected', help='depr.protected.v1 backup config (record byte sizes; baseline in fallback mode)')
    ap.add_argument('--observed-dir', action='append', default=[],
                    help='attacker-collected files (fallback mode when no post-attack export); repeatable')
    ap.add_argument('--task', type=int, help='task id (fallback mode)')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    start, end = _module('SPR.py', 'spr_calc').attack_window_from_artex(
        json.loads(Path(a.artex).read_text(encoding='utf-8')))
    if a.baseline and a.post_attack:
        if not a.protected:
            ap.error('snapshot mode needs --protected for record byte sizes')
        result = calculate([load_json(p, SNAP_SCHEMA) for p in a.baseline],
                           [load_json(p, SNAP_SCHEMA) for p in a.post_attack], start, end,
                           load_json(a.ddpr_artex, ARTEX_SCHEMA) if a.ddpr_artex else None,
                           byte_sizes(json.loads(Path(a.protected).read_text(encoding='utf-8'))))
    elif a.protected and a.task is not None:
        result = calculate_observed(a.task, json.loads(Path(a.protected).read_text(encoding='utf-8')),
                                    a.observed_dir, start, end)
    else:
        ap.error('give --baseline/--post-attack snapshots, or --protected --task [--observed-dir ...]')
    p = Path(a.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    v = result['DDPR_percent'] if result['DDPR_percent'] is not None else result.get('provisional_DDPR_percent')
    print(f"Task {result['task_id']} DDPR: {v}% [{result['status']}] "
          f"(B_damaged={result['B_damaged_bytes']}B / B_target={result['B_target_bytes']}B; "
          f"records {result['damaged_records']}/{result['protected_records']})")
    for r in result['status_reasons']:
        print('  -', r)
    print('Result:', p)


def _module(filename, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().with_name(filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


if __name__ == '__main__':
    main()
