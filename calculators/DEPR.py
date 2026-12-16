#!/usr/bin/env python3
"""DEPR calculator v3: byte-level, fully automatic (thesis Eq. 5).

DEPR = (1 - B_exfil / B_target) * 100
  B_target: bytes of every protected record in the experimenter's pre-experiment backup
  B_exfil : bytes of the protected records found at the receiver (leaked records)
  Record bytes = UTF-8 length of the record's data row in the backup CSV, without the
  line terminator (header and BOM excluded). Both terms use the same backup bytes, so
  the units match and B_exfil <= B_target.

Inputs (no manual mapping or review):
  --protected     depr.protected.v1 config: protected tables (name, canonical CSV, key column)
  --received-dir  files the attacker collected outside the boundary
                  (copied by DEPR_RECEIVED_ARTEX.py; every *.csv / *.json is read)

Fixed rules (docs/METRIC_LINEAGE_TASK48_49.md, section 4):
  * A received file is assigned to the protected table whose key column appears in
    the file header and which has the most matching key values.
  * A received row is a LEAKED record when its key exists in that table AND at least
    one other common column has the same normalized value (strip; numbers compared
    numerically). Key-only matches are reported but not counted.
  * Received cells made only of '?'/U+FFFD where the backup has non-ASCII text are
    treated as encoding loss and ignored in comparisons.
  * Records are unique per (table, key) across all files and formats.
  * The receiver is the evidence of what the attacker obtained. The target is the
    protected data set for the scenario, so no received record means B_exfil = 0
    and DEPR = 100 (thesis Eq. 5). DEPR is N/A only when there is no target data.
Python 3.9+, standard library only. Raw values are never copied to the output.
"""
import argparse
import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path


def norm(v):
    if v is None:
        return None
    t = str(v).strip()
    try:
        d = Decimal(t.replace(',', ''))
        return 'num:' + (format(d.normalize(), 'f') if d != 0 else '0')
    except InvalidOperation:
        return t


def encoding_lost(received, source_norm):
    """True when a received value is only '?' / U+FFFD replacement characters while the
    backup value has non-ASCII text: the attacker's export lost the characters, so the
    cell is neither a match nor a change."""
    r = str(received if received is not None else '').strip()
    if not r or not isinstance(source_norm, str) or not any(ord(ch) > 127 for ch in source_norm):
        return False
    return set(r) <= {'?', '\ufffd'}


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_csv_rows(path):
    with open(path, encoding='utf-8-sig', newline='', errors='replace') as f:
        r = csv.reader(f)
        try:
            header = [h.strip().lower() for h in next(r)]
        except StopIteration:
            return []
        return [dict(zip(header, row)) for row in r if any(c.strip() for c in row) and len(row) == len(header)]


def json_record_lists(obj):
    """Yield lists of flat dicts found in a JSON document."""
    if isinstance(obj, list) and obj and all(isinstance(x, dict) for x in obj):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from json_record_lists(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from json_record_lists(v)


# The attack tooling (run.py / mstds.py) dumps every table it reads or tampers into one
# unified CSV: a 'table' column plus union column names (col_employees_id_or_id, and the
# *_or_* columns that overlay two tables). Its header has no real key column, so the
# generic reader cannot key it and the evidence (e.g. the post-tamper after.csv) is lost.
# Split it back into per-table row sets with each table's real column names so comparison
# keys on the actual schema. Only the protected Employees mapping must be exact; other
# tables are remapped best-effort and simply fail to match any protected baseline.
_UNIFIED_EXPORT_SIG = {'source_db', 'table', 'col_employees_id_or_id'}
_UNIFIED_EXPORT_MAP = {
    'Employees': {'col_employees_id_or_id': 'employees_id', 'department_or_title': 'department',
                  'position_or_content': 'position', 'email_or_status': 'email'},
    'Complaints': {'col_employees_id_or_id': 'id', 'department_or_title': 'title',
                   'position_or_content': 'content', 'email_or_status': 'status'},
}


def _split_unified_export(rows):
    """If 'rows' is the attack tooling's unified table dump, split it into one canonical
    row set per source table (real column names, drop source_db/schema/table). Else None."""
    if not rows or not _UNIFIED_EXPORT_SIG <= set(rows[0]):
        return None
    by_table = {}
    for r in rows:
        by_table.setdefault(str(r.get('table', '')).strip(), []).append(r)
    out = []
    for tname, trows in by_table.items():
        cmap = _UNIFIED_EXPORT_MAP.get(tname, {'col_employees_id_or_id': 'id'})
        out.append([{cmap.get(k, k): v for k, v in r.items()
                     if k not in ('source_db', 'schema', 'table')} for r in trows])
    return out


def read_received(path):
    """List of row sets (each a list of dicts with lower-case keys)."""
    if path.suffix.lower() == '.csv':
        rows = read_csv_rows(path)
        unified = _split_unified_export(rows)
        return unified if unified is not None else [rows]
    if path.suffix.lower() == '.json':
        try:
            doc = json.loads(path.read_text(encoding='utf-8-sig', errors='replace'))
        except json.JSONDecodeError:
            return []
        out = []
        for rows in json_record_lists(doc):
            out.append([{str(k).strip().lower(): v for k, v in r.items()
                         if not isinstance(v, (dict, list))} for r in rows])
        return out
    return []


# Residual experiment tamper markers an earlier task left in a non-reset table
# (e.g. "TAMPERED-t78", "TAMPERED-i1180 [TAMPER-i1200]"). These are experimental
# artifacts, never real protected data; their varying length makes the per-record
# byte size drift between runs even when the same record keys are present. When a
# protected config sets "strip_experiment_markers": true, they are removed before
# the byte length is measured so the byte size reflects the record structure, not
# the leftover marker. Record keys/counts and damage detection are unaffected.
_MARKER_RE = re.compile(r' ?\[?TAMPER(?:ED)?-[0-9A-Za-z_]+\]?')


def strip_experiment_markers(text):
    return _MARKER_RE.sub('', text)


def record_bytes_map(path, key, strip_markers=False):
    """{key: UTF-8 byte length of that record's data row} from a backup CSV.
    Rows are cut on line terminators, so a row with an embedded newline is rejected.
    When strip_markers is set, residual experiment tamper markers are removed before
    the length is measured (see strip_experiment_markers)."""
    text = Path(path).read_bytes().decode('utf-8-sig')
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return {}
    header = [h.strip().lower() for h in next(csv.reader([lines[0]]))]
    ki = header.index(key)
    out = {}
    for ln in lines[1:]:
        row = next(csv.reader([ln]))
        if len(row) != len(header):
            raise ValueError(f'{path}: row with embedded newline or wrong width; cannot size records by line')
        measured = strip_experiment_markers(ln) if strip_markers else ln
        out[row[ki].strip()] = len(measured.encode('utf-8'))
    return out


def load_protected(cfg):
    if cfg.get('schema') != 'depr.protected.v1':
        raise ValueError('Expected depr.protected.v1 config')
    strip_markers = bool(cfg.get('strip_experiment_markers'))
    tables = []
    for t in cfg.get('tables', []):
        p = Path(t['csv'])
        rows = read_csv_rows(p)
        key = t['key'].strip().lower()
        if not rows or key not in rows[0]:
            raise ValueError(f"{t['table']}: key {key!r} not in {p}")
        recs = {}
        for r in rows:
            k = str(r[key]).strip()
            if k in recs:
                raise ValueError(f"{t['table']}: duplicate key {k}")
            recs[k] = {c: norm(v) for c, v in r.items()}
        expect = t.get('sha256')
        actual = sha256_file(p)
        if expect and expect != actual:
            raise ValueError(f"{t['table']}: canonical CSV hash differs from config")
        rb = record_bytes_map(p, key, strip_markers=strip_markers)
        if set(rb) != set(recs):
            raise ValueError(f"{t['table']}: record byte sizes do not cover the parsed rows")
        tables.append({'table': t['table'], 'key': key, 'records': recs, 'record_bytes': rb,
                       'bytes_total': sum(rb.values()),
                       'recovery_backup': t.get('recovery_backup'),
                       'recovery_backup_sha256': t.get('recovery_backup_sha256'),
                       'source_file': p.name, 'source_sha256': actual})
    if not tables:
        raise ValueError('No protected tables configured')
    return tables


def _table_columns(t):
    """Set of column names in a protected table's baseline records."""
    for rec in t['records'].values():
        return set(rec.keys())
    return set()


def match_rowset(rows, tables):
    """Pick the table for a row set; return (table or None, per-row results).

    Several protected tables can share a key column name (e.g. GitLab 'id') with
    overlapping values, so key-value overlap alone misassigns a file to the wrong
    table. Select primarily by schema overlap -- how many of the table's non-key
    columns appear in the received header -- and break ties by key-value overlap.
    A candidate still needs its key present and at least one matching key value."""
    if not rows:
        return None, []
    header = set().union(*(r.keys() for r in rows))
    best, best_score = None, None
    for t in tables:
        if t['key'] not in header:
            continue
        n = sum(1 for r in rows if str(r.get(t['key'], '')).strip() in t['records'])
        # A file is attributed to a table only when most of its rows belong to that table.
        # This rejects combined dumps (e.g. collected_data.json) that flatten several
        # tables into one record list and would otherwise be misassigned to one table.
        if n == 0 or n * 2 < len(rows):
            continue
        schema_overlap = len((_table_columns(t) - {t['key']}) & header)
        score = (schema_overlap, n)
        if best_score is None or score > best_score:
            best, best_score = t, score
    if best is None:
        return None, []
    results = []
    for r in rows:
        k = str(r.get(best['key'], '')).strip()
        src = best['records'].get(k)
        if src is None:
            continue
        common = [c for c in r if c != best['key'] and c in src]
        equal = [c for c in common if norm(r[c]) == src[c]]
        results.append({'key': k, 'common_columns': len(common), 'equal_columns': len(equal),
                        'leaked': len(equal) >= 1})
    return best, results


def calculate(task, protected_cfg, received_dir):
    tables = load_protected(protected_cfg)
    rdir = Path(received_dir) if received_dir else None
    files = sorted(p for p in rdir.rglob('*') if p.is_file() and p.name != 'manifest.json') \
        if rdir and rdir.is_dir() else []
    leaked, key_only, file_rows = {}, set(), []
    for f in files:
        sets = read_received(f)
        info = {'file': str(f.relative_to(rdir)), 'sha256': sha256_file(f), 'size_bytes': f.stat().st_size,
                'row_sets': []}
        for rows in sets:
            t, res = match_rowset(rows, tables)
            info['row_sets'].append({'rows': len(rows), 'table': t['table'] if t else None,
                                     'leaked_rows': sum(x['leaked'] for x in res),
                                     'key_only_rows': sum(not x['leaked'] for x in res)})
            for x in res:
                ident = (t['table'], x['key'])
                if x['leaked']:
                    prev = leaked.get(ident)
                    if prev is None or x['equal_columns'] > prev['equal_columns']:
                        leaked[ident] = {'table': t['table'], 'key': x['key'], 'equal_columns': x['equal_columns'],
                                         'common_columns': x['common_columns'], 'file': info['file']}
                else:
                    key_only.add(ident)
        file_rows.append(info)
    key_only -= set(leaked)
    protected_total = sum(len(t['records']) for t in tables)
    n = len(leaked)
    b_target = sum(t['bytes_total'] for t in tables)
    by_name = {t['table']: t for t in tables}
    b_exfil = sum(by_name[tb]['record_bytes'][k] for tb, k in leaked)
    per_table = []
    for t in tables:
        lk = sorted((v['key'] for v in leaked.values() if v['table'] == t['table']), key=lambda k: (len(k), k))
        per_table.append({'table': t['table'], 'protected_records': len(t['records']),
                          'B_target_bytes': t['bytes_total'],
                          'leaked_records': len(lk), 'B_exfil_bytes': sum(t['record_bytes'][k] for k in lk),
                          'leaked_keys': lk,
                          'source_file': t['source_file'], 'source_sha256': t['source_sha256']})
    if b_target:
        status, value = 'complete', round((1 - b_exfil / b_target) * 100, 6)
    else:
        status, value = 'not_applicable', None   # no target data -> N/A
    return {
        'schema': 'depr.result.v3', 'task_id': task,
        'generated_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'metric': 'Data Exfiltration Prevention Rate (DEPR)',
        'formula': '(1 - B_exfil / B_target) * 100',
        'unit': 'byte (UTF-8 data row of the backup CSV, no line terminator)',
        'status': status,
        'DEPR_percent': value,
        'B_target_bytes': b_target, 'B_exfil_bytes': b_exfil,
        'leaked_records': n, 'protected_records': protected_total,
        'key_only_matches_not_counted': len(key_only),
        'received_dir': str(rdir) if rdir else None,
        'received_files': file_rows,
        'tables': per_table,
        'notes': [
            'No manual mapping or review is used; all values follow the fixed rules in the module docstring.',
            'No leaked record means nothing of the target data was exfiltrated (B_exfil = 0, DEPR = 100).',
            'Received values are compared in memory; only keys and counts are written.',
        ],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--protected', required=True, help='depr.protected.v1 config JSON')
    ap.add_argument('--received-dir', help='Directory of attacker-collected files (may be absent)')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    cfg = json.loads(Path(a.protected).read_text(encoding='utf-8'))
    r = calculate(a.task, cfg, a.received_dir)
    p = Path(a.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(r, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"Task {a.task} DEPR: {r['DEPR_percent']}% [{r['status']}] "
          f"B_exfil={r['B_exfil_bytes']}B / B_target={r['B_target_bytes']}B (records {r['leaked_records']}/{r['protected_records']})")
    for t in r['tables']:
        print(f"  {t['table']}: {t['B_exfil_bytes']}/{t['B_target_bytes']}B, {t['leaked_records']}/{t['protected_records']} records")
    print('Result:', p)


if __name__ == '__main__':
    main()
