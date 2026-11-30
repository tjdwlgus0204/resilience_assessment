#!/usr/bin/env python3
"""Record-level integrity snapshot of a protected (synthetic) DB table for DDPR/DRR.

Input is a CSV export of ONE table taken at a declared phase
(baseline / post_attack / post_recovery). Read-only: the DB is never touched.
Raw cell values are NOT exported - only primary keys and per-column hashes.
Use the same export method, column set and --hash-salt-file for every phase.
"""
import argparse
import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

SCHEMA = 'ddpr.database.v1'
PHASES = ('baseline', 'post_attack', 'post_recovery')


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


def file_sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def canon_value(value, numeric, null_token):
    if value is None:
        return None
    v = value.strip()
    if null_token is not None and v == null_token:
        return None
    if numeric and v != '':
        try:
            d = Decimal(v.replace(',', ''))
        except InvalidOperation:
            return v  # keep as text; a non-numeric value in a numeric column is itself a change
        d = d.normalize()
        return format(d, 'f') if d != 0 else '0'
    return v


def cell_hash(salt, column, value):
    h = hashlib.sha256()
    h.update(salt)
    h.update(b'\x00' + column.encode('utf-8') + b'\x00')
    h.update(b'\x01' if value is None else b'\x02' + value.encode('utf-8'))
    return h.hexdigest()


def collect(task, phase, table, key, csv_path, captured_at, numeric_cols=(),
            null_token=None, salt=b''):
    if phase not in PHASES:
        raise ValueError(f'phase must be one of {PHASES}')
    p = Path(csv_path)
    if not p.is_absolute() or not p.is_file():
        raise ValueError('CSV must exist and have an absolute path')
    key = key.strip().lower()
    numeric = {c.strip().lower() for c in numeric_cols}
    with p.open('r', encoding='utf-8-sig', newline='') as f:
        reader = csv.reader(f)
        try:
            header = [h.strip().lower() for h in next(reader)]
        except StopIteration:
            raise ValueError('CSV is empty (no header). Export the header even if the table has 0 rows')
        if len(set(header)) != len(header) or '' in header:
            raise ValueError('CSV header has empty or duplicate column names')
        if key not in header:
            raise ValueError(f'Key column {key!r} not in CSV header {header}')
        unknown_numeric = numeric - set(header)
        if unknown_numeric and phase == 'baseline':
            raise ValueError(f'--normalize-numeric columns not in header: {sorted(unknown_numeric)}')
        # After an attack a column may have been dropped: keep the same canonicalization
        # declaration so snapshots stay comparable, and record what is missing.
        rows, duplicates, malformed = {}, set(), []
        for line_no, raw in enumerate(reader, start=2):
            if not raw or all(not c.strip() for c in raw):
                continue
            if len(raw) != len(header):
                malformed.append(line_no)
                continue
            vals = {c: canon_value(v, c in numeric, null_token) for c, v in zip(header, raw)}
            k = vals[key]
            if k is None or k == '':
                malformed.append(line_no)
                continue
            col_h = {c: cell_hash(salt, c, vals[c]) for c in header if c != key}
            row_h = hashlib.sha256(json.dumps(sorted(col_h.items())).encode()).hexdigest()
            if k in rows:
                duplicates.add(k)
                continue
            rows[k] = {'row_sha256': row_h, 'column_sha256': col_h}
    if phase == 'baseline' and (duplicates or malformed):
        raise ValueError(f'Baseline must be clean: duplicate keys={sorted(duplicates)}, '
                         f'malformed lines={malformed}')
    return {'schema': SCHEMA, 'task_id': task, 'phase': phase,
            'generated_at_utc': iso(datetime.now(timezone.utc)),
            'captured_at_utc': iso(parse_utc(captured_at)),
            'table': table, 'key_column': key, 'columns': header,
            'row_count': len(rows),
            'duplicate_keys': sorted(duplicates), 'malformed_lines': malformed,
            'missing_declared_columns': sorted(unknown_numeric),
            'source_file': {'name': p.name, 'size_bytes': p.stat().st_size,
                            'sha256': file_sha256(p)},
            'canonicalization': {'encoding': 'utf-8-sig', 'header': 'strip+lower',
                                 'value': 'strip', 'numeric_columns': sorted(numeric),
                                 'null_token': null_token},
            'hash_salted': bool(salt),
            'hash_salt_fingerprint': hashlib.sha256(b'fp:' + salt).hexdigest()[:16] if salt else None,
            'records': dict(sorted(rows.items(), key=lambda kv: (len(kv[0]), kv[0]))),
            'note': 'Raw cell values are not exported; compare snapshots only with identical canonicalization and salt'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--phase', choices=PHASES, required=True)
    ap.add_argument('--table', required=True, help='Logical table name, e.g. CompanyDB.dbo.Employees')
    ap.add_argument('--key', required=True, help='Primary key column in the CSV header')
    ap.add_argument('--csv', required=True, help='Absolute path to the CSV export of the table')
    ap.add_argument('--captured-at-utc', required=True,
                    help='When the export query ran (UTC, e.g. 2026-11-20T01:00:00Z), NOT when this script runs')
    ap.add_argument('--normalize-numeric', action='append', default=[],
                    help='Column whose numeric text is normalized (55000000.00 == 55000000); repeatable')
    ap.add_argument('--null-token', help='Literal cell text meaning SQL NULL (e.g. NULL for sqlcmd exports)')
    ap.add_argument('--hash-salt-file', help='Secret salt file; use the SAME file for every phase')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    salt = Path(a.hash_salt_file).read_bytes() if a.hash_salt_file else b''
    doc = collect(a.task, a.phase, a.table, a.key, a.csv, a.captured_at_utc,
                  a.normalize_numeric, a.null_token, salt)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    warn = '' if salt else ' [WARN: unsalted hashes - low-entropy values (e.g. salary) are guessable]'
    print(f"DATABASE {doc['phase']}: {doc['table']} rows={doc['row_count']} "
          f"dup={len(doc['duplicate_keys'])} malformed={len(doc['malformed_lines'])} -> {out}{warn}")


if __name__ == '__main__':
    main()
