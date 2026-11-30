#!/usr/bin/env python3
"""Recovery-execution evidence for DRR (read-only, metadata only).

Records WHEN and HOW recovery ran (operator-declared window + optional backup file hash
and SQL Server msdb restore history export). The post-recovery DATA state itself is
captured separately with DDPR_DATABASE.py --phase post_recovery.
"""
import argparse
import csv
import hashlib
import json
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path

METHODS = ('full_backup_restore', 'point_in_time_restore', 'transaction_log_undo',
           'table_level_restore', 'manual_reentry', 'other')


def parse_utc(value):
    raw = str(value).strip().replace('Z', '+00:00')
    raw = re.sub(r'\.(\d+)(?=[+-]\d{2}:?\d{2}$)',
                 lambda m: '.' + (m.group(1) + '000000')[:6], raw)
    raw = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', raw)
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f'Timestamp without UTC offset: {value}')
    return dt.astimezone(timezone.utc)


def parse_local(value, offset_hours):
    """msdb datetimes are server-local and naive, e.g. '2026-11-20 01:23:45.1230000'."""
    raw = re.sub(r'\.(\d+)$', lambda m: '.' + (m.group(1) + '000000')[:6], str(value).strip())
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc)
    return (dt - timedelta(hours=offset_hours)).replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat().replace('+00:00', 'Z') if dt else None


def file_sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read_restore_history(path, offset_hours, database=None):
    p = Path(path)
    if not p.is_absolute() or not p.is_file():
        raise ValueError('Restore history CSV must exist and have an absolute path')
    events = []
    with p.open('r', encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        fields = {h.strip().lower(): h for h in (reader.fieldnames or [])}
        if 'restore_date' not in fields:
            raise ValueError('Restore history CSV needs a restore_date column (msdb.dbo.restorehistory)')
        for row in reader:
            r = {k.strip().lower(): (v or '').strip() for k, v in row.items() if k}
            if database and r.get('destination_database_name') and \
                    r['destination_database_name'].lower() != database.lower():
                continue
            ev = {'restore_date_utc': iso(parse_local(r['restore_date'], offset_hours)),
                  'destination_database_name': r.get('destination_database_name'),
                  'restore_type': r.get('restore_type')}
            for k in ('backup_start_date', 'backup_finish_date'):
                if r.get(k):
                    ev[k + '_utc'] = iso(parse_local(r[k], offset_hours))
            events.append(ev)
    return {'file': {'name': p.name, 'size_bytes': p.stat().st_size, 'sha256': file_sha256(p)},
            'sql_server_utc_offset_hours': offset_hours, 'events': events}


def collect(task, method, start, end, detected=None, backup_file=None, backup_taken_at=None,
            restore_history=None, offset_hours=0, database=None, note=None):
    if method not in METHODS:
        raise ValueError(f'method must be one of {METHODS}')
    s, e = parse_utc(start), parse_utc(end)
    if e < s:
        raise ValueError('recovery end precedes recovery start')
    d = parse_utc(detected) if detected else None
    if d and d > s:
        raise ValueError('damage detection time is after recovery start')
    backup = None
    if backup_file:
        bp = Path(backup_file)
        if not bp.is_absolute() or not bp.is_file():
            raise ValueError('Backup file must exist and have an absolute path')
        backup = {'name': bp.name, 'size_bytes': bp.stat().st_size, 'sha256': file_sha256(bp),
                  'taken_at_utc': iso(parse_utc(backup_taken_at)) if backup_taken_at else None}
    hist = read_restore_history(restore_history, offset_hours, database) if restore_history else None
    consistent = None
    if hist is not None:
        tol = timedelta(minutes=5)
        consistent = any(s - tol <= parse_utc(ev['restore_date_utc']) <= e + tol for ev in hist['events'])
    return {'schema': 'drr.database.v1', 'task_id': task,
            'generated_at_utc': iso(datetime.now(timezone.utc)),
            'recovery_method': method,
            'damage_detected_at_utc': iso(d),
            'recovery_start_utc': iso(s), 'recovery_end_utc': iso(e),
            'recovery_duration_seconds': (e - s).total_seconds(),
            'backup': backup,
            'restore_history': hist,
            'restore_history_matches_window': consistent,
            'operator_note': note,
            'note': 'Recovery window is operator-declared; restore history (if given) is corroborating evidence'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--method', choices=METHODS, required=True)
    ap.add_argument('--recovery-start-utc', required=True)
    ap.add_argument('--recovery-end-utc', required=True)
    ap.add_argument('--damage-detected-utc')
    ap.add_argument('--backup-file', help='Absolute path of the backup used (.bak etc.); hashed only')
    ap.add_argument('--backup-taken-at-utc')
    ap.add_argument('--restore-history', help='CSV export of msdb.dbo.restorehistory (+backupset)')
    ap.add_argument('--sql-server-utc-offset-hours', type=float, default=0,
                    help='SQL Server local time offset, e.g. 9 for KST. msdb dates are local time')
    ap.add_argument('--database', help='Only keep restore events for this destination DB (e.g. CompanyDB)')
    ap.add_argument('--note', help='Short free-text description of the procedure (no credentials)')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    doc = collect(a.task, a.method, a.recovery_start_utc, a.recovery_end_utc, a.damage_detected_utc,
                  a.backup_file, a.backup_taken_at_utc, a.restore_history,
                  a.sql_server_utc_offset_hours, a.database, a.note)
    p = Path(a.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    hist = doc['restore_history']
    print(f"RECOVERY: {doc['recovery_method']} {doc['recovery_start_utc']} -> {doc['recovery_end_utc']} "
          f"({doc['recovery_duration_seconds']}s), restore events="
          f"{len(hist['events']) if hist else 'n/a'}, match={doc['restore_history_matches_window']} -> {p}")


if __name__ == '__main__':
    main()
