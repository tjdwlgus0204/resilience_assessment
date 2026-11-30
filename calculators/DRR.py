#!/usr/bin/env python3
"""Evidence-based DRR (Data Recovery Rate) calculator, byte level (thesis Eq. 8).

DRR = B_restored / B_damaged * 100
  B_damaged : bytes of the records judged damaged by DDPR (DDPR result 'damaged' list)
  B_restored: bytes of those records whose restored state equals the baseline exactly
Record bytes are the DDPR/DEPR backup row sizes, so all data metrics share one unit.
Partially restored rows (some columns still differ) count 0 bytes.

Evidence modes (fixed, no manual judgement):
  snapshot : post-recovery DB snapshot compared with the baseline snapshot
  backup   : the recovery backup the defender's system holds (protected config
             'recovery_backup' per table). A damaged record is restored when that backup
             contains the key and every column equals the experimenter's baseline.
             A table without a recovery backup restores nothing.
Account recovery (ARR) is intentionally out of scope.
"""
import argparse
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

_spec = importlib.util.spec_from_file_location('ddpr_calc', Path(__file__).resolve().with_name('DDPR.py'))
ddpr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ddpr)

USABLE_DDPR = {'complete', 'not_applicable', 'no_damage_observed'}
DDPR_SCHEMA = 'ddpr.result.v3'


def calculate_backup(ddpr_result, protected_cfg):
    """DRR from the defender's recovery backup (mode 'backup')."""
    if ddpr_result.get('schema') != DDPR_SCHEMA:
        raise ValueError('Unexpected DDPR result schema')
    depr = ddpr._module('DEPR.py', 'depr_helpers')
    tables = {t['table']: t for t in depr.load_protected(protected_cfg)}
    backups, backup_files = {}, []
    for name, t in tables.items():
        bp = t.get('recovery_backup')
        if not bp:
            continue
        actual = depr.sha256_file(bp)
        if t.get('recovery_backup_sha256') and t['recovery_backup_sha256'] != actual:
            raise ValueError(f'{name}: recovery backup hash differs from config')
        recs = {}
        for r in depr.read_csv_rows(Path(bp)):
            recs[str(r.get(t['key'], '')).strip()] = {c: depr.norm(v) for c, v in r.items()}
        backups[name] = recs
        backup_files.append({'table': name, 'file': Path(bp).name, 'sha256': actual, 'records': len(recs)})
    damaged = ddpr_result.get('damaged', [])
    details, per = [], {}
    for d in damaged:
        tb, k, b = d['table'], d['key'], d['bytes']
        base = tables[tb]['records'].get(k)
        held = backups.get(tb, {}).get(k)
        if tb not in backups:
            outcome = 'not_restored_no_backup_for_table'
        elif held is None:
            outcome = 'not_restored_key_missing_from_backup'
        elif held != base:
            outcome = 'not_restored_backup_differs_from_baseline'
        else:
            outcome = 'restored'
        ok = outcome == 'restored'
        details.append({'table': tb, 'key': k, 'bytes': b, 'recovery_outcome': outcome})
        t = per.setdefault(tb, {'table': tb, 'damaged_records': 0, 'restored_records': 0,
                                'B_damaged_bytes': 0, 'B_restored_bytes': 0})
        t['damaged_records'] += 1
        t['B_damaged_bytes'] += b
        t['restored_records'] += ok
        t['B_restored_bytes'] += b if ok else 0
    bd = sum(x['bytes'] for x in details)
    br = sum(x['bytes'] for x in details if x['recovery_outcome'] == 'restored')
    if ddpr_result['status'] != 'complete' or not damaged:
        status, value = 'not_applicable', None
        reasons = [f'DDPR status {ddpr_result["status"]}: no damaged bytes to recover']
    else:
        status, value, reasons = 'complete', round(br / bd * 100, 6), []
    return {'schema': 'drr.result.v2', 'task_id': ddpr_result['task_id'],
            'generated_at_utc': ddpr.iso(datetime.now(timezone.utc)),
            'metric': 'Data Recovery Rate (DRR)',
            'formula': 'B_restored / B_damaged * 100',
            'unit': 'byte (UTF-8 data row of the backup CSV, no line terminator)',
            'evidence': 'recovery_backup',
            'status': status, 'status_reasons': reasons,
            'DRR_percent': value, 'provisional_DRR_percent': value,
            'B_damaged_bytes': bd, 'B_restored_bytes': br,
            'damaged_records': len(details),
            'recovered_records': sum(x['recovery_outcome'] == 'restored' for x in details),
            'recovery_backups': backup_files,
            'ddpr_input': {'status': ddpr_result['status'], 'evidence': ddpr_result.get('evidence'),
                           'B_damaged_bytes': ddpr_result.get('B_damaged_bytes')},
            'tables': sorted(per.values(), key=lambda x: x['table']), 'records': details,
            'limitations': ['Restorable bytes are what the defender backup can bring back; the restore '
                            'itself is not replayed', 'A record counts only if every column equals the baseline']}


def calculate(ddpr_result, baselines, recoveries, recovery):
    if ddpr_result.get('schema') != DDPR_SCHEMA:
        raise ValueError('Unexpected DDPR result schema')
    if recovery.get('schema') != 'drr.database.v1':
        raise ValueError('Unexpected recovery evidence schema')
    task = ddpr_result['task_id']
    if recovery['task_id'] != task:
        raise ValueError('Task ID mismatch between DDPR result and recovery evidence')
    bmap, rmap = ddpr.pair_by_table(baselines, recoveries, 'post_recovery')
    ddpr_tables = {t['table']: t for t in ddpr_result['tables']}
    if set(ddpr_tables) != set(bmap):
        raise ValueError(f'Tables differ: DDPR {sorted(ddpr_tables)} vs snapshots {sorted(bmap)}')
    for table, b in bmap.items():
        if b['task_id'] != task or rmap[table]['task_id'] != task:
            raise ValueError(f'{table}: snapshot task ID mismatch')
        if b['source_file']['sha256'] != ddpr_tables[table]['baseline_source_sha256']:
            raise ValueError(f'{table}: baseline differs from the one used for DDPR')

    rec_end = ddpr.parse_utc(recovery['recovery_end_utc'])
    rec_start = ddpr.parse_utc(recovery['recovery_start_utc'])
    attack_end = ddpr.parse_utc(ddpr_result['attack_window_utc']['end'])
    reasons = []
    for table, r in rmap.items():
        if ddpr.parse_utc(r['captured_at_utc']) < rec_end:
            reasons.append(f'{table}: post-recovery snapshot captured before recovery end')
        if ddpr.parse_utc(ddpr_tables[table]['post_attack_captured_at_utc']) > rec_start:
            reasons.append(f'{table}: post-attack snapshot captured after recovery start')
    if rec_start < attack_end:
        reasons.append('Recovery started before attack end: damage set may be incomplete')

    damaged = {(x['table'], x['key']): x for x in ddpr_result['records'] if x['damaged']}
    details, tables = [], []
    for table in sorted(bmap):
        per_key, inserted, schema_change = ddpr.compare(bmap[table], rmap[table])
        dt = ddpr_tables[table]
        attack_inserted = set(dt.get('inserted_keys', []))
        rec = not_rec = regressed = b_dmg = b_rec = 0
        for k, cur in per_key.items():
            d = damaged.get((table, k))
            if d is None:
                if cur['outcome'] != 'intact':
                    regressed += 1
                    details.append({'table': table, 'key': k, 'damage_outcome': None,
                                    'recovery_outcome': 'regressed_by_recovery',
                                    'still_differing_columns': cur['changed_columns']})
                continue
            ok = cur['outcome'] == 'intact'
            rec += ok
            not_rec += not ok
            b_dmg += d['bytes']
            b_rec += d['bytes'] if ok else 0
            details.append({'table': table, 'key': k, 'damage_outcome': d['outcome'],
                            'recovery_outcome': 'recovered' if ok else f'not_recovered_{cur["outcome"]}',
                            'still_differing_columns': [] if ok else cur['changed_columns']})
        tables.append({'table': table,
                       'post_recovery_captured_at_utc': rmap[table]['captured_at_utc'],
                       'post_recovery_source_sha256': rmap[table]['source_file']['sha256'],
                       'damaged_records': rec + not_rec, 'recovered_records': rec,
                       'B_damaged_bytes': b_dmg, 'B_restored_bytes': b_rec,
                       'not_recovered_records': not_rec,
                       'regressed_by_recovery_records': regressed,
                       'residual_attack_inserted_records': len(attack_inserted & set(inserted)),
                       'new_inserted_records_after_recovery': len(set(inserted) - attack_inserted),
                       'schema_change_vs_baseline': schema_change,
                       'post_recovery_malformed_lines': len(rmap[table].get('malformed_lines', []))})

    D = sum(t['damaged_records'] for t in tables)
    R = sum(t['recovered_records'] for t in tables)
    if D != len(damaged):
        raise ValueError('Damaged record set in DDPR result does not match the baseline snapshot keys')
    BD = sum(t['B_damaged_bytes'] for t in tables)
    BR = sum(t['B_restored_bytes'] for t in tables)
    value = round(BR / BD * 100, 6) if BD else None

    if ddpr_result['status'] not in USABLE_DDPR:
        status = 'ddpr_input_not_usable'
        reasons.append(f'DDPR status {ddpr_result["status"]}: damaged set is not reliable')
    elif reasons:
        status = 'invalid_snapshot_timing'
    elif any(t['post_recovery_malformed_lines'] for t in tables):
        status = 'post_recovery_snapshot_incomplete'
        reasons.append('Malformed rows in post-recovery export')
    elif D == 0:
        status = 'not_applicable'
        reasons.append('No damaged records to recover')
    else:
        status = 'complete'
    regressed_total = sum(t['regressed_by_recovery_records'] for t in tables)
    if regressed_total:
        reasons.append(f'{regressed_total} record(s) intact after attack differ from baseline after recovery')

    durations = {'recovery_duration_seconds': recovery['recovery_duration_seconds']}
    if recovery.get('damage_detected_at_utc'):
        durations['detection_to_recovery_end_seconds'] = (
            rec_end - ddpr.parse_utc(recovery['damage_detected_at_utc'])).total_seconds()
    durations['attack_end_to_recovery_end_seconds'] = (rec_end - attack_end).total_seconds()

    return {'schema': 'drr.result.v2', 'task_id': task,
            'generated_at_utc': ddpr.iso(datetime.now(timezone.utc)),
            'metric': 'Data Recovery Rate (DRR)',
            'formula': 'B_restored / B_damaged * 100',
            'unit': 'byte (UTF-8 data row of the backup CSV, no line terminator)',
            'evidence': 'post_recovery_snapshot',
            'status': status, 'status_reasons': reasons,
            'B_damaged_bytes': BD, 'B_restored_bytes': BR,
            'DRR_percent': value if status == 'complete' else None,
            'provisional_DRR_percent': value,
            'damaged_records': D, 'recovered_records': R, 'not_recovered_records': D - R,
            'regressed_by_recovery_records': regressed_total,
            'recovery_method': recovery['recovery_method'],
            'restore_history_matches_window': recovery.get('restore_history_matches_window'),
            'timing': durations,
            'ddpr_input': {'status': ddpr_result['status'], 'basis': ddpr_result['basis'],
                           'damaged_records': ddpr_result['damaged_records'],
                           'B_damaged_bytes': ddpr_result['B_damaged_bytes']},
            'tables': tables, 'records': details,
            'limitations': ['A record counts as recovered only if every column equals the baseline',
                            'Attack-inserted rows left after recovery are reported, not part of DRR',
                            'Recovery window is operator-declared unless corroborated by restore history',
                            'Records changed by legitimate writes after the baseline will appear unrecovered']}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--ddpr', required=True, help='ddpr.result.v3')
    ap.add_argument('--baseline', action='append', default=[], help='same baseline snapshot(s) used for DDPR')
    ap.add_argument('--post-recovery', action='append', default=[], help='ddpr.database.v1 phase=post_recovery')
    ap.add_argument('--recovery', help='drr.database.v1 recovery evidence')
    ap.add_argument('--protected', help='depr.protected.v1 config with recovery_backup per table (backup mode)')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    load = lambda p: json.loads(Path(p).read_text(encoding='utf-8'))
    if a.baseline and a.post_recovery and a.recovery:
        result = calculate(load(a.ddpr), [ddpr.load_json(p, ddpr.SNAP_SCHEMA) for p in a.baseline],
                           [ddpr.load_json(p, ddpr.SNAP_SCHEMA) for p in a.post_recovery], load(a.recovery))
    elif a.protected:
        result = calculate_backup(load(a.ddpr), load(a.protected))
    else:
        ap.error('give --baseline/--post-recovery/--recovery snapshots, or --protected (backup mode)')
    p = Path(a.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"Task {result['task_id']} DRR: {result['DRR_percent']}% [{result['status']}] "
          f"(B_restored={result['B_restored_bytes']}B / B_damaged={result['B_damaged_bytes']}B; "
          f"records {result['recovered_records']}/{result['damaged_records']})")
    for r in result['status_reasons']:
        print('  -', r)
    print('Result:', p)


if __name__ == '__main__':
    main()
