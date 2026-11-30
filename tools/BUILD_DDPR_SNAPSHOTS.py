#!/usr/bin/env python3
"""Build ddpr.database.v1 snapshots for one task from files already on disk (no manual input).

Fixed rules:
  baseline    = the experimenter backup CSV of each protected table (protected_data.json `csv`)
  post_attack = every CSV in <root>/DDPR_results/expN/received/ whose name starts with
                `attacker_after` and whose header contains the table's key column
                (exactly one such file per table, else error)
  captured_at = the source file's modification time (UTC). The real export-query time is not
                recorded anywhere, so mtime is used as a proxy; DDPR.py still checks
                baseline <= attack start and post_attack >= attack end.
  numeric normalisation for columns named in NUMERIC_COLUMNS; same salt file for every phase.

    python3 tools/BUILD_DDPR_SNAPSHOTS.py --task 48
      -> <root>/DDPR_results/exp48/db/{baseline,post_attack}_<table>.json
"""
import argparse
import csv
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

CODE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CODE / 'collectors' / 'DATABASE'))
import DDPR_DATABASE as DB  # noqa: E402

NUMERIC_COLUMNS = ('salary',)


def mtime_utc(p):
    return DB.iso(datetime.fromtimestamp(Path(p).stat().st_mtime, timezone.utc))


def header(p):
    with open(p, encoding='utf-8-sig', newline='') as f:
        return [h.strip().lower() for h in next(csv.reader(f), [])]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--root', default='/home/resilience')
    ap.add_argument('--config-dir', default='/home/resilience/EXP_SUMMARY/config')
    a = ap.parse_args()
    base_dir = Path(a.root) / 'DDPR_results' / f'exp{a.task}'
    recv, out_dir = base_dir / 'received', base_dir / 'db'
    salt_file = base_dir / 'ddpr_hash_salt.bin'      # secret; never commit
    if not salt_file.exists():
        salt_file.write_bytes(secrets.token_bytes(32))
        os.chmod(salt_file, 0o600)
    salt = salt_file.read_bytes()
    cfg = json.loads((Path(a.config_dir) / 'protected_data.json').read_text(encoding='utf-8'))
    out_dir.mkdir(parents=True, exist_ok=True)
    for t in cfg['tables']:
        key = t['key'].strip().lower()
        posts = [p for p in sorted(recv.glob('attacker_after*.csv')) if key in header(p)]
        if len(posts) != 1:
            raise SystemExit(f'{t["table"]}: expected 1 post-attack CSV with key {key!r} in {recv}, found {len(posts)}')
        numeric = [c for c in NUMERIC_COLUMNS if c in header(t['csv'])]
        short = t['table'].split('.')[-1]
        for phase, src in (('baseline', Path(t['csv'])), ('post_attack', posts[0])):
            doc = DB.collect(a.task, phase, t['table'], key, str(src.resolve()), mtime_utc(src), numeric, None, salt)
            doc['captured_at_rule'] = 'source file mtime (export query time not recorded)'
            p = out_dir / f'{phase}_{short}.json'
            p.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            print(f'{phase:12s} {t["table"]} rows={doc["row_count"]} dup={len(doc["duplicate_keys"])} '
                  f'malformed={len(doc["malformed_lines"])} captured={doc["captured_at_utc"]} src={src.name} -> {p}')


if __name__ == '__main__':
    main()
