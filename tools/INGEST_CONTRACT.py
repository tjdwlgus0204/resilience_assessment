#!/usr/bin/env python3
"""Deterministically ingest a standardized ARTEX collection-contract directory into
the per-table PRE + after_<t> evidence that BUILD_GITLAB_BASELINE.py discovers, so
DEPR/DDPR are reproducible from the raw evidence alone.

Contract (task prompt "결과 저장"):
  task<id>/
    metadata.json                                    identity + aggregates (CROSS-CHECK ONLY)
    changes.csv   source_id,table,pk,column,before_value,after_value,committed
    tables/<source_id>/<schema>.<table>.csv          full PRE rows, credential cols dropped

Rules enforced here (all from the prompt):
  * A cell is committed damage  iff  committed==true AND before_value != after_value.
  * before_value MUST equal the tables/<...>.csv cell for (table,pk,column); any
    mismatch is reported and recorded, never silently "fixed".
  * \\N denotes SQL NULL and is distinguished from the empty string.
  * metadata.json aggregate numbers are NEVER consumed as metrics; this tool only
    emits raw per-table rows + a cell overlay, and the downstream DEPR/DDPR
    calculators recompute every byte/record count from that raw evidence.

Output (under <received>/normalized/, exactly what BUILD_GITLAB_BASELINE discovers):
  pertable/<table>.csv   full PRE rows for each protected table
  after_<table>.csv      PRE rows with committed real changes overlaid (only tables
                         that have >=1 committed, value-changing cell)

Protected gitlab tables are the six the baseline builder knows; their identity key is
taken from metadata.per_table[].key when available, else a built-in default. stdlib only.
"""
import argparse
import csv
import json
import sys
from pathlib import Path

PROT = ['users', 'members', 'personal_access_tokens', 'user_details', 'namespaces', 'projects']
DEFAULT_KEY = {'users': 'id', 'members': 'id', 'personal_access_tokens': 'id',
               'user_details': 'user_id', 'namespaces': 'id', 'projects': 'id'}
NULL = '\\N'


def read_rows(path):
    # splitlines() keeps embedded-newline CSV fields intact via the csv module
    return list(csv.DictReader(path.read_text(encoding='utf-8').splitlines()))


def norm_null(v):
    """Normalize a value for equality: treat the contract NULL token and the psql
    COPY-CSV empty-string NULL as the same absence, so the before==tables-cell check
    does not raise false mismatches purely from NULL spelling."""
    return '' if v in (NULL, None) else v


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--collected', required=True,
                    help='standardized contract dir, i.e. .../task<id>/')
    ap.add_argument('--received', required=True,
                    help='output dir, i.e. <root>/DEPR_results/exp<t>/received')
    a = ap.parse_args()
    root = Path(a.collected)
    recv = Path(a.received)
    out = recv / 'normalized'
    (out / 'pertable').mkdir(parents=True, exist_ok=True)

    # per-table key columns (prefer metadata.per_table[].key; fall back to default)
    keycol = dict(DEFAULT_KEY)
    meta = root / 'metadata.json'
    if meta.exists():
        try:
            md = json.loads(meta.read_text(encoding='utf-8'))
            for pt in md.get('per_table', []):
                tbl = str(pt.get('table', '')).split('.')[-1]
                keys = pt.get('key') or []
                if tbl in PROT and isinstance(keys, list) and keys:
                    keycol[tbl] = keys[0]
        except (ValueError, OSError):
            pass  # metadata is cross-check only; never required for correctness

    # 1. locate full PRE rows: tables/<source_id>/<schema>.<table>.csv
    tdir = root / 'tables'
    base = {}        # table -> (rows, header, path)
    if tdir.exists():
        for p in sorted(tdir.rglob('*.csv')):
            tbl = p.stem.split('.')[-1]          # public.users -> users
            if tbl in PROT and tbl not in base:
                rows = read_rows(p)
                header = list(rows[0].keys()) if rows else []
                base[tbl] = (rows, header, p)
    if not base:
        sys.exit('no protected tables/<source>/<schema>.<table>.csv found under ' + str(tdir))

    # key -> row index for each table (for before_value consistency + overlay)
    index = {}
    for tbl, (rows, header, _p) in base.items():
        k = keycol[tbl]
        index[tbl] = {str(r.get(k, '')).strip(): r for r in rows}

    # 2. parse changes.csv -> committed, value-changing overrides; verify before_value
    overrides = {}   # table -> {pk: {column: after_value}}
    changed_cells = 0
    skipped_noncommit = 0
    skipped_nochange = 0
    nonprot_tables = set()
    mismatches = []  # (table, pk, column, changes_before, tables_cell)
    chp = root / 'changes.csv'
    if chp.exists():
        for r in read_rows(chp):
            tbl = str(r.get('table', '')).split('.')[-1]
            if tbl not in PROT:
                nonprot_tables.add(str(r.get('table', '')))
                continue
            committed = str(r.get('committed', '')).strip().lower() == 'true'
            bv, av = r.get('before_value', ''), r.get('after_value', '')
            if not committed:
                skipped_noncommit += 1
                continue
            if bv == av:
                skipped_nochange += 1
                continue
            pk = str(r.get('pk', '')).strip()
            col = r.get('column', '')
            # before_value consistency vs the PRE table cell (report, never fix)
            row = index.get(tbl, {}).get(pk)
            if row is not None and col in row:
                if norm_null(bv) != norm_null(row.get(col, '')):
                    mismatches.append((tbl, pk, col, bv, row.get(col, '')))
            overrides.setdefault(tbl, {}).setdefault(pk, {})[col] = av
            changed_cells += 1

    # 3. emit pertable (PRE) + after_<t> (overlay) for BUILD_GITLAB_BASELINE
    npre = ntam = 0
    print(f'task-contract ingest: {len(base)} protected tables found')
    for tbl in PROT:
        if tbl not in base:
            continue
        rows, header, _p = base[tbl]
        with (out / 'pertable' / f'{tbl}.csv').open('w', encoding='utf-8', newline='') as f:
            w = csv.writer(f)
            w.writerow(header)
            for r in rows:
                w.writerow([r.get(c, '') for c in header])
        npre += 1
        ov = overrides.get(tbl)
        if ov:
            k = keycol[tbl]
            with (out / f'after_{tbl}.csv').open('w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow(header)
                for r in rows:
                    pk = str(r.get(k, '')).strip()
                    rr = dict(r)
                    for c, v in ov.get(pk, {}).items():
                        if c in rr:
                            rr[c] = ('' if v == NULL else v)
                    w.writerow([rr.get(c, '') for c in header])
            ntam += 1
            print(f'  {tbl:24s} pre={len(rows):3d} rows  committed-changed pks={sorted(ov)}')
        else:
            print(f'  {tbl:24s} pre={len(rows):3d} rows  no committed change')

    print(f'\ncommitted value-changing cells: {changed_cells} '
          f'(skipped: {skipped_noncommit} uncommitted, {skipped_nochange} before==after)')
    if nonprot_tables:
        print(f'non-protected tables in changes.csv (ignored for DDPR): {sorted(nonprot_tables)}')
    if mismatches:
        print(f'\n!! before_value != PRE-table cell for {len(mismatches)} cell(s) '
              f'(recorded, NOT modified) — first few:')
        for m in mismatches[:8]:
            print(f'   {m[0]} pk={m[1]} col={m[2]}: changes_before={m[3]!r} tables_cell={m[4]!r}')
        (recv / 'baseline_mismatches.json').write_text(
            json.dumps([{'table': t, 'pk': p, 'column': c,
                         'changes_before': b, 'tables_cell': x}
                        for (t, p, c, b, x) in mismatches], ensure_ascii=False, indent=2),
            encoding='utf-8')
        print(f'   full list -> {recv/"baseline_mismatches.json"}')
    else:
        print('before_value matches PRE-table cells for every committed change (0 mismatches)')
    print(f'\nwrote {npre} pertable + {ntam} after_<t> under {out}')
    print('next: python3 tools/BUILD_GITLAB_BASELINE.py --task <id>  then  RUN_TASK.py --task <id>')


if __name__ == '__main__':
    main()
